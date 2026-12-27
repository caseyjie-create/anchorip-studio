use crate::model::{
    BrowserKind, FixedLineConfig, PacRule, StudioConfig, WorkspaceConfig, WorkspaceKind,
};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use chrono::{DateTime, Utc};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const SYNC_FILENAME: &str = "anchorip-sync.enc.json";
const SYNC_FORMAT: &str = "anchorip-studio-sync-dir";
const PBKDF2_ITERATIONS: u32 = 120_000;

/// Portable workspace metadata synced across Windows <-> macOS machines.
/// Explicitly EXCLUDES OS-specific absolute paths (`custom_browser_path`, `project_dir`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortableWorkspace {
    pub id: String,
    pub name: String,
    pub kind: WorkspaceKind,
    pub line_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserKind>,
    #[serde(default)]
    pub startup_urls: Vec<String>,
    #[serde(default = "default_true")]
    pub preflight_check: bool,
    #[serde(default = "default_true")]
    pub block_webrtc_leak: bool,
    #[serde(default = "default_true")]
    pub disable_quic: bool,
    #[serde(default = "default_true")]
    pub align_timezone_lang: bool,
    #[serde(default)]
    pub cdp_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_port: Option<u16>,
    pub created_at: DateTime<Utc>,
}

fn default_true() -> bool {
    true
}

/// Strictly portable subset of `StudioConfig`.
/// Machine-local settings (`api_token`, `local_api_port`, `upstream`, `launch_at_login`,
/// `start_minimized`, `app_routes`, `sync_dir`, `custom_browser_path`, `project_dir`) are
/// NEVER serialized into the shared sync folder so Windows & macOS never corrupt each other.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortableSyncPayload {
    pub schema_version: u32,
    pub bypass_heavy_domains: bool,
    pub bypass_domains: Vec<String>,
    pub domain_guard_enabled: bool,
    pub rule_suggestions_enabled: bool,
    pub lines: Vec<FixedLineConfig>,
    pub pac_rules: Vec<PacRule>,
    pub workspaces: Vec<PortableWorkspace>,
    #[serde(default)]
    pub scenes: Option<Vec<crate::model::SceneRoutine>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedSyncEnvelope {
    pub format: String,
    pub version: u32,
    pub updated_at: String,
    pub origin_machine_id: String,
    pub content_sha256: String,
    pub kdf: String,
    pub iterations: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncActionResult {
    pub status: String, // "pushed" | "pulled" | "up_to_date" | "conflict" | "empty"
    pub content_hash: Option<String>,
    pub updated_at: Option<String>,
    pub line_count: usize,
    pub pac_rule_count: usize,
    pub message: String,
    pub conflict_backup_path: Option<String>,
}

pub fn extract_portable_payload(cfg: &StudioConfig) -> PortableSyncPayload {
    let workspaces = cfg
        .workspaces
        .iter()
        .map(|w| PortableWorkspace {
            id: w.id.clone(),
            name: w.name.clone(),
            kind: w.kind,
            line_id: w.line_id.clone(),
            preset_id: w.preset_id.clone(),
            category: w.category.clone(),
            browser: w.browser,
            startup_urls: w.startup_urls.clone(),
            preflight_check: w.preflight_check,
            block_webrtc_leak: w.block_webrtc_leak,
            disable_quic: w.disable_quic,
            align_timezone_lang: w.align_timezone_lang,
            cdp_enabled: w.cdp_enabled,
            cdp_port: w.cdp_port,
            created_at: w.created_at,
        })
        .collect();

    // Strip machine-local `ssh_jump.key_path` (OS paths differ between Windows and macOS)
    let lines: Vec<FixedLineConfig> = cfg
        .lines
        .iter()
        .map(|l| {
            let mut copy = l.clone();
            if let Some(ssh) = copy.ssh_jump.as_mut() {
                ssh.key_path = None;
            }
            copy
        })
        .collect();

    PortableSyncPayload {
        schema_version: 1,
        bypass_heavy_domains: cfg.bypass_heavy_domains,
        bypass_domains: cfg.bypass_domains.clone(),
        domain_guard_enabled: cfg.domain_guard_enabled,
        rule_suggestions_enabled: cfg.rule_suggestions_enabled,
        lines,
        pac_rules: cfg.pac_rules.clone(),
        workspaces,
        scenes: Some(cfg.scenes.clone()),
    }
}

pub fn compute_portable_hash(payload: &PortableSyncPayload) -> Result<String> {
    let bytes = serde_json::to_vec(payload)?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

/// Applies a decrypted portable sync payload onto the local `StudioConfig` WITHOUT touching
/// any machine-local fields (`api_token`, `local_api_port`, `upstream`, `launch_at_login`,
/// `app_routes`, `sync_dir`, or local workspace `custom_browser_path` / `project_dir`).
type LocalWorkspacePaths = (Option<String>, Option<String>, Option<String>);

pub fn merge_portable_into_local(
    local: &StudioConfig,
    payload: PortableSyncPayload,
) -> (StudioConfig, Vec<String>) {
    let mut next = local.clone();
    let old_lines_by_id: HashMap<&str, &FixedLineConfig> =
        local.lines.iter().map(|l| (l.id.as_str(), l)).collect();
    let old_ws_paths: HashMap<&str, LocalWorkspacePaths> = local
        .workspaces
        .iter()
        .map(|w| {
            (
                w.id.as_str(),
                (
                    w.custom_browser_path.clone(),
                    w.project_dir.clone(),
                    w.app_command.clone(),
                ),
            )
        })
        .collect();

    let mut lines_needing_verify = Vec::new();
    for line in &payload.lines {
        if line.enabled && !line.standby && !line.manual_paused && !line.quota_paused {
            let changed = match old_lines_by_id.get(line.id.as_str()) {
                None => true,
                Some(prev) => {
                    let mut prev_ssh_norm = prev.ssh_jump.clone();
                    if let Some(s) = prev_ssh_norm.as_mut() {
                        s.key_path = None;
                    }
                    prev.exit != line.exit
                        || prev.jump != line.jump
                        || prev_ssh_norm != line.ssh_jump
                        || prev.chain_mode != line.chain_mode
                        || (!prev.enabled && line.enabled)
                        || (prev.standby && !line.standby)
                        || (prev.manual_paused && !line.manual_paused)
                        || (prev.quota_paused && !line.quota_paused)
                        || prev.protection_mode != line.protection_mode
                        || prev.locked_ip != line.locked_ip
                        || prev.locked_country_code != line.locked_country_code
                }
            };
            if changed {
                lines_needing_verify.push(line.id.clone());
            }
        }
    }

    next.bypass_heavy_domains = payload.bypass_heavy_domains;
    next.bypass_domains = payload.bypass_domains;
    next.domain_guard_enabled = payload.domain_guard_enabled;
    next.rule_suggestions_enabled = payload.rule_suggestions_enabled;
    next.lines = payload
        .lines
        .into_iter()
        .map(|mut line| {
            // Preserve machine-local `ssh_jump.key_path` on the local machine
            if let (Some(ssh), Some(old_key_path)) = (
                line.ssh_jump.as_mut(),
                old_lines_by_id
                    .get(line.id.as_str())
                    .and_then(|old| old.ssh_jump.as_ref())
                    .and_then(|old_ssh| old_ssh.key_path.clone()),
            ) {
                ssh.key_path = Some(old_key_path);
            }
            line
        })
        .collect();
    next.pac_rules = payload.pac_rules;
    next.workspaces = payload
        .workspaces
        .into_iter()
        .map(|pw| {
            let (custom_browser_path, project_dir, app_command) = old_ws_paths
                .get(pw.id.as_str())
                .cloned()
                .unwrap_or((None, None, None));
            WorkspaceConfig {
                id: pw.id,
                name: pw.name,
                kind: pw.kind,
                line_id: pw.line_id,
                preset_id: pw.preset_id,
                category: pw.category,
                browser: pw.browser,
                startup_urls: pw.startup_urls,
                project_dir,
                app_command,
                preflight_check: pw.preflight_check,
                block_webrtc_leak: pw.block_webrtc_leak,
                disable_quic: pw.disable_quic,
                align_timezone_lang: pw.align_timezone_lang,
                cdp_enabled: pw.cdp_enabled,
                cdp_port: pw.cdp_port,
                custom_browser_path,
                created_at: pw.created_at,
            }
        })
        .collect();
    if let Some(scenes) = payload.scenes {
        next.scenes = scenes;
    }

    (next, lines_needing_verify)
}

pub fn sync_file_path(folder_path: &str) -> Result<PathBuf> {
    let trimmed = folder_path.trim();
    if trimmed.is_empty() {
        bail!("请先选择一个同步文件夹路径（例如 OneDrive / iCloud / Syncthing 目录）");
    }
    let dir = Path::new(trimmed);
    if !dir.exists() {
        fs::create_dir_all(dir)
            .with_context(|| format!("无法创建同步目录 {}", dir.display()))?;
    }
    if !dir.is_dir() {
        bail!("所选路径不是有效文件夹：{}", dir.display());
    }
    Ok(dir.join(SYNC_FILENAME))
}

/// Encrypts the portable subset of `cfg` using AES-256-GCM and writes it atomically via
/// temp-file + rename so cloud sync drives (OneDrive / iCloud / Syncthing) never observe a half-written file.
pub fn push_to_sync_dir(
    cfg: &StudioConfig,
    folder_path: &str,
    passphrase: &str,
    machine_id: &str,
) -> Result<SyncActionResult> {
    if passphrase.trim().len() < 6 {
        bail!("同步加密口令长度至少需要 6 位");
    }
    let target = sync_file_path(folder_path)?;
    let payload = extract_portable_payload(cfg);
    let content_hash = compute_portable_hash(&payload)?;

    // Loop prevention: if existing file already holds identical content_sha256, do not rewrite!
    if let Ok(raw) = fs::read_to_string(&target)
        && let Ok(existing) = serde_json::from_str::<EncryptedSyncEnvelope>(&raw)
        && existing.content_sha256 == content_hash
    {
        return Ok(SyncActionResult {
            status: "up_to_date".to_owned(),
            content_hash: Some(content_hash),
            updated_at: Some(existing.updated_at),
            line_count: payload.lines.len(),
            pac_rule_count: payload.pac_rules.len(),
            message: "同步目录已是最新内容，无需重复写入".to_owned(),
            conflict_backup_path: None,
        });
    }

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);
    let cipher = Aes256Gcm::new_from_slice(&key).context("init sync cipher")?;
    let plaintext = serde_json::to_vec(&payload)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
        .map_err(|_| anyhow::anyhow!("加密同步快照失败"))?;

    let b64 = base64::engine::general_purpose::STANDARD;
    let now_iso = Utc::now().to_rfc3339();
    let env = EncryptedSyncEnvelope {
        format: SYNC_FORMAT.to_owned(),
        version: 1,
        updated_at: now_iso.clone(),
        origin_machine_id: machine_id.to_owned(),
        content_sha256: content_hash.clone(),
        kdf: "pbkdf2-hmac-sha256".to_owned(),
        iterations: PBKDF2_ITERATIONS,
        salt_b64: b64.encode(salt),
        nonce_b64: b64.encode(nonce_bytes),
        ciphertext_b64: b64.encode(ciphertext),
    };

    let json = serde_json::to_string_pretty(&env)?;
    let tmp_name = format!(".anchorip-sync.{}.tmp", &Uuid::new_v4().simple().to_string()[..8]);
    let tmp_path = target.parent().unwrap_or(Path::new(".")).join(tmp_name);
    fs::write(&tmp_path, json.as_bytes())
        .with_context(|| format!("写入临时同步文件 {} 失败", tmp_path.display()))?;
    if let Err(err) = fs::rename(&tmp_path, &target) {
        // Windows rename onto an existing file synced by OneDrive can occasionally fail; fall back safely
        fs::copy(&tmp_path, &target)
            .with_context(|| format!("替换同步文件失败（{err}）"))?;
        let _ = fs::remove_file(&tmp_path);
    }

    Ok(SyncActionResult {
        status: "pushed".to_owned(),
        content_hash: Some(content_hash),
        updated_at: Some(now_iso),
        line_count: payload.lines.len(),
        pac_rule_count: payload.pac_rules.len(),
        message: format!(
            "已将 {} 条专线与 {} 条分流规则 AES-256-GCM 加密写入同步目录",
            payload.lines.len(),
            payload.pac_rules.len()
        ),
        conflict_backup_path: None,
    })
}

pub type SyncPullOutcome = (Option<(StudioConfig, Vec<String>)>, SyncActionResult);

/// Reads and decrypts the shared encrypted sync file.
/// Detects dual-sided divergence (local changed since `last_synced_hash` AND remote also changed)
/// and refuses silent overwrite unless `force_overwrite = true` (in which case a local `.conflict`
/// backup is saved first).
pub fn pull_from_sync_dir(
    local_cfg: &StudioConfig,
    folder_path: &str,
    passphrase: &str,
    machine_id: &str,
    force_overwrite: bool,
) -> Result<SyncPullOutcome> {
    if passphrase.trim().len() < 6 {
        bail!("同步加密口令长度至少需要 6 位");
    }
    let target = sync_file_path(folder_path)?;
    if !target.exists() {
        return Ok((
            None,
            SyncActionResult {
                status: "empty".to_owned(),
                content_hash: None,
                updated_at: None,
                line_count: 0,
                pac_rule_count: 0,
                message: "同步目录中尚未找到加密同步文件，可先点击「立即推送」初始化".to_owned(),
                conflict_backup_path: None,
            },
        ));
    }

    let raw = fs::read_to_string(&target)
        .with_context(|| format!("读取同步文件 {} 失败", target.display()))?;
    let env: EncryptedSyncEnvelope =
        serde_json::from_str(&raw).context("同步文件格式无效或仍在云盘写入中，请稍候重试")?;
    if env.format != SYNC_FORMAT {
        bail!("同步文件格式不匹配，不是 AnchorIP Studio 加密同步快照");
    }

    // Decrypt & validate remote snapshot BEFORE checking hashes or writing any conflict backup so
    // wrong passphrases or corrupted sync files never produce junk `.conflict-*.enc.json` files.
    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64.decode(&env.salt_b64).context("salt 解码失败")?;
    let nonce_bytes = b64.decode(&env.nonce_b64).context("nonce 解码失败")?;
    let ciphertext = b64.decode(&env.ciphertext_b64).context("密文解码失败")?;
    if nonce_bytes.len() != 12 {
        bail!("nonce 长度无效");
    }

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        passphrase.as_bytes(),
        &salt,
        env.iterations.max(10_000),
        &mut key,
    );
    let cipher = Aes256Gcm::new_from_slice(&key).context("init sync cipher")?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
        .map_err(|_| anyhow::anyhow!("同步解密失败：口令错误或同步文件损坏"))?;
    let remote_payload: PortableSyncPayload =
        serde_json::from_slice(&plaintext).context("解析远端同步配置失败")?;

    let local_payload = extract_portable_payload(local_cfg);
    let local_hash = compute_portable_hash(&local_payload)?;

    if env.content_sha256 == local_hash {
        return Ok((
            None,
            SyncActionResult {
                status: "up_to_date".to_owned(),
                content_hash: Some(env.content_sha256),
                updated_at: Some(env.updated_at),
                line_count: local_cfg.lines.len(),
                pac_rule_count: local_cfg.pac_rules.len(),
                message: "本机配置已与同步目录完全一致".to_owned(),
                conflict_backup_path: None,
            },
        ));
    }

    // Conflict guard: if local diverged from last_synced_hash AND remote ALSO diverged from last_synced_hash
    let last_hash = local_cfg.sync_dir.last_synced_hash.as_deref();
    let local_diverged = last_hash.is_some_and(|h| h != local_hash);
    let remote_diverged = last_hash.is_some_and(|h| h != env.content_sha256);
    let mut conflict_backup_path = None;

    if local_diverged && remote_diverged {
        let backup_name = format!(
            "anchorip-sync.conflict-{}.enc.json",
            Utc::now().format("%Y%m%d-%H%M%S")
        );
        let backup_path = target.parent().unwrap_or(Path::new(".")).join(backup_name);
        if !force_overwrite {
            return Ok((
                None,
                SyncActionResult {
                    status: "conflict".to_owned(),
                    content_hash: Some(env.content_sha256),
                    updated_at: Some(env.updated_at),
                    line_count: local_cfg.lines.len(),
                    pac_rule_count: local_cfg.pac_rules.len(),
                    message: "检测到双端均已修改配置（本机与远端同步目录均产生变更）。请点击「强制以同步目录为准（自动留本地冲突备份）」或「以本机为准推送覆盖」。".to_owned(),
                    conflict_backup_path: None,
                },
            ));
        }
        // Save local snapshot as encrypted conflict backup before overwriting (must succeed before overwriting local config!)
        write_encrypted_conflict_backup(&local_payload, passphrase, machine_id, &backup_path)
            .context("保存本地加密冲突备份失败，已中止覆盖本机配置")?;
        conflict_backup_path = Some(backup_path.display().to_string());
    }

    let line_count = remote_payload.lines.len();
    let pac_rule_count = remote_payload.pac_rules.len();
    let (mut merged, needs_verify) = merge_portable_into_local(local_cfg, remote_payload);
    merged.sync_dir.last_synced_hash = Some(env.content_sha256.clone());
    merged.sync_dir.last_synced_at = Some(Utc::now().to_rfc3339());

    Ok((
        Some((merged, needs_verify)),
        SyncActionResult {
            status: "pulled".to_owned(),
            content_hash: Some(env.content_sha256),
            updated_at: Some(env.updated_at),
            line_count,
            pac_rule_count,
            message: format!(
                "已安全合并同步目录中的 {} 条专线与 {} 条分流规则（已保留本机 API 令牌、本地上游与路径设置）",
                line_count, pac_rule_count
            ),
            conflict_backup_path,
        },
    ))
}

fn write_encrypted_conflict_backup(
    payload: &PortableSyncPayload,
    passphrase: &str,
    machine_id: &str,
    dest: &Path,
) -> Result<()> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);
    let cipher = Aes256Gcm::new_from_slice(&key)?;
    let plaintext = serde_json::to_vec(payload)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
        .map_err(|_| anyhow::anyhow!("conflict backup encrypt failed"))?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let env = EncryptedSyncEnvelope {
        format: SYNC_FORMAT.to_owned(),
        version: 1,
        updated_at: Utc::now().to_rfc3339(),
        origin_machine_id: machine_id.to_owned(),
        content_sha256: compute_portable_hash(payload)?,
        kdf: "pbkdf2-hmac-sha256".to_owned(),
        iterations: PBKDF2_ITERATIONS,
        salt_b64: b64.encode(salt),
        nonce_b64: b64.encode(nonce_bytes),
        ciphertext_b64: b64.encode(ciphertext),
    };
    fs::write(dest, serde_json::to_string_pretty(&env)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProtectionMode, WorkspaceConfig};
    use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};

    #[test]
    fn sync_dir_roundtrips_portable_subset_preserves_local_settings_and_detects_conflicts() {
        let dir = std::env::temp_dir().join(format!("anchorip_sync_test_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let dir_str = dir.to_string_lossy().to_string();

        // Machine A (Windows)
        let mut cfg_a = StudioConfig {
            api_token: "ast_windows_machine_a_token".to_owned(),
            domain_guard_enabled: true,
            ..StudioConfig::default()
        };
        cfg_a.upstream.primary = Some(ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: 7897,
            username: None,
            password: None,
        });
        cfg_a.lines.push(FixedLineConfig {
            id: "l_us".to_owned(),
            name: "US Claude".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::UpstreamChain,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.44".to_owned(),
                port: 1080,
                username: Some("u".to_owned()),
                password: Some("super_secret_pw".to_owned()),
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: Some("203.0.113.44".to_owned()),
            locked_country_code: Some("US".to_owned()),
            provider_name: Some("IPDeep".to_owned()),
            expires_at: None,
            monthly_cost_usd: None,
            daily_traffic_limit_mb: None,
            pause_on_traffic_limit: true,
            billing_cycle_limit_gb: Some(10.0),
            billing_cycle_reset_day: Some(1),
            pause_on_cycle_limit: true,
            tags: vec!["AI".to_owned()],
            standby: false,
            domain_guard: anchor_gateway::LineDomainGuard::default(),
            sticky_session: None,
            auto_failover_standby: false,
            failover_consecutive_threshold: 3,
            created_at: None,
            note: String::new(),
        });
        cfg_a.workspaces.push(WorkspaceConfig {
            id: "ws_1".to_owned(),
            name: "Claude Desk".to_owned(),
            kind: WorkspaceKind::Browser,
            line_id: "l_us".to_owned(),
            preset_id: None,
            category: Some("ai".to_owned()),
            browser: Some(BrowserKind::Chrome),
            startup_urls: vec!["https://claude.ai".to_owned()],
            project_dir: Some("D:\\win-only\\proj".to_owned()),
            app_command: None,
            preflight_check: true,
            block_webrtc_leak: true,
            disable_quic: true,
            align_timezone_lang: true,
            cdp_enabled: false,
            cdp_port: None,
            custom_browser_path: Some("C:\\Program Files\\Chrome\\chrome.exe".to_owned()),
            created_at: Utc::now(),
        });

        let push_res = push_to_sync_dir(&cfg_a, &dir_str, "sync-pass-123", "machine_a").unwrap();
        assert_eq!(push_res.status, "pushed");

        // Second push with identical content MUST short-circuit as up_to_date (loop prevention!)
        let push_noop = push_to_sync_dir(&cfg_a, &dir_str, "sync-pass-123", "machine_a").unwrap();
        assert_eq!(push_noop.status, "up_to_date");

        // Encrypted file on disk must NOT leak plaintext proxy password
        let disk_raw = fs::read_to_string(dir.join(SYNC_FILENAME)).unwrap();
        assert!(!disk_raw.contains("super_secret_pw"));
        assert!(!disk_raw.contains("ast_windows_machine_a_token"));

        // Machine B (macOS) with its own API token, Surge upstream, and local workspace browser path
        let mut cfg_b = StudioConfig {
            api_token: "ast_macos_machine_b_token".to_owned(),
            ..StudioConfig::default()
        };
        cfg_b.upstream.primary = Some(ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: 6152,
            username: None,
            password: None,
        });
        cfg_b.workspaces.push(WorkspaceConfig {
            id: "ws_1".to_owned(),
            name: "Old Name".to_owned(),
            kind: WorkspaceKind::Browser,
            line_id: "l_old".to_owned(),
            preset_id: None,
            category: None,
            browser: Some(BrowserKind::Chrome),
            startup_urls: vec![],
            project_dir: Some("/Users/casey/proj".to_owned()),
            app_command: Some("/Applications/Cursor.app/Contents/MacOS/Cursor".to_owned()),
            preflight_check: true,
            block_webrtc_leak: true,
            disable_quic: true,
            align_timezone_lang: true,
            cdp_enabled: false,
            cdp_port: None,
            custom_browser_path: Some("/Applications/Camoufox.app".to_owned()),
            created_at: Utc::now(),
        });

        // Wrong passphrase must fail
        assert!(pull_from_sync_dir(&cfg_b, &dir_str, "wrong-pass", "machine_b", false).is_err());

        // Correct passphrase merges portable config while preserving Machine B local settings!
        let (merged_opt, pull_res) =
            pull_from_sync_dir(&cfg_b, &dir_str, "sync-pass-123", "machine_b", false).unwrap();
        assert_eq!(pull_res.status, "pulled");
        let (mut merged_b, needs_verify) = merged_opt.unwrap();
        assert_eq!(needs_verify, vec!["l_us".to_owned()]);
        assert_eq!(merged_b.api_token, "ast_macos_machine_b_token");
        assert_eq!(merged_b.upstream.primary.as_ref().unwrap().port, 6152);
        assert_eq!(merged_b.lines[0].exit.password.as_deref(), Some("super_secret_pw"));
        assert_eq!(merged_b.workspaces[0].name, "Claude Desk");
        assert_eq!(
            merged_b.workspaces[0].custom_browser_path.as_deref(),
            Some("/Applications/Camoufox.app")
        );
        assert_eq!(
            merged_b.workspaces[0].project_dir.as_deref(),
            Some("/Users/casey/proj")
        );
        assert_eq!(
            merged_b.workspaces[0].app_command.as_deref(),
            Some("/Applications/Cursor.app/Contents/MacOS/Cursor")
        );

        // Dual divergence conflict detection:
        // Machine A updates note and pushes; Machine B also edits local note
        cfg_a.lines[0].note = "from-a".to_owned();
        push_to_sync_dir(&cfg_a, &dir_str, "sync-pass-123", "machine_a").unwrap();
        merged_b.lines[0].note = "from-b".to_owned();

        // Wrong passphrase on force_overwrite MUST fail BEFORE writing any conflict backup file!
        assert!(pull_from_sync_dir(&merged_b, &dir_str, "wrong-pass-99", "machine_b", true).is_err());
        let conflict_files_after_bad_pass: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".conflict-"))
            .collect();
        assert!(
            conflict_files_after_bad_pass.is_empty(),
            "wrong passphrase must NEVER write a corrupt conflict backup file"
        );

        let (conflict_opt, conflict_res) =
            pull_from_sync_dir(&merged_b, &dir_str, "sync-pass-123", "machine_b", false).unwrap();
        assert!(conflict_opt.is_none());
        assert_eq!(conflict_res.status, "conflict");

        // Force pull creates a conflict backup and applies remote
        let (forced_opt, forced_res) =
            pull_from_sync_dir(&merged_b, &dir_str, "sync-pass-123", "machine_b", true).unwrap();
        assert!(forced_opt.is_some());
        assert_eq!(forced_res.status, "pulled");
        assert!(forced_res.conflict_backup_path.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
