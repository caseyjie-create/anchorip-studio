use crate::model::{GuardEvent, ProbeReport, StudioConfig, UpstreamHealth};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use chrono::Utc;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;

const PBKDF2_ITERATIONS: u32 = 120_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedBackupBundle {
    pub format: String,
    pub version: u32,
    pub created_at: String,
    pub kdf: String,
    pub iterations: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Encrypts `StudioConfig` with AES-256-GCM using a key derived via PBKDF2-HMAC-SHA256.
/// Safe for cross-machine migration (Windows <-> macOS) without exposing proxy passwords in plaintext.
pub fn export_encrypted_backup(config: &StudioConfig, passphrase: &str) -> Result<String> {
    if passphrase.trim().len() < 6 {
        bail!("备份口令长度至少需要 6 位");
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);

    let cipher = Aes256Gcm::new_from_slice(&key).context("init cipher")?;
    let plaintext = serde_json::to_vec(config)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
        .map_err(|_| anyhow::anyhow!("加密备份失败"))?;

    let b64 = base64::engine::general_purpose::STANDARD;
    let bundle = EncryptedBackupBundle {
        format: "anchorip-studio-backup".to_owned(),
        version: 1,
        created_at: Utc::now().to_rfc3339(),
        kdf: "pbkdf2-hmac-sha256".to_owned(),
        iterations: PBKDF2_ITERATIONS,
        salt_b64: b64.encode(salt),
        nonce_b64: b64.encode(nonce_bytes),
        ciphertext_b64: b64.encode(ciphertext),
    };
    Ok(serde_json::to_string_pretty(&bundle)?)
}

pub fn import_encrypted_backup(bundle_json: &str, passphrase: &str) -> Result<StudioConfig> {
    let bundle: EncryptedBackupBundle =
        serde_json::from_str(bundle_json).context("备份文件格式无效")?;
    if bundle.format != "anchorip-studio-backup" {
        bail!("不是有效的 AnchorIP Studio 加密备份文件");
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64.decode(&bundle.salt_b64).context("salt 解码失败")?;
    let nonce_bytes = b64.decode(&bundle.nonce_b64).context("nonce 解码失败")?;
    let ciphertext = b64.decode(&bundle.ciphertext_b64).context("密文解码失败")?;
    if nonce_bytes.len() != 12 {
        bail!("nonce 长度无效");
    }

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        passphrase.as_bytes(),
        &salt,
        bundle.iterations.max(10_000),
        &mut key,
    );
    let cipher = Aes256Gcm::new_from_slice(&key).context("init cipher")?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
        .map_err(|_| anyhow::anyhow!("解密失败：口令错误或备份文件已损坏"))?;
    let cfg: StudioConfig = serde_json::from_slice(&plaintext).context("配置反序列化失败")?;
    Ok(cfg)
}

fn mask_ip(ip: &str) -> String {
    let parts: Vec<&str> = ip.trim().split('.').collect();
    if parts.len() == 4 {
        format!("{}.{}.*.*", parts[0], parts[1])
    } else {
        "***".to_owned()
    }
}

/// Generates a strictly redacted diagnostic report safe to paste into GitHub Issues or support tickets.
/// Automatically strips ALL proxy usernames/passwords, API tokens, webhook URLs, and IP last 2 octets.
pub fn build_redacted_diagnostic_report(
    config: &StudioConfig,
    upstream: Option<&UpstreamHealth>,
    probes: &HashMap<String, ProbeReport>,
    events: &[GuardEvent],
) -> String {
    let redacted_lines: Vec<serde_json::Value> = config
        .lines
        .iter()
        .map(|l| {
            let p = probes.get(&l.id);
            serde_json::json!({
                "name": l.name,
                "localPort": l.local_port,
                "enabled": l.enabled,
                "chainMode": l.chain_mode,
                "hasSshJump": l.ssh_jump.is_some(),
                "exitProtocol": l.exit.protocol,
                "protectionMode": l.protection_mode,
                "hasAuth": l.exit.username.as_deref().is_some_and(|u| !u.is_empty()),
                "lastProbeOk": p.map(|x| x.ok),
                "lastGrade": p.map(|x| &x.grade),
                "lastLatencyMs": p.and_then(|x| x.latency_ms),
                "maskedExitIp": p.and_then(|x| x.exit_ip.as_deref()).map(mask_ip),
                "countryCode": p.and_then(|x| x.country_code.as_deref()),
            })
        })
        .collect();

    let report = serde_json::json!({
        "app": "AnchorIP Studio",
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "generatedAt": Utc::now().to_rfc3339(),
        "privacyNote": "Redacted automatically: zero passwords, tokens, webhook URLs, or full IPs included.",
        "guardEnabled": config.guard_enabled,
        "guardIntervalSecs": config.guard_interval_secs,
        "upstream": {
            "autoDetect": config.upstream.auto_detect,
            "hasPrimary": config.upstream.primary.is_some(),
            "hasBackup": config.upstream.backup.is_some(),
            "reachable": upstream.map(|u| u.reachable),
            "activeSlot": upstream.and_then(|u| u.active_slot.as_deref()),
            "countryCode": upstream.and_then(|u| u.country_code.as_deref()),
            "latencyMs": upstream.and_then(|u| u.latency_ms),
            "regionDrifted": upstream.map(|u| u.region_drifted),
        },
        "counts": {
            "lines": config.lines.len(),
            "workspaces": config.workspaces.len(),
            "pacRules": config.pac_rules.len(),
            "appRoutes": config.app_routes.len(),
        },
        "alertsEnabled": config.alerts.enabled,
        "smartRouter": {
            "enabled": config.smart_router.enabled,
            "listenPort": config.smart_router.listen_port,
            "fallbackMode": config.smart_router.fallback_mode,
            "allowWslDockerBridge": config.smart_router.allow_wsl_docker_bridge,
            "lanShare": config.smart_router.lan_share,
        },
        "mcpControl": {
            "allowBrowserOrchestration": config.mcp_control.allow_browser_orchestration,
            "allowedWorkspaceCount": config.mcp_control.allowed_workspace_ids.len(),
        },
        "remotePanel": {
            "enabled": config.remote_panel.enabled,
            "listenPort": config.remote_panel.listen_port,
        },
        "sceneCount": config.scenes.len(),
        "lines": redacted_lines,
        "recentEvents": events.iter().take(15).map(|e| serde_json::json!({
            "ts": e.ts,
            "lineName": e.line_name,
            "kind": e.kind,
            "severity": e.severity,
        })).collect::<Vec<_>>(),
    });

    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ArchivedProfileFile {
    pub(crate) rel_path: String,
    pub(crate) data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceMigrationPayload {
    workspace: crate::model::WorkspaceConfig,
    bound_line_hint: Option<String>,
    files: Vec<ArchivedProfileFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePackAppEntry {
    pub app_name: String,
    pub executable_name: String,
    #[serde(default = "default_true_flag")]
    pub include_children: bool,
}

fn default_true_flag() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePackBundle {
    pub format: String,
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub created_at: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub apps: Vec<RulePackAppEntry>,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
}

const MAX_PROFILE_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PROFILE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

fn is_critical_cookie_rel(rel: &str) -> bool {
    let norm = rel.replace('\\', "/").to_ascii_lowercase();
    norm.ends_with("/cookies")
        || norm == "cookies"
        || norm.ends_with("/cookies-wal")
        || norm == "cookies-wal"
        || norm.ends_with("/cookies-journal")
        || norm == "cookies-journal"
        || norm.ends_with("/cookies.sqlite")
        || norm == "cookies.sqlite"
        || norm.ends_with("/cookies.sqlite-wal")
        || norm == "cookies.sqlite-wal"
        || norm.ends_with("/local state")
        || norm == "local state"
        || norm.ends_with("/key4.db")
        || norm == "key4.db"
        || norm.ends_with("/logins.json")
        || norm == "logins.json"
}

pub(crate) fn is_managed_session_profile_rel(rel: &str) -> bool {
    should_include_profile_rel(rel)
}

fn should_include_profile_rel(rel: &str) -> bool {
    let norm = rel.replace('\\', "/").to_ascii_lowercase();
    for skip in [
        "cache/",
        "code cache/",
        "gpucache/",
        "grshadercache/",
        "shadercache/",
        "service worker/",
        "crashpad/",
        "blob_storage/",
        "optimization_guide",
        "safe browsing",
    ] {
        if norm.contains(skip) {
            return false;
        }
    }
    norm.ends_with("cookies")
        || norm.ends_with("cookies-journal")
        || norm.ends_with("cookies-wal")
        || norm.ends_with("cookies-shm")
        || norm.ends_with("cookies.sqlite")
        || norm.ends_with("cookies.sqlite-wal")
        || norm.ends_with("cookies.sqlite-shm")
        || norm.ends_with("login data")
        || norm.ends_with("login data-journal")
        || norm.ends_with("login data for account")
        || norm.ends_with("web data")
        || norm.ends_with("network persistent state")
        || norm.ends_with("preferences")
        || norm.ends_with("secure preferences")
        || norm.ends_with("local state")
        || norm.ends_with("prefs.js")
        || norm.ends_with("user.js")
        || norm.ends_with("key4.db")
        || norm.ends_with("logins.json")
        || norm.ends_with("sessionstore.jsonlz4")
        || norm.contains("local storage/leveldb/")
        || norm.contains("session storage/")
        || norm.contains("indexeddb/")
}

fn collect_profile_files(
    root: &std::path::Path,
    cur: &std::path::Path,
    out: &mut Vec<ArchivedProfileFile>,
    total_bytes: &mut u64,
) -> Result<()> {
    let Ok(rd) = std::fs::read_dir(cur) else {
        return Ok(());
    };
    // Sort entries so critical root/cookie decryption keys (`Local State`, `Cookies`, `key4.db`)
    // AND Chromium `Default/` + `Network/` subdirectories are ALWAYS archived BEFORE bulky
    // `IndexedDB` / `Local Storage` directories can exhaust the 64 MiB bundle budget.
    let mut entries: Vec<std::fs::DirEntry> = rd.flatten().collect();
    entries.sort_by_key(|e| {
        let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        let prio = if !is_dir
            && (name == "local state"
                || name.starts_with("cookies")
                || name == "key4.db"
                || name == "logins.json")
        {
            0u8
        } else if is_dir && (name == "default" || name == "network" || name == "profile 1") {
            1u8
        } else if !is_dir {
            2u8
        } else {
            3u8
        };
        (prio, name)
    });
    let b64 = base64::engine::general_purpose::STANDARD;
    for entry in entries {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "cache" | "code cache" | "gpucache" | "grshadercache" | "shadercache" | "crashpad" | "cache2"
            ) {
                continue;
            }
            collect_profile_files(root, &path, out, total_bytes)?;
        } else if meta.is_file() {
            let len = meta.len();
            if len == 0 {
                continue;
            }
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let rel_str = rel.display().to_string().replace('\\', "/");
            if !should_include_profile_rel(&rel_str) {
                continue;
            }
            if len > MAX_PROFILE_FILE_BYTES || *total_bytes + len > MAX_PROFILE_TOTAL_BYTES {
                if is_critical_cookie_rel(&rel_str) {
                    bail!(
                        "核心 Cookie 数据库 ({rel_str}) 体积超过安全打包上限，请先关闭该隔离浏览器并执行一次「仅清缓存」后再导出"
                    );
                }
                continue;
            }
            let bytes = std::fs::read(&path).with_context(|| {
                format!(
                    "无法读取会话文件 {rel_str}（请先完全关闭该隔离浏览器窗口以释放文件锁，再导出加密环境包）"
                )
            })?;
            *total_bytes += bytes.len() as u64;
            out.push(ArchivedProfileFile {
                rel_path: rel_str,
                data_b64: b64.encode(bytes),
            });
        }
    }
    Ok(())
}

/// Exports a single isolated browser workspace + essential session/Cookie files into an AES-256-GCM
/// encrypted migration bundle safe for cross-PC handover (automatically strips heavy caches).
pub fn export_encrypted_workspace_bundle(
    ws: &crate::model::WorkspaceConfig,
    bound_line_name: Option<String>,
    profile_dir: &std::path::Path,
    passphrase: &str,
) -> Result<String> {
    if passphrase.trim().len() < 6 {
        bail!("加密迁移口令长度至少需要 6 位");
    }
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    if profile_dir.is_dir() {
        collect_profile_files(profile_dir, profile_dir, &mut files, &mut total_bytes)?;
    }

    let payload = WorkspaceMigrationPayload {
        workspace: ws.clone(),
        bound_line_hint: bound_line_name,
        files,
    };

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);
    let cipher = Aes256Gcm::new_from_slice(&key).context("init cipher")?;
    let plaintext = serde_json::to_vec(&payload)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
        .map_err(|_| anyhow::anyhow!("加密工作空间迁移包失败"))?;

    let b64 = base64::engine::general_purpose::STANDARD;
    let bundle = EncryptedBackupBundle {
        format: "anchorip-workspace-bundle".to_owned(),
        version: 1,
        created_at: Utc::now().to_rfc3339(),
        kdf: "pbkdf2-hmac-sha256".to_owned(),
        iterations: PBKDF2_ITERATIONS,
        salt_b64: b64.encode(salt),
        nonce_b64: b64.encode(nonce_bytes),
        ciphertext_b64: b64.encode(ciphertext),
    };
    Ok(serde_json::to_string_pretty(&bundle)?)
}

pub(crate) fn collect_profile_files_public(
    root: &std::path::Path,
    cur: &std::path::Path,
    out: &mut Vec<ArchivedProfileFile>,
    total_bytes: &mut u64,
) -> Result<()> {
    collect_profile_files(root, cur, out, total_bytes)
}

pub(crate) fn is_safe_archive_rel_path(rel: &str) -> bool {
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains(':') {
        return false;
    }
    !trimmed.split(['/', '\\']).any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

/// Decrypts a workspace migration bundle, safely extracts its Cookie/session files into a fresh
/// isolated profile directory (blocking path traversal), and returns the restored `WorkspaceConfig`.
pub fn import_encrypted_workspace_bundle(
    bundle_json: &str,
    passphrase: &str,
    profiles_root: &std::path::Path,
    target_line_id: &str,
) -> Result<(crate::model::WorkspaceConfig, usize)> {
    let bundle: EncryptedBackupBundle =
        serde_json::from_str(bundle_json).context("工作空间迁移包格式无效")?;
    if bundle.format != "anchorip-workspace-bundle" {
        bail!("不是有效的 AnchorIP Studio 加密工作空间环境包");
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let salt = b64.decode(&bundle.salt_b64).context("salt 解码失败")?;
    let nonce_bytes = b64.decode(&bundle.nonce_b64).context("nonce 解码失败")?;
    let ciphertext = b64.decode(&bundle.ciphertext_b64).context("密文解码失败")?;
    if nonce_bytes.len() != 12 {
        bail!("nonce 长度无效");
    }

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        passphrase.as_bytes(),
        &salt,
        bundle.iterations.max(10_000),
        &mut key,
    );
    let cipher = Aes256Gcm::new_from_slice(&key).context("init cipher")?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
        .map_err(|_| anyhow::anyhow!("解密失败：迁移口令错误或环境包已损坏"))?;
    let payload: WorkspaceMigrationPayload =
        serde_json::from_slice(&plaintext).context("工作空间元数据反序列化失败")?;

    let mut ws = payload.workspace;
    ws.id = format!("ws_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    ws.line_id = target_line_id.to_owned();
    ws.created_at = Utc::now();

    let dest_dir = profiles_root.join(&ws.id);
    std::fs::create_dir_all(&dest_dir)?;
    let mut restored_files = 0usize;
    for f in payload.files {
        if !is_safe_archive_rel_path(&f.rel_path) {
            bail!("安全拦截：环境包包含非法路径 {}", f.rel_path);
        }
        let target_path = dest_dir.join(&f.rel_path);
        if let Some(parent) = target_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = b64.decode(&f.data_b64).context("文件数据解码失败")?;
        std::fs::write(&target_path, bytes)?;
        restored_files += 1;
    }
    Ok((ws, restored_files))
}

/// Exports a clean, shareable domain/app routing rule pack (`.anchor-rules.json`) with ZERO
/// proxy credentials, ZERO exit IPs, and ZERO personal workspace paths.
pub fn export_shareable_rule_pack(
    cfg: &StudioConfig,
    name: &str,
    description: &str,
) -> Result<String> {
    let domains: Vec<String> = cfg
        .pac_rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.domain.clone())
        .collect();
    let apps: Vec<RulePackAppEntry> = cfg
        .app_routes
        .iter()
        .filter(|a| a.enabled)
        .map(|a| RulePackAppEntry {
            app_name: a.app_name.clone(),
            executable_name: a.executable_name.clone(),
            include_children: a.include_children,
        })
        .collect();
    let pack = RulePackBundle {
        format: "anchorip-rule-pack".to_owned(),
        version: 1,
        name: if name.trim().is_empty() {
            "AnchorIP 分流规则包".to_owned()
        } else {
            name.trim().to_owned()
        },
        description: description.trim().to_owned(),
        created_at: Utc::now().to_rfc3339(),
        domains,
        apps,
        bypass_domains: cfg.bypass_domains.clone(),
    };
    Ok(serde_json::to_string_pretty(&pack)?)
}

pub fn parse_rule_pack(pack_json: &str) -> Result<RulePackBundle> {
    let pack: RulePackBundle = serde_json::from_str(pack_json).context("规则包 JSON 格式无效")?;
    if pack.format != "anchorip-rule-pack" {
        bail!("不是有效的 AnchorIP Studio 分流规则包 (.anchor-rules.json)");
    }
    Ok(pack)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_backup_roundtrips_and_rejects_wrong_passphrase() {
        let cfg = StudioConfig {
            language: "en".to_owned(),
            ..StudioConfig::default()
        };
        let bundle = export_encrypted_backup(&cfg, "strong-pass-123").unwrap();
        assert!(!bundle.contains(&cfg.api_token), "ciphertext must not leak token");
        let restored = import_encrypted_backup(&bundle, "strong-pass-123").unwrap();
        assert_eq!(restored.language, "en");
        assert_eq!(restored.api_token, cfg.api_token);
        assert!(import_encrypted_backup(&bundle, "wrong-pass-999").is_err());
    }

    #[test]
    fn encrypted_workspace_bundle_preserves_cookies_skips_cache_and_blocks_traversal() {
        assert!(!is_safe_archive_rel_path("../escape.txt"));
        assert!(!is_safe_archive_rel_path("C:/Windows/win.ini"));
        assert!(is_safe_archive_rel_path("Default/Cookies"));

        let tmp = std::env::temp_dir().join(format!("anchor_ws_mig_{}", uuid::Uuid::new_v4().simple()));
        let src_profile = tmp.join("src");
        let dst_root = tmp.join("dst");
        std::fs::create_dir_all(src_profile.join("Default/Cache")).unwrap();
        std::fs::create_dir_all(src_profile.join("Default/Network")).unwrap();
        std::fs::write(src_profile.join("Default/Network/Cookies"), b"session-cookie-secret").unwrap();
        std::fs::write(src_profile.join("Default/Network/Cookies-wal"), b"sqlite-wal-frames").unwrap();
        std::fs::write(src_profile.join("Default/Cache/big.bin"), b"disposable-cache").unwrap();

        let ws = crate::model::WorkspaceConfig {
            id: "ws_orig".to_owned(),
            name: "Amazon US Store".to_owned(),
            kind: crate::model::WorkspaceKind::Browser,
            line_id: "line_1".to_owned(),
            preset_id: Some("amazon".to_owned()),
            category: Some("ecommerce".to_owned()),
            browser: Some(crate::model::BrowserKind::Chrome),
            startup_urls: vec!["https://sellercentral.amazon.com".to_owned()],
            project_dir: None,
            app_command: None,
            preflight_check: true,
            block_webrtc_leak: true,
            disable_quic: true,
            align_timezone_lang: true,
            cdp_enabled: false,
            cdp_port: None,
            custom_browser_path: None,
            created_at: Utc::now(),
        };

        let bundle = export_encrypted_workspace_bundle(&ws, Some("US 01".to_owned()), &src_profile, "migrate-2026").unwrap();
        assert!(!bundle.contains("session-cookie-secret"));

        let (restored_ws, count) =
            import_encrypted_workspace_bundle(&bundle, "migrate-2026", &dst_root, "line_2").unwrap();
        assert_eq!(restored_ws.line_id, "line_2");
        assert_eq!(count, 2);
        assert!(dst_root.join(&restored_ws.id).join("Default/Network/Cookies").is_file());
        assert!(dst_root.join(&restored_ws.id).join("Default/Network/Cookies-wal").is_file());
        assert!(!dst_root.join(&restored_ws.id).join("Default/Cache/big.bin").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
