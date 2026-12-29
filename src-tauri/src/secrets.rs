use crate::model::StudioConfig;
use anchor_gateway::ProxyEndpoint;
use anyhow::Result;
use base64::Engine;

const DPAPI_PREFIX: &str = "enc:dpapi:";
const LOCAL_PREFIX: &str = "enc:local:";

pub fn secret_storage_mode() -> &'static str {
    #[cfg(windows)]
    {
        "windows-dpapi"
    }
    #[cfg(not(windows))]
    {
        "local-aes256-gcm"
    }
}

/// Seals a single sensitive string using OS user-scoped encryption so plaintext proxy passwords,
/// Webhook URLs, LAN passwords, and local API tokens are never persisted unencrypted on disk.
pub fn seal_secret(plain: &str) -> Result<String> {
    if plain.is_empty() || plain.starts_with(DPAPI_PREFIX) || plain.starts_with(LOCAL_PREFIX) {
        return Ok(plain.to_owned());
    }

    #[cfg(windows)]
    {
        use anyhow::bail;
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
        };

        let bytes = plain.as_bytes();
        let input = CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pbData.is_null() {
            bail!("Windows DPAPI CryptProtectData failed");
        }
        let slice = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
        let b64 = base64::engine::general_purpose::STANDARD.encode(slice);
        unsafe {
            LocalFree(output.pbData as _);
        }
        Ok(format!("{DPAPI_PREFIX}{b64}"))
    }

    #[cfg(not(windows))]
    {
        seal_local_aes(plain)
    }
}

/// Unseals a previously encrypted string; transparently passes through legacy plaintext values
/// so existing `config.json` files migrate smoothly on the next save.
pub fn unseal_secret(value: &str) -> String {
    if let Some(b64) = value.strip_prefix(DPAPI_PREFIX) {
        #[cfg(windows)]
        {
            use std::ptr::{null, null_mut};
            use windows_sys::Win32::Foundation::LocalFree;
            use windows_sys::Win32::Security::Cryptography::{
                CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
            };

            if let Ok(mut raw) = base64::engine::general_purpose::STANDARD.decode(b64) {
                let input = CRYPT_INTEGER_BLOB {
                    cbData: raw.len() as u32,
                    pbData: raw.as_mut_ptr(),
                };
                let mut output = CRYPT_INTEGER_BLOB {
                    cbData: 0,
                    pbData: null_mut(),
                };
                let ok = unsafe {
                    CryptUnprotectData(
                        &input,
                        null_mut(),
                        null(),
                        null(),
                        null(),
                        CRYPTPROTECT_UI_FORBIDDEN,
                        &mut output,
                    )
                };
                if ok != 0 && !output.pbData.is_null() {
                    let slice = unsafe {
                        std::slice::from_raw_parts(output.pbData, output.cbData as usize)
                    };
                    let decoded = String::from_utf8_lossy(slice).into_owned();
                    unsafe {
                        LocalFree(output.pbData as _);
                    }
                    return decoded;
                }
            }
            return String::new();
        }
        #[cfg(not(windows))]
        {
            let _ = b64;
            return String::new();
        }
    }

    if let Some(b64) = value.strip_prefix(LOCAL_PREFIX) {
        #[cfg(not(windows))]
        {
            return unseal_local_aes(b64).unwrap_or_default();
        }
        #[cfg(windows)]
        {
            let _ = b64;
            return String::new();
        }
    }

    // Legacy plaintext value -> return as-is so it gets encrypted on next save
    value.to_owned()
}

#[cfg(not(windows))]
fn load_or_create_device_key_at(path: &std::path::Path) -> Result<[u8; 32]> {
    use rand::RngCore;
    use std::fs;
    use std::io::ErrorKind;

    static DEVICE_KEY_CACHE: parking_lot::Mutex<Option<(std::path::PathBuf, [u8; 32])>> =
        parking_lot::Mutex::new(None);

    let mut cache_guard = DEVICE_KEY_CACHE.lock();
    if let Some((cached_path, cached_key)) = cache_guard.as_ref()
        && cached_path == path
    {
        return Ok(*cached_key);
    }

    match fs::symlink_metadata(path) {
        Ok(_) => {
            let bytes = fs::read(path)
                .map_err(|e| anyhow::anyhow!("无法读取已有主密钥文件 {:?}: {e}", path))?;
            if bytes.len() != 32 {
                anyhow::bail!("主密钥文件 {:?} 长度异常（{} 字节），已拒绝覆盖以防凭据丢失", path, bytes.len());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            *cache_guard = Some((path.to_path_buf(), key));
            Ok(key)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut key = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut key);
            let tmp = path.with_extension("key.tmp");
            fs::write(&tmp, key)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            }
            fs::rename(&tmp, path)?;
            *cache_guard = Some((path.to_path_buf(), key));
            Ok(key)
        }
        Err(err) => {
            anyhow::bail!("检查主密钥文件 {:?} 失败，已拒绝重建以防覆盖: {err}", path)
        }
    }
}

#[cfg(not(windows))]
fn load_or_create_device_key() -> Result<[u8; 32]> {
    use crate::storage::data_dir;
    let path = data_dir()?.join(".device.key");
    load_or_create_device_key_at(&path)
}

#[cfg(not(windows))]
fn seal_local_aes(plain: &str) -> Result<String> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use rand::RngCore;

    let key = load_or_create_device_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow::anyhow!("cipher init"))?;
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plain.as_bytes())
        .map_err(|_| anyhow::anyhow!("encrypt failed"))?;
    let mut combined = Vec::with_capacity(12 + ct.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&ct);
    Ok(format!(
        "{LOCAL_PREFIX}{}",
        base64::engine::general_purpose::STANDARD.encode(combined)
    ))
}

#[cfg(not(windows))]
fn unseal_local_aes(b64: &str) -> Result<String> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};

    let raw = base64::engine::general_purpose::STANDARD.decode(b64)?;
    if raw.len() < 13 {
        anyhow::bail!("invalid sealed secret length");
    }
    let key = load_or_create_device_key()?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow::anyhow!("cipher init"))?;
    let pt = cipher
        .decrypt(Nonce::from_slice(&raw[..12]), &raw[12..])
        .map_err(|_| anyhow::anyhow!("decrypt failed"))?;
    Ok(String::from_utf8(pt)?)
}

fn seal_opt(opt: &mut Option<String>) {
    if let Some(v) = opt.as_deref()
        && !v.is_empty()
        && let Ok(sealed) = seal_secret(v)
    {
        *opt = Some(sealed);
    }
}

fn unseal_opt(opt: &mut Option<String>) {
    if let Some(v) = opt.as_deref()
        && !v.is_empty()
    {
        *opt = Some(unseal_secret(v));
    }
}

fn seal_endpoint(ep: &mut ProxyEndpoint) {
    seal_opt(&mut ep.username);
    seal_opt(&mut ep.password);
}

fn unseal_endpoint(ep: &mut ProxyEndpoint) {
    unseal_opt(&mut ep.username);
    unseal_opt(&mut ep.password);
}

/// Returns a disk-safe clone of `StudioConfig` with every sensitive credential sealed at rest.
pub fn seal_config_for_disk(cfg: &StudioConfig) -> StudioConfig {
    let mut out = cfg.clone();
    if let Ok(s) = seal_secret(&out.api_token) {
        out.api_token = s;
    }
    if let Ok(s) = seal_secret(&out.alerts.webhook_url) {
        out.alerts.webhook_url = s;
    }
    if let Ok(s) = seal_secret(&out.alerts.telegram_chat_id) {
        out.alerts.telegram_chat_id = s;
    }
    if let Some(p) = out.upstream.primary.as_mut() {
        seal_endpoint(p);
    }
    if let Some(b) = out.upstream.backup.as_mut() {
        seal_endpoint(b);
    }
    for line in &mut out.lines {
        seal_endpoint(&mut line.exit);
        if let Some(j) = line.jump.as_mut() {
            seal_endpoint(j);
        }
        if let Some(ssh) = line.ssh_jump.as_mut() {
            seal_opt(&mut ssh.secret);
            seal_opt(&mut ssh.key_passphrase);
        }
        if let Some(sticky) = line.sticky_session.as_mut()
            && !sticky.template_username.is_empty()
            && let Ok(s) = seal_secret(&sticky.template_username)
        {
            sticky.template_username = s;
        }
        seal_opt(&mut line.lan_password);
    }
    seal_opt(&mut out.smart_router.lan_password);
    seal_opt(&mut out.remote_panel.signing_secret);
    seal_opt(&mut out.proxycheck_api_key);
    seal_opt(&mut out.ipqs_api_key);
    seal_opt(&mut out.sync_dir.passphrase);
    out
}

/// Restores all sealed credentials inside a loaded `StudioConfig` back into memory.
/// Regenerates a fresh non-empty `api_token` if unsealing failed (e.g. cross-user file copy)
/// so local API Bearer authentication can NEVER degrade to an empty-string comparison.
pub fn unseal_config_from_disk(mut cfg: StudioConfig) -> StudioConfig {
    cfg.api_token = unseal_secret(&cfg.api_token);
    if cfg.api_token.trim().is_empty() {
        cfg.api_token = format!("ast_{}", uuid::Uuid::new_v4().simple());
    }
    cfg.alerts.webhook_url = unseal_secret(&cfg.alerts.webhook_url);
    cfg.alerts.telegram_chat_id = unseal_secret(&cfg.alerts.telegram_chat_id);
    unseal_opt(&mut cfg.proxycheck_api_key);
    unseal_opt(&mut cfg.ipqs_api_key);
    unseal_opt(&mut cfg.sync_dir.passphrase);
    unseal_opt(&mut cfg.smart_router.lan_password);
    unseal_opt(&mut cfg.remote_panel.signing_secret);
    if let Some(p) = cfg.upstream.primary.as_mut() {
        unseal_endpoint(p);
    }
    if let Some(b) = cfg.upstream.backup.as_mut() {
        unseal_endpoint(b);
    }
    for line in &mut cfg.lines {
        unseal_endpoint(&mut line.exit);
        if let Some(j) = line.jump.as_mut() {
            unseal_endpoint(j);
        }
        if let Some(ssh) = line.ssh_jump.as_mut() {
            unseal_opt(&mut ssh.secret);
            unseal_opt(&mut ssh.key_passphrase);
        }
        if let Some(sticky) = line.sticky_session.as_mut()
            && !sticky.template_username.is_empty()
        {
            sticky.template_username = unseal_secret(&sticky.template_username);
        }
        unseal_opt(&mut line.lan_password);
    }
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FixedLineConfig, ProtectionMode};
    use anchor_gateway::{ChainMode, ProxyProtocol};

    #[test]
    fn regenerates_api_token_when_unseal_fails_or_blank() {
        let cfg = StudioConfig {
            api_token: "enc:dpapi:!!!corrupted_blob!!!".to_owned(),
            ..StudioConfig::default()
        };
        let restored = unseal_config_from_disk(cfg);
        assert!(restored.api_token.starts_with("ast_"));
        assert!(restored.api_token.len() > 16);
    }

    #[test]
    fn seals_all_sensitive_fields_and_roundtrips_cleanly() {
        let mut cfg = StudioConfig {
            api_token: "ast_super_secret_token".to_owned(),
            ..StudioConfig::default()
        };
        cfg.alerts.webhook_url = "https://open.feishu.cn/open-apis/bot/v2/hook/secret123".to_owned();
        cfg.alerts.telegram_chat_id = "-100987654321".to_owned();
        cfg.lines.push(FixedLineConfig {
            id: "l1".to_owned(),
            name: "US".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::UpstreamChain,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.10".to_owned(),
                port: 12321,
                username: Some("proxyuser".to_owned()),
                password: Some("proxypass_999".to_owned()),
            },
            lan_share: true,
            lan_username: Some("anchor".to_owned()),
            lan_password: Some("lan_pass_xyz".to_owned()),
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: None,
            locked_country_code: None,
            provider_name: None,
            expires_at: None,
            monthly_cost_usd: None,
            daily_traffic_limit_mb: None,
            pause_on_traffic_limit: true,
            billing_cycle_limit_gb: None,
            billing_cycle_reset_day: None,
            pause_on_cycle_limit: true,
            tags: Vec::new(),
            standby: false,
            domain_guard: anchor_gateway::LineDomainGuard::default(),
            sticky_session: Some(crate::model::StickySessionConfig {
                enabled: true,
                template_username: "user_secret_tpl-session-{session}".to_owned(),
                ttl_mins: 30,
                target_min_grade: "A".to_owned(),
                max_roll_attempts: 6,
                current_session_id: Some("abc123".to_owned()),
                started_at: None,
            }),
            auto_failover_standby: false,
            failover_consecutive_threshold: 3,
            created_at: None,
            note: String::new(),
        });
        cfg.smart_router.lan_password = Some("smart_lan_pw_999".to_owned());
        cfg.remote_panel.signing_secret = Some("panel_hmac_secret_666".to_owned());
        cfg.lines[0].ssh_jump = Some(crate::model::SshJumpConfig {
            host: "203.0.113.50".to_owned(),
            port: 22,
            username: "root".to_owned(),
            auth_method: crate::model::SshAuthMethod::Password,
            secret: Some("ssh_jump_secret_888".to_owned()),
            key_path: None,
            key_passphrase: Some("ssh_key_pass_777".to_owned()),
            via_local_proxy: true,
            expected_host_fingerprint: None,
        });

        let sealed = seal_config_for_disk(&cfg);
        let serialized = serde_json::to_string(&sealed).unwrap();

        assert!(!serialized.contains("ast_super_secret_token"));
        assert!(!serialized.contains("proxypass_999"));
        assert!(!serialized.contains("lan_pass_xyz"));
        assert!(!serialized.contains("smart_lan_pw_999"));
        assert!(!serialized.contains("panel_hmac_secret_666"));
        assert!(!serialized.contains("user_secret_tpl"));
        assert!(!serialized.contains("ssh_jump_secret_888"));
        assert!(!serialized.contains("ssh_key_pass_777"));
        assert!(!serialized.contains("hook/secret123"));
        assert!(!serialized.contains("-100987654321"));
        assert!(serialized.contains("enc:"));

        let restored = unseal_config_from_disk(sealed);
        assert_eq!(restored.api_token, "ast_super_secret_token");
        assert_eq!(
            restored.smart_router.lan_password.as_deref(),
            Some("smart_lan_pw_999")
        );
        assert_eq!(
            restored.remote_panel.signing_secret.as_deref(),
            Some("panel_hmac_secret_666")
        );
        assert_eq!(
            restored.lines[0]
                .sticky_session
                .as_ref()
                .map(|s| s.template_username.as_str()),
            Some("user_secret_tpl-session-{session}")
        );
        assert_eq!(
            restored.lines[0]
                .ssh_jump
                .as_ref()
                .and_then(|s| s.secret.as_deref()),
            Some("ssh_jump_secret_888")
        );
        assert_eq!(
            restored.lines[0]
                .ssh_jump
                .as_ref()
                .and_then(|s| s.key_passphrase.as_deref()),
            Some("ssh_key_pass_777")
        );
        assert_eq!(
            restored.alerts.webhook_url,
            "https://open.feishu.cn/open-apis/bot/v2/hook/secret123"
        );
        assert_eq!(restored.alerts.telegram_chat_id, "-100987654321");
        assert_eq!(
            restored.lines[0].exit.password.as_deref(),
            Some("proxypass_999")
        );
        assert_eq!(
            restored.lines[0].lan_password.as_deref(),
            Some("lan_pass_xyz")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn load_or_create_device_key_refuses_to_overwrite_corrupt_file() {
        let tmp = std::env::temp_dir().join(format!("anchor_key_test_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let key_path = tmp.join(".device.key");
        let original = b"12345";
        std::fs::write(&key_path, original).unwrap();
        let err = load_or_create_device_key_at(&key_path);
        assert!(err.is_err(), "corrupt key file must return Err");
        let after = std::fs::read(&key_path).unwrap();
        assert_eq!(after.as_slice(), original, "corrupt key file must not be overwritten");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
