use crate::model::{FixedLineConfig, GuardEvent, ProbeReport, ProtectionMode, StudioConfig};
use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

pub fn data_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    #[cfg(target_os = "macos")]
    let base = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join("Library/Application Support"))
        .unwrap_or_else(|| PathBuf::from("."));
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));

    let dir = base.join("AnchorIPStudio");
    fs::create_dir_all(&dir).with_context(|| format!("无法创建配置目录: {}", dir.display()))?;
    Ok(dir)
}

pub fn profiles_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("browser-profiles");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn atomic_write_json<T: serde::Serialize>(path: &PathBuf, value: &T) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    let text = serde_json::to_string_pretty(value)?;
    fs::write(&tmp, text)?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load_config() -> StudioConfig {
    let Ok(dir) = data_dir() else {
        return StudioConfig::default();
    };
    let path = dir.join("config.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        let cfg = StudioConfig::default();
        let sealed = crate::secrets::seal_config_for_disk(&cfg);
        let _ = atomic_write_json(&path, &sealed);
        return cfg;
    };
    let parsed: StudioConfig = serde_json::from_str(&raw).unwrap_or_default();
    let raw_token = parsed.api_token.clone();
    let unsealed = crate::secrets::unseal_config_from_disk(parsed);
    // Persist regenerated token if original token was missing or undecryptable
    if raw_token.trim().is_empty()
        || ((raw_token.starts_with("enc:dpapi:") || raw_token.starts_with("enc:local:"))
            && crate::secrets::unseal_secret(&raw_token).is_empty())
    {
        let sealed = crate::secrets::seal_config_for_disk(&unsealed);
        let _ = atomic_write_json(&path, &sealed);
    }
    unsealed
}

pub fn save_config(cfg: &StudioConfig) -> Result<()> {
    let path = data_dir()?.join("config.json");
    let sealed = crate::secrets::seal_config_for_disk(cfg);
    atomic_write_json(&path, &sealed)
}

pub fn load_probes() -> HashMap<String, ProbeReport> {
    let Ok(dir) = data_dir() else {
        return HashMap::new();
    };
    let path = dir.join("probes.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_probes(probes: &HashMap<String, ProbeReport>) -> Result<()> {
    let path = data_dir()?.join("probes.json");
    atomic_write_json(&path, probes)
}

pub fn load_events() -> Vec<GuardEvent> {
    let Ok(dir) = data_dir() else {
        return Vec::new();
    };
    let path = dir.join("events.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_events(events: &[GuardEvent]) -> Result<()> {
    let path = data_dir()?.join("events.json");
    atomic_write_json(&path, &events)
}

#[allow(dead_code)]
pub fn next_free_port(existing: &[FixedLineConfig]) -> u16 {
    next_free_port_excluding(existing, &[anchor_gateway::DEFAULT_SMART_ROUTER_PORT, 18198, 18199])
}

pub fn next_free_port_excluding(existing: &[FixedLineConfig], reserved: &[u16]) -> u16 {
    let mut used: HashSet<u16> = existing.iter().map(|l| l.local_port).collect();
    for &p in reserved {
        if p > 0 {
            used.insert(p);
        }
    }
    (18101..=18999)
        .find(|p| !used.contains(p))
        .unwrap_or(18101)
}

/// Parses common residential proxy formats line-by-line:
/// - `socks5://user:pass@host:port#Label`
/// - `http://user:pass@host:port`
/// - `host:port:user:pass`
/// - `host:port`
/// - `user:pass@host:port`
pub fn parse_batch_proxy_lines(
    input: &str,
    existing: &[FixedLineConfig],
    default_chain_mode: ChainMode,
    standby: bool,
) -> Vec<(String, FixedLineConfig)> {
    let mut used: HashSet<u16> = existing
        .iter()
        .filter(|l| !l.standby && l.local_port > 0)
        .map(|l| l.local_port)
        .collect();
    // Never auto-allocate AnchorIP reserved control/router ports during batch import
    used.insert(18100);
    used.insert(18198);
    used.insert(18199);
    let mut result = Vec::new();

    for (idx, raw_line) in input.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((endpoint, label)) = parse_single_proxy(trimmed) else {
            continue;
        };
        let port = if standby {
            0
        } else {
            let p = (18101..=18999)
                .find(|p| !used.contains(p))
                .unwrap_or(18101);
            used.insert(p);
            p
        };

        let name = label.unwrap_or_else(|| format!("专线 #{:02}", existing.len() + idx + 1));
        result.push((
            trimmed.to_owned(),
            FixedLineConfig {
                id: format!("line_{}", &Uuid::new_v4().simple().to_string()[..10]),
                name,
                region_tag: String::new(),
                local_port: port,
                enabled: true,
                chain_mode: default_chain_mode,
                jump: None,
                ssh_jump: None,
                exit: endpoint,
                lan_share: false,
                lan_username: None,
                lan_password: None,
                manual_paused: false,
                quota_paused: false,
                protection_mode: ProtectionMode::AlertOnly,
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
                standby,
                domain_guard: anchor_gateway::LineDomainGuard::default(),
                sticky_session: None,
                auto_failover_standby: false,
                failover_consecutive_threshold: 3,
                created_at: Some(chrono::Utc::now()),
                note: String::new(),
            },
        ));
    }

    result
}

pub fn percent_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_single_proxy(raw: &str) -> Option<(ProxyEndpoint, Option<String>)> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }

    let mut protocol = ProxyProtocol::Socks5;
    if let Some(rest) = s
        .strip_prefix("socks5h://")
        .or_else(|| s.strip_prefix("socks5://"))
        .or_else(|| s.strip_prefix("socks://"))
    {
        protocol = ProxyProtocol::Socks5;
        s = rest;
    } else if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        protocol = ProxyProtocol::Http;
        s = rest;
    }

    // Case 1: user:pass@host:port[#Label] — split `@` BEFORE `#` so raw `#` inside passwords is preserved!
    if let Some((auth, after_at)) = s.rsplit_once('@') {
        let (mut hostport, label) = match after_at.split_once('#') {
            Some((hp, lbl)) => {
                let clean_lbl = percent_decode_str(lbl.trim());
                (
                    hp.trim(),
                    if clean_lbl.is_empty() { None } else { Some(clean_lbl) },
                )
            }
            None => (after_at.trim(), None),
        };
        hostport = hostport.trim_end_matches('/');
        let (host, port_s) = hostport.rsplit_once(':')?;
        let port = port_s.trim().parse::<u16>().ok()?;
        let clean_host = host.trim().trim_matches(['[', ']']);
        if clean_host.is_empty() || port == 0 {
            return None;
        }
        let (user, pass) = match auth.split_once(':') {
            Some((u, p)) => (
                Some(percent_decode_str(u)),
                Some(percent_decode_str(p)),
            ),
            None => (Some(percent_decode_str(auth)), None),
        };
        return Some((
            ProxyEndpoint {
                protocol,
                host: clean_host.to_owned(),
                port,
                username: user,
                password: pass,
            },
            label,
        ));
    }

    // Case 2: IPv6 without `@` -> [2001:db8::1]:1080[#Label]
    if let Some(rest) = s.strip_prefix('[')
        && let Some((v6_host, after_bracket)) = rest.split_once(']')
    {
        let (port_part, label) = match after_bracket.split_once('#') {
            Some((p, lbl)) => (
                p.trim().trim_end_matches('/'),
                (!lbl.trim().is_empty()).then(|| percent_decode_str(lbl.trim())),
            ),
            None => (after_bracket.trim().trim_end_matches('/'), None),
        };
        let port_s = port_part.strip_prefix(':')?;
        let port = port_s.parse::<u16>().ok()?;
        if v6_host.trim().is_empty() || port == 0 {
            return None;
        }
        return Some((
            ProxyEndpoint {
                protocol,
                host: v6_host.trim().to_owned(),
                port,
                username: None,
                password: None,
            },
            label,
        ));
    }

    // Case 3: host:port[#Label] OR host:port:user:pass [ #Label]
    let (core, ws_label) = match s.find(" #").or_else(|| s.find("\t#")) {
        Some(idx) => {
            let lbl = s[idx + 2..].trim();
            (
                s[..idx].trim(),
                (!lbl.is_empty()).then(|| percent_decode_str(lbl)),
            )
        }
        None => (s, None),
    };

    let parts: Vec<&str> = core.split(':').collect();
    if parts.len() == 2 {
        let (port_raw, inline_label) = match parts[1].split_once('#') {
            Some((p, lbl)) => (
                p.trim().trim_end_matches('/'),
                (!lbl.trim().is_empty()).then(|| percent_decode_str(lbl.trim())),
            ),
            None => (parts[1].trim().trim_end_matches('/'), None),
        };
        let port = port_raw.parse::<u16>().ok()?;
        let host = parts[0].trim();
        if host.is_empty() || port == 0 {
            return None;
        }
        return Some((
            ProxyEndpoint {
                protocol,
                host: host.to_owned(),
                port,
                username: None,
                password: None,
            },
            inline_label.or(ws_label),
        ));
    }
    if parts.len() >= 4
        && let Ok(port) = parts[1].trim().parse::<u16>()
    {
        let host = parts[0].trim();
        if host.is_empty() || port == 0 {
            return None;
        }
        let user = percent_decode_str(parts[2]);
        let pass = percent_decode_str(&parts[3..].join(":"));
        return Some((
            ProxyEndpoint {
                protocol,
                host: host.to_owned(),
                port,
                username: Some(user),
                password: Some(pass),
            },
            ws_label,
        ));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwords_with_hash_at_colon_and_percent_encoding() {
        let (ep1, lbl1) =
            parse_single_proxy("socks5://user:p#ss@w0rd@203.0.113.18:12321#美国01").unwrap();
        assert_eq!(ep1.host, "203.0.113.18");
        assert_eq!(ep1.port, 12321);
        assert_eq!(ep1.username.as_deref(), Some("user"));
        assert_eq!(ep1.password.as_deref(), Some("p#ss@w0rd"));
        assert_eq!(lbl1.as_deref(), Some("美国01"));

        let (ep2, _) =
            parse_single_proxy("http://acct%40corp.com:p%23ss%3A99@198.51.100.8:8080").unwrap();
        assert_eq!(ep2.protocol, ProxyProtocol::Http);
        assert_eq!(ep2.username.as_deref(), Some("acct@corp.com"));
        assert_eq!(ep2.password.as_deref(), Some("p#ss:99"));

        let (ep3, lbl3) = parse_single_proxy("198.51.100.42:12322:u1:p#ss:word #日本02").unwrap();
        assert_eq!(ep3.host, "198.51.100.42");
        assert_eq!(ep3.password.as_deref(), Some("p#ss:word"));
        assert_eq!(lbl3.as_deref(), Some("日本02"));

        let (ep4, lbl4) = parse_single_proxy("socks5://[2001:db8::1]:1080#IPv6").unwrap();
        assert_eq!(ep4.host, "2001:db8::1");
        assert_eq!(ep4.port, 1080);
        assert_eq!(lbl4.as_deref(), Some("IPv6"));

        let sb = parse_batch_proxy_lines(
            "socks5://203.0.113.10:1080#SB1\nsocks5://203.0.113.11:1080#SB2",
            &[],
            ChainMode::Direct,
            true,
        );
        assert_eq!(sb.len(), 2);
        assert!(sb[0].1.standby && sb[0].1.local_port == 0);
        assert!(sb[1].1.standby && sb[1].1.local_port == 0);

        let live = parse_batch_proxy_lines(
            "socks5://203.0.113.12:1080#L1",
            &[sb[0].1.clone()],
            ChainMode::Direct,
            false,
        );
        assert_eq!(live[0].1.local_port, 18101);
    }
}
