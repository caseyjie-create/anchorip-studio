use crate::model::{DetectedOsProxy, UpstreamHealth, UpstreamSettings};
use anchor_gateway::{ProxyEndpoint, ProxyProtocol, UpstreamConfig};
use chrono::Utc;
use std::time::{Duration, Instant};

/// Strictly READ-ONLY detection of the OS current local proxy port.
/// AnchorIP Studio NEVER modifies system proxy settings or installs TUN drivers.
pub fn detect_os_local_proxy() -> DetectedOsProxy {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        if let Ok(key) = hkcu.open_subkey(key_path) {
            let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
            let raw: Option<String> = key.get_value("ProxyServer").ok();
            if enabled == 1
                && let Some(raw_str) = raw.clone()
                && let Some(ep) = parse_windows_proxy_server(&raw_str)
            {
                return DetectedOsProxy {
                    enabled: true,
                    endpoint: Some(ep),
                    raw: Some(raw_str),
                    source: "windows-registry-readonly".to_owned(),
                };
            }
            return DetectedOsProxy {
                enabled: false,
                endpoint: None,
                raw,
                source: "windows-registry-readonly".to_owned(),
            };
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("scutil").arg("--proxy").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            if let Some(ep) = parse_macos_scutil_proxy(&text) {
                return DetectedOsProxy {
                    enabled: true,
                    endpoint: Some(ep),
                    raw: None,
                    source: "macos-scutil-readonly".to_owned(),
                };
            }
        }
    }

    DetectedOsProxy {
        enabled: false,
        endpoint: None,
        raw: None,
        source: "none".to_owned(),
    }
}

#[cfg(windows)]
fn parse_windows_proxy_server(raw: &str) -> Option<ProxyEndpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Formats: "127.0.0.1:7897" OR "http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:7897"
    let mut picked: Option<(ProxyProtocol, &str)> = None;
    if trimmed.contains('=') {
        for part in trimmed.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                let k = k.trim().to_ascii_lowercase();
                if k == "https" || k == "http" {
                    picked = Some((ProxyProtocol::Http, v.trim()));
                    break;
                }
                if k == "socks" && picked.is_none() {
                    picked = Some((ProxyProtocol::Socks5, v.trim()));
                }
            }
        }
    } else {
        let s = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .unwrap_or(trimmed);
        picked = Some((ProxyProtocol::Http, s));
    }

    let (protocol, hostport) = picked?;
    let (host, port_str) = hostport.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    let host = host.trim();
    if host.is_empty() || port == 0 {
        return None;
    }
    Some(ProxyEndpoint {
        protocol,
        host: host.to_owned(),
        port,
        username: None,
        password: None,
    })
}

#[cfg(target_os = "macos")]
fn parse_macos_scutil_proxy(output: &str) -> Option<ProxyEndpoint> {
    let mut http_enable = false;
    let mut http_host = None;
    let mut http_port = None;
    let mut socks_enable = false;
    let mut socks_host = None;
    let mut socks_port = None;

    for line in output.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "HTTPEnable" => http_enable = val == "1",
            "HTTPProxy" => http_host = Some(val.to_owned()),
            "HTTPPort" => http_port = val.parse::<u16>().ok(),
            "SOCKSEnable" => socks_enable = val == "1",
            "SOCKSProxy" => socks_host = Some(val.to_owned()),
            "SOCKSPort" => socks_port = val.parse::<u16>().ok(),
            _ => {}
        }
    }

    if http_enable
        && let (Some(host), Some(port)) = (http_host, http_port)
    {
        return Some(ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host,
            port,
            username: None,
            password: None,
        });
    }
    if socks_enable
        && let (Some(host), Some(port)) = (socks_host, socks_port)
    {
        return Some(ProxyEndpoint {
            protocol: ProxyProtocol::Socks5,
            host,
            port,
            username: None,
            password: None,
        });
    }
    None
}

pub fn resolve_effective_upstream(settings: &UpstreamSettings) -> (DetectedOsProxy, UpstreamConfig) {
    let detected = detect_os_local_proxy();
    let primary = if settings.auto_detect {
        detected.endpoint.clone().or_else(|| settings.primary.clone())
    } else {
        settings.primary.clone()
    };
    let backup = settings.backup.clone();
    (detected, UpstreamConfig { primary, backup })
}

/// Stage-1 Upstream Health Probe: verifies whether the local upstream proxy is alive,
/// can reach the internet, measures its latency, and detects upstream region drift.
pub async fn probe_upstream(
    settings: &UpstreamSettings,
    previous_country_code: Option<String>,
) -> UpstreamHealth {
    let (detected, effective) = resolve_effective_upstream(settings);
    let checked_at = Utc::now();

    let candidates: Vec<(&str, &ProxyEndpoint)> = [
        effective.primary.as_ref().map(|e| ("primary", e)),
        effective.backup.as_ref().map(|e| ("backup", e)),
    ]
    .into_iter()
    .flatten()
    .collect();

    if candidates.is_empty() {
        return UpstreamHealth {
            detected_os_proxy: detected,
            effective_primary: effective.primary,
            effective_backup: effective.backup,
            active_slot: None,
            reachable: false,
            exit_ip: None,
            country: None,
            country_code: None,
            city: None,
            latency_ms: None,
            region_drifted: false,
            previous_country_code,
            checked_at,
            error: Some("未检测到本机上游代理端口，可手动填写或使用直连静态代理模式".to_owned()),
        };
    }

    let mut last_err = None;
    for (slot, ep) in candidates {
        match probe_single_endpoint(ep).await {
            Ok((ip, country, cc, city, latency_ms)) => {
                let baseline_cc = settings
                    .expected_country_code
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or(previous_country_code.as_deref());
                let region_drifted = match (baseline_cc, cc.as_deref()) {
                    (Some(prev), Some(curr)) => !prev.eq_ignore_ascii_case(curr),
                    _ => false,
                };
                return UpstreamHealth {
                    detected_os_proxy: detected,
                    effective_primary: effective.primary,
                    effective_backup: effective.backup,
                    active_slot: Some(slot.to_owned()),
                    reachable: true,
                    exit_ip: Some(ip),
                    country,
                    country_code: cc,
                    city,
                    latency_ms: Some(latency_ms),
                    region_drifted,
                    previous_country_code,
                    checked_at,
                    error: None,
                };
            }
            Err(err) => {
                last_err = Some(format!("{slot} ({}): {err}", ep.redacted_label()));
            }
        }
    }

    UpstreamHealth {
        detected_os_proxy: detected,
        effective_primary: effective.primary,
        effective_backup: effective.backup,
        active_slot: None,
        reachable: false,
        exit_ip: None,
        country: None,
        country_code: None,
        city: None,
        latency_ms: None,
        region_drifted: false,
        previous_country_code,
        checked_at,
        error: last_err,
    }
}

async fn probe_single_endpoint(
    ep: &ProxyEndpoint,
) -> anyhow::Result<(String, Option<String>, Option<String>, Option<String>, u64)> {
    let scheme = match ep.protocol {
        ProxyProtocol::Http => "http",
        ProxyProtocol::Socks5 => "socks5h",
    };
    let proxy_url = format!("{scheme}://{}:{}", ep.host.trim(), ep.port);
    let mut proxy = reqwest::Proxy::all(&proxy_url)?;
    if let Some(u) = ep.username.as_deref().filter(|s| !s.is_empty()) {
        proxy = proxy.basic_auth(u, ep.password.as_deref().unwrap_or(""));
    }
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(10))
        .build()?;

    let start = Instant::now();
    let resp: serde_json::Value = client
        .get("https://ipwho.is/")
        .send()
        .await?
        .json()
        .await?;
    let elapsed = start.elapsed().as_millis() as u64;

    let ip = resp
        .get("ip")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned())
        .ok_or_else(|| anyhow::anyhow!("上游探测未返回公网 IP"))?;
    let country = resp
        .get("country")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());
    let cc = resp
        .get("country_code")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());
    let city = resp
        .get("city")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());

    Ok((ip, country, cc, city, elapsed))
}
