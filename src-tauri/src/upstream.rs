use crate::model::{DetectedOsProxy, UpstreamHealth, UpstreamSettings};
use anchor_gateway::{ProxyEndpoint, ProxyProtocol, UpstreamConfig};
use chrono::Utc;
use parking_lot::RwLock;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Well-known loopback local proxy ports probed strictly READ-ONLY when OS system proxy is OFF
/// (e.g. when the user runs a TUN virtual adapter or per-app routing without enabling OS system proxy).
/// AnchorIP Studio's own reserved range (`18100..=18999`) is strictly excluded to prevent self-loops.
const COMMON_LOOPBACK_PROXY_PORTS: &[u16] = &[
    7897, 7890, 17897, 17890, 17900, 10808, 10809, 7898, 7891, 2080, 20171, 6153, 6152, 1080,
];

fn cached_loopback_proxy() -> &'static RwLock<Option<ProxyEndpoint>> {
    static CACHE: OnceLock<RwLock<Option<ProxyEndpoint>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(None))
}

pub fn clear_cached_loopback_proxy() {
    *cached_loopback_proxy().write() = None;
}

fn sanitize_upstream_endpoint(ep: Option<ProxyEndpoint>, excluded_ports: &[u16]) -> Option<ProxyEndpoint> {
    let ep = ep?;
    if is_loopback_host(&ep.host) && is_studio_reserved_or_excluded(ep.port, excluded_ports) {
        return None;
    }
    Some(ep)
}

fn is_studio_reserved_or_excluded(port: u16, excluded_ports: &[u16]) -> bool {
    port == 0 || (18100..=18999).contains(&port) || excluded_ports.contains(&port)
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim();
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1" || h == "[::1]"
}

/// Strictly READ-ONLY detection of the OS system proxy setting (`ProxyEnable` / `scutil --proxy`).
/// AnchorIP Studio NEVER modifies system proxy settings or installs TUN drivers.
fn detect_os_system_proxy_only() -> DetectedOsProxy {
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
                && !is_studio_reserved_or_excluded(ep.port, &[])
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
            if let Some(ep) = parse_macos_scutil_proxy(&text)
                && !is_studio_reserved_or_excluded(ep.port, &[])
            {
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

#[cfg(any(windows, test))]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopbackSniff {
    Socks5Verified,
    TcpOpenMaybeHttp,
}

async fn sniff_loopback_port(port: u16) -> Option<LoopbackSniff> {
    let mut stream = timeout(
        Duration::from_millis(140),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .ok()?
    .ok()?;
    let _ = stream.set_nodelay(true);

    // 1. Non-intrusive RFC 1928 No-Auth greeting (never dials any remote host).
    if timeout(Duration::from_millis(110), stream.write_all(&[0x05, 0x01, 0x00]))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        let mut reply = [0u8; 2];
        if timeout(Duration::from_millis(110), stream.read_exact(&mut reply))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            if reply[0] == 0x05 && reply[1] == 0x00 {
                return Some(LoopbackSniff::Socks5Verified);
            }
            if &reply == b"HT" {
                return Some(LoopbackSniff::TcpOpenMaybeHttp);
            }
        }
    }
    drop(stream);

    // 2. Non-dialing HTTP/1.1 probe so non-HTTP silent local daemons are never fed into witness probes.
    let mut http_stream = timeout(
        Duration::from_millis(120),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .ok()?
    .ok()?;
    let _ = http_stream.set_nodelay(true);
    if timeout(
        Duration::from_millis(100),
        http_stream.write_all(b"OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    )
    .await
    .is_ok_and(|r| r.is_ok())
    {
        let mut head = [0u8; 5];
        if timeout(Duration::from_millis(120), http_stream.read_exact(&mut head))
            .await
            .is_ok_and(|r| r.is_ok())
            && head.eq_ignore_ascii_case(b"HTTP/")
        {
            return Some(LoopbackSniff::TcpOpenMaybeHttp);
        }
    }
    None
}

/// Discovers open loopback local proxy candidates in priority order when OS system proxy is OFF.
async fn discover_loopback_candidates(
    raw_registry_proxy: Option<&str>,
    excluded_ports: &[u16],
) -> Vec<ProxyEndpoint> {
    let mut ordered_ports: Vec<u16> = Vec::new();
    let mut seen = HashSet::new();

    #[cfg(any(windows, test))]
    if let Some(raw) = raw_registry_proxy
        && let Some(ep) = parse_windows_proxy_server(raw)
        && is_loopback_host(&ep.host)
        && !is_studio_reserved_or_excluded(ep.port, excluded_ports)
        && seen.insert(ep.port)
    {
        ordered_ports.push(ep.port);
    }
    #[cfg(not(any(windows, test)))]
    let _ = raw_registry_proxy;

    if let Some(prev) = cached_loopback_proxy().read().as_ref()
        && !is_studio_reserved_or_excluded(prev.port, excluded_ports)
        && seen.insert(prev.port)
    {
        ordered_ports.push(prev.port);
    }

    for &port in COMMON_LOOPBACK_PROXY_PORTS {
        if !is_studio_reserved_or_excluded(port, excluded_ports) && seen.insert(port) {
            ordered_ports.push(port);
        }
    }

    let mut handles = Vec::with_capacity(ordered_ports.len());
    for port in ordered_ports {
        handles.push(tokio::spawn(async move {
            sniff_loopback_port(port).await.map(|kind| (port, kind))
        }));
    }

    let mut socks_verified = Vec::new();
    let mut http_candidates = Vec::new();
    for h in handles {
        if let Ok(Some((port, kind))) = h.await {
            match kind {
                LoopbackSniff::Socks5Verified => socks_verified.push(ProxyEndpoint {
                    protocol: ProxyProtocol::Socks5,
                    host: "127.0.0.1".to_owned(),
                    port,
                    username: None,
                    password: None,
                }),
                LoopbackSniff::TcpOpenMaybeHttp => http_candidates.push(ProxyEndpoint {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_owned(),
                    port,
                    username: None,
                    password: None,
                }),
            }
        }
    }

    // Prefer protocol-verified SOCKS5/Mixed ports ahead of raw TCP ports (which still require
    // an end-to-end HTTPS CONNECT witness check before ever being promoted).
    socks_verified.extend(http_candidates);
    socks_verified
}

pub fn resolve_effective_upstream(settings: &UpstreamSettings) -> (DetectedOsProxy, UpstreamConfig) {
    resolve_effective_upstream_with_exclusions(settings, &[])
}

/// Lightweight read-only discovery of candidate local upstream proxies for background telemetry /
/// radar failover when the initial boot-time check ran before the user started their local proxy.
pub async fn discover_quick_fallback_proxies(
    settings: &UpstreamSettings,
    excluded_ports: &[u16],
) -> Vec<ProxyEndpoint> {
    let (os_only, effective) = resolve_effective_upstream_with_exclusions(settings, excluded_ports);
    let mut out = Vec::new();
    if let Some(p) = effective.primary {
        out.push(p);
    }
    if let Some(b) = effective.backup
        && !out.contains(&b)
    {
        out.push(b);
    }
    if out.is_empty() && settings.auto_detect {
        for cand in discover_loopback_candidates(os_only.raw.as_deref(), excluded_ports)
            .await
            .into_iter()
            .take(3)
        {
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

pub fn resolve_effective_upstream_with_exclusions(
    settings: &UpstreamSettings,
    excluded_ports: &[u16],
) -> (DetectedOsProxy, UpstreamConfig) {
    let os_only = detect_os_system_proxy_only();
    let detected = if os_only.enabled && os_only.endpoint.is_some() {
        os_only.clone()
    } else if settings.auto_detect && settings.primary.is_none() {
        if let Some(ep) = cached_loopback_proxy().read().clone() {
            DetectedOsProxy {
                enabled: true,
                raw: os_only.raw.clone(),
                endpoint: Some(ep),
                source: "loopback-port-readonly".to_owned(),
            }
        } else {
            os_only.clone()
        }
    } else {
        os_only.clone()
    };

    // Priority when `auto_detect == true`:
    // 1) Explicit OS system proxy (`ProxyEnable == 1` / `scutil`),
    // 2) User's explicit manual `settings.primary`,
    // 3) Read-only TUN loopback port discovery fallback (only when `settings.primary` is unset).
    let raw_primary = if settings.auto_detect {
        sanitize_upstream_endpoint(os_only.endpoint, excluded_ports)
            .or_else(|| sanitize_upstream_endpoint(settings.primary.clone(), excluded_ports))
            .or_else(|| sanitize_upstream_endpoint(detected.endpoint.clone(), excluded_ports))
    } else {
        sanitize_upstream_endpoint(settings.primary.clone(), excluded_ports)
    };
    let backup = sanitize_upstream_endpoint(settings.backup.clone(), excluded_ports);
    (
        detected,
        UpstreamConfig {
            primary: raw_primary,
            backup,
        },
    )
}

/// Stage-1 Upstream Health Probe: verifies whether the local upstream proxy is alive,
/// can reach the internet across multiple independent witnesses, measures latency,
/// falls back to read-only loopback proxy discovery in TUN mode, and checks direct connectivity.
pub async fn probe_upstream_with_exclusions(
    settings: &UpstreamSettings,
    previous_country_code: Option<String>,
    excluded_ports: &[u16],
) -> UpstreamHealth {
    let os_only = detect_os_system_proxy_only();
    if (os_only.enabled && os_only.endpoint.is_some())
        || !settings.auto_detect
        || settings.primary.is_some()
    {
        // Clear any cached loopback fallback whenever OS proxy is ON, auto-detect is OFF,
        // or the user explicitly configured a manual primary upstream.
        clear_cached_loopback_proxy();
    } else {
        // OS system proxy is OFF & no manual primary is set (common in TUN mode):
        // discover live loopback proxy ports read-only.
        let candidates = discover_loopback_candidates(os_only.raw.as_deref(), excluded_ports).await;
        let mut verified_loopback = None;
        for ep in candidates.into_iter().take(3) {
            if let Ok(hit) = probe_single_endpoint(&ep).await {
                *cached_loopback_proxy().write() = Some(ep.clone());
                verified_loopback = Some((ep, hit));
                break;
            }
        }
        if let Some((ep, hit)) = verified_loopback {
            let checked_at = Utc::now();
            let detected = DetectedOsProxy {
                enabled: true,
                endpoint: Some(ep.clone()),
                raw: os_only.raw,
                source: "loopback-port-readonly".to_owned(),
            };
            let baseline_cc = settings
                .expected_country_code
                .as_deref()
                .filter(|s| !s.is_empty())
                .or(previous_country_code.as_deref());
            let region_drifted = match (baseline_cc, hit.country_code.as_deref()) {
                (Some(prev), Some(curr)) => !prev.eq_ignore_ascii_case(curr),
                _ => false,
            };
            return UpstreamHealth {
                detected_os_proxy: detected,
                effective_primary: Some(ep),
                effective_backup: sanitize_upstream_endpoint(settings.backup.clone(), excluded_ports),
                active_slot: Some("primary".to_owned()),
                reachable: true,
                direct_online: true,
                direct_country_code: hit.country_code.clone(),
                direct_latency_ms: Some(hit.latency_ms),
                probe_source: Some(hit.source),
                exit_ip: Some(hit.ip),
                country: hit.country,
                country_code: hit.country_code,
                city: hit.city,
                latency_ms: Some(hit.latency_ms),
                region_drifted,
                previous_country_code,
                checked_at,
                error: None,
            };
        }
        clear_cached_loopback_proxy();
    }

    let (detected, effective) = resolve_effective_upstream_with_exclusions(settings, excluded_ports);
    let checked_at = Utc::now();

    let candidates: Vec<(&str, &ProxyEndpoint)> = [
        effective.primary.as_ref().map(|e| ("primary", e)),
        effective.backup.as_ref().map(|e| ("backup", e)),
    ]
    .into_iter()
    .flatten()
    .collect();

    if candidates.is_empty() {
        let direct = probe_direct_connectivity().await;
        let err_msg = if direct.is_some() {
            "本机已直接联网（TUN / 无系统代理端口），直连专线可直接使用；两跳专线可手动指定本地代理端口或切为直连模式".to_owned()
        } else {
            "未检测到本机上游代理端口，可手动填写或使用直连静态代理模式".to_owned()
        };
        return UpstreamHealth {
            detected_os_proxy: detected,
            effective_primary: effective.primary,
            effective_backup: effective.backup,
            active_slot: None,
            reachable: false,
            direct_online: direct.is_some(),
            direct_country_code: direct.as_ref().and_then(|d| d.0.clone()),
            direct_latency_ms: direct.as_ref().map(|d| d.1),
            probe_source: direct.as_ref().map(|d| d.2.clone()),
            exit_ip: None,
            country: None,
            country_code: None,
            city: None,
            latency_ms: None,
            region_drifted: false,
            previous_country_code,
            checked_at,
            error: Some(err_msg),
        };
    }

    let mut last_err = None;
    for (slot, ep) in candidates {
        match probe_single_endpoint(ep).await {
            Ok(hit) => {
                let baseline_cc = settings
                    .expected_country_code
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or(previous_country_code.as_deref());
                let region_drifted = match (baseline_cc, hit.country_code.as_deref()) {
                    (Some(prev), Some(curr)) => !prev.eq_ignore_ascii_case(curr),
                    _ => false,
                };
                return UpstreamHealth {
                    detected_os_proxy: detected,
                    effective_primary: effective.primary,
                    effective_backup: effective.backup,
                    active_slot: Some(slot.to_owned()),
                    reachable: true,
                    direct_online: true,
                    direct_country_code: hit.country_code.clone(),
                    direct_latency_ms: Some(hit.latency_ms),
                    probe_source: Some(hit.source),
                    exit_ip: Some(hit.ip),
                    country: hit.country,
                    country_code: hit.country_code,
                    city: hit.city,
                    latency_ms: Some(hit.latency_ms),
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

    let direct = probe_direct_connectivity().await;
    UpstreamHealth {
        detected_os_proxy: detected,
        effective_primary: effective.primary,
        effective_backup: effective.backup,
        active_slot: None,
        reachable: false,
        direct_online: direct.is_some(),
        direct_country_code: direct.as_ref().and_then(|d| d.0.clone()),
        direct_latency_ms: direct.as_ref().map(|d| d.1),
        probe_source: direct.as_ref().map(|d| d.2.clone()),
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

struct WitnessHit {
    ip: String,
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
    latency_ms: u64,
    source: String,
}

const UPSTREAM_WITNESSES: &[(&str, &str)] = &[
    ("ipwho.is", "https://ipwho.is/"),
    ("ipinfo.io", "https://ipinfo.io/json"),
    ("api.anchor-ip.cc", "https://api.anchor-ip.cc/api/v1/ip-echo"),
    ("ipify.org", "https://api.ipify.org?format=json"),
];

pub(crate) type ParsedWitnessGeo = (String, Option<String>, Option<String>, Option<String>);

pub(crate) fn parse_witness_ip_json(resp: &serde_json::Value) -> Option<ParsedWitnessGeo> {
    if resp.get("success").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let ip_raw = resp
        .get("ip")
        .or_else(|| resp.get("query"))
        .and_then(|v| v.as_str())?
        .trim();
    if ip_raw.parse::<IpAddr>().is_err() {
        return None;
    }

    let raw_country = resp
        .get("country")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_cc = resp
        .get("country_code")
        .or_else(|| resp.get("countryCode"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| s.len() == 2)
        .map(|s| s.to_ascii_uppercase());

    // `ipinfo.io/json` puts the 2-letter ISO code in `"country"` (`"US"`), whereas `ipwho.is`
    // puts the full country name in `"country"` (`"United States"`) and `"US"` in `"country_code"`.
    let (country, country_code) = match (raw_country, explicit_cc) {
        (Some(c), Some(cc)) => (Some(c.to_owned()), Some(cc)),
        (Some(c), None) if c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()) => {
            let up = c.to_ascii_uppercase();
            (Some(up.clone()), Some(up))
        }
        (Some(c), None) => (Some(c.to_owned()), None),
        (None, Some(cc)) => (Some(cc.clone()), Some(cc)),
        (None, None) => (None, None),
    };

    let city = resp
        .get("city")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Some((ip_raw.to_owned(), country, country_code, city))
}

async fn probe_single_endpoint(ep: &ProxyEndpoint) -> anyhow::Result<WitnessHit> {
    // Fast pre-check that the local/upstream proxy TCP port is actually listening so a closed port
    // fails in <300ms instead of cascading across 4 external witnesses.
    let connect_budget = if is_loopback_host(&ep.host) {
        Duration::from_millis(350)
    } else {
        Duration::from_secs(3)
    };
    match timeout(connect_budget, TcpStream::connect((ep.host.trim(), ep.port))).await {
        Ok(Ok(s)) => drop(s),
        Ok(Err(err)) => return Err(anyhow::anyhow!("代理端口未监听或拒绝连接: {err}")),
        Err(_) => return Err(anyhow::anyhow!("代理端口连接超时")),
    }

    let proxy = crate::alerts::build_reqwest_proxy(ep)?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(3))
        .build()?;

    let cascade = async {
        let mut last_err = None;
        for &(label, url) in UPSTREAM_WITNESSES {
            let start = Instant::now();
            match client.get(url).send().await {
                Ok(http_resp) => {
                    if !http_resp.status().is_success() {
                        last_err = Some(format!("{label} HTTP {}", http_resp.status()));
                        continue;
                    }
                    match http_resp.json::<serde_json::Value>().await {
                        Ok(json) => {
                            if let Some((ip, country, country_code, city)) =
                                parse_witness_ip_json(&json)
                            {
                                return Ok(WitnessHit {
                                    ip,
                                    country,
                                    country_code,
                                    city,
                                    latency_ms: start.elapsed().as_millis() as u64,
                                    source: label.to_owned(),
                                });
                            }
                            last_err = Some(format!("{label} 未返回有效公网 IP"));
                        }
                        Err(err) => {
                            last_err = Some(format!("{label} 解析失败: {err}"));
                        }
                    }
                }
                Err(err) => {
                    last_err = Some(format!("{label} 连接失败: {err}"));
                }
            }
        }
        Err(anyhow::anyhow!(
            "{}",
            last_err.unwrap_or_else(|| "上游探测未返回公网 IP".to_owned())
        ))
    };

    timeout(Duration::from_secs(7), cascade)
        .await
        .map_err(|_| anyhow::anyhow!("上游连通性探测超时"))?
}

/// Checks whether the machine itself has working internet reachability (e.g. TUN adapter, soft router,
/// or direct broadband) WITHOUT storing or exposing the user's non-proxy public IP.
async fn probe_direct_connectivity() -> Option<(Option<String>, u64, String)> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .ok()?;

    for &(label, url) in &[
        ("api.anchor-ip.cc", "https://api.anchor-ip.cc/api/v1/ip-echo"),
        ("ipwho.is", "https://ipwho.is/"),
        ("ipinfo.io", "https://ipinfo.io/json"),
    ] {
        let start = Instant::now();
        if let Ok(resp) = client.get(url).send().await
            && resp.status().is_success()
            && let Ok(json) = resp.json::<serde_json::Value>().await
            && let Some((_ip, _country, cc, _city)) = parse_witness_ip_json(&json)
        {
            return Some((cc, start.elapsed().as_millis() as u64, label.to_owned()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_parser_handles_rate_limited_ipwho_and_ipinfo_iso_country() {
        let rate_limited = serde_json::json!({
            "success": false,
            "message": "You've hit the monthly limit"
        });
        assert!(
            parse_witness_ip_json(&rate_limited).is_none(),
            "rate-limited ipwho.is payload must trigger failover to next witness"
        );

        let ipwho_ok = serde_json::json!({
            "success": true,
            "ip": "198.51.100.24",
            "country": "United States",
            "country_code": "US",
            "city": "Los Angeles"
        });
        let (ip1, country1, cc1, city1) = parse_witness_ip_json(&ipwho_ok).unwrap();
        assert_eq!(ip1, "198.51.100.24");
        assert_eq!(country1.as_deref(), Some("United States"));
        assert_eq!(cc1.as_deref(), Some("US"));
        assert_eq!(city1.as_deref(), Some("Los Angeles"));

        let ipinfo_ok = serde_json::json!({
            "ip": "203.0.113.9",
            "country": "jp",
            "city": "Tokyo"
        });
        let (ip2, _country2, cc2, city2) = parse_witness_ip_json(&ipinfo_ok).unwrap();
        assert_eq!(ip2, "203.0.113.9");
        assert_eq!(cc2.as_deref(), Some("JP"));
        assert_eq!(city2.as_deref(), Some("Tokyo"));

        let echo_only = serde_json::json!({ "ip": "203.0.113.88" });
        let (ip3, country3, cc3, _) = parse_witness_ip_json(&echo_only).unwrap();
        assert_eq!(ip3, "203.0.113.88");
        assert!(country3.is_none());
        assert!(cc3.is_none());
    }

    #[test]
    fn studio_reserved_ports_are_always_excluded_from_loopback_discovery() {
        assert!(is_studio_reserved_or_excluded(18101, &[]));
        assert!(is_studio_reserved_or_excluded(18199, &[]));
        assert!(is_studio_reserved_or_excluded(9050, &[9050]));
        assert!(!is_studio_reserved_or_excluded(7897, &[9050]));
        assert!(!is_studio_reserved_or_excluded(17897, &[]));
    }
}
