use crate::AppState;
use crate::model::{FixedLineConfig, GuardEvent, PacRule, StudioConfig};
use crate::storage;
use chrono::Utc;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;
const RULE_SUGGESTION_ENDPOINT: &str = "https://api.anchor-ip.cc/api/v1/rule-suggestions";
const OFFICIAL_BUILD_KEY: Option<&str> = option_env!("ANCHORIP_OFFICIAL_BUILD_KEY");

const OFFICIAL_SITE_PRESET_IDS: &[&str] = &[
    "site-chatgpt",
    "site-claude",
    "site-gemini",
    "site-antigravity",
    "site-cursor",
    "site-github",
    "site-perplexity",
    "site-grok",
    "site-midjourney",
    "site-huggingface",
    "site-amazon",
    "site-tiktok",
    "site-shopify",
    "site-shopee",
    "site-etsy",
    "site-ebay",
    "site-temu",
    "site-walmart",
    "site-aliexpress",
    "site-x",
    "site-youtube",
    "site-instagram",
    "site-facebook",
    "site-reddit",
    "site-linkedin",
    "site-discord",
    "site-telegram",
    "site-stripe",
    "site-paypal",
    "site-wise",
    "site-payoneer",
    "site-airwallex",
    "site-mercury",
    "site-cloudflare",
    "site-vercel",
    "site-google-workspace",
    "site-notion",
    "site-figma",
    "site-npm-pypi",
    "site-windsurf",
    "site-trae",
    "site-devin",
    "site-openrouter",
    "site-groq",
    "site-together-ai",
    "site-replicate",
    "site-mistral",
    "site-cohere",
    "site-poe",
    "site-bolt-new",
    "site-v0",
    "site-lovable",
    "site-replit",
    "site-elevenlabs",
    "site-runway",
    "site-suno-udio",
    "site-brex",
    "site-ramp",
    "site-revolut",
    "site-lemonsqueezy",
    "site-paddle",
    "site-gumroad",
    "site-ibkr",
    "site-schwab",
    "site-tradingview",
    "site-coinbase",
    "site-kraken",
    "site-binance",
    "site-okx",
    "site-bybit",
    "site-hyperliquid",
    "site-polymarket",
    "site-mercadolibre",
    "site-lazada",
    "site-rakuten",
    "site-coupang",
    "site-allegro",
    "site-wayfair",
    "site-threads",
    "site-pinterest",
    "site-snapchat",
    "site-whatsapp",
    "site-twitch",
    "site-substack",
    "site-google-ads",
    "site-apple-dev",
    "site-google-play-console",
    "site-aws",
    "site-gcp",
    "site-azure",
    "site-supabase",
    "site-netlify",
    "site-railway-render",
    "site-digitalocean",
    "site-docker-hub",
    "site-linear",
    "site-slack",
];

fn rule_suggestion_dedup_cache() -> &'static Mutex<HashMap<String, Instant>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn read_custom_site_bundles() -> Vec<serde_json::Value> {
    let Ok(dir) = storage::data_dir() else {
        return Vec::new();
    };
    let path = dir.join("routing_presets.local.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_str::<crate::providers::RemoteRoutingPresets>(&raw) else {
        return Vec::new();
    };
    let cleaned = crate::providers::sanitize_routing_presets(parsed);
    cleaned
        .site_presets
        .into_iter()
        .filter(|p| !p.hidden && !p.domains.is_empty())
        .map(|p| {
            let name_zh = p.name_zh.unwrap_or_else(|| p.id.clone());
            let name_en = p.name_en.unwrap_or_else(|| name_zh.clone());
            serde_json::json!({
                "presetId": p.id,
                "nameZh": name_zh,
                "nameEn": name_en,
                "domains": p.domains,
            })
        })
        .collect()
}

pub fn is_official_site_preset_id(preset_id: &str) -> bool {
    let clean = preset_id.trim().to_ascii_lowercase();
    OFFICIAL_SITE_PRESET_IDS.contains(&clean.as_str())
}

/// Sanitizes an explicitly user-submitted companion domain before forwarding to the public
/// rule-suggestion aggregator:
/// - Rejects IPs (private or public), localhost, `.local`/`.lan`/`.internal`/`.home.arpa`, single-label hosts;
/// - Strips random/numeric tenant prefixes (e.g. `u9a8b7c6d5e4.cdn.claude.ai` -> `cdn.claude.ai`)
///   so personal workspace subdomains are NEVER transmitted.
pub fn sanitize_public_suggestion_domain(raw: &str) -> Option<String> {
    let clean = normalize_domain(raw).trim_end_matches('.').to_owned();
    if clean.is_empty() || clean.len() > 253 || !clean.contains('.') || clean.contains('/') {
        return None;
    }
    if clean.parse::<IpAddr>().is_ok() || clean.contains(':') {
        return None;
    }
    for forbidden in [".local", ".lan", ".internal", ".localhost", ".home.arpa", ".localdomain"] {
        if clean == forbidden.trim_start_matches('.') || clean.ends_with(forbidden) {
            return None;
        }
    }
    let mut labels: Vec<&str> = clean.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    if !labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    }) {
        return None;
    }
    // Strip leading high-entropy / numeric-heavy personal tenant labels while preserving >=2 labels
    while labels.len() > 2 {
        let head = labels[0];
        let digits = head.bytes().filter(|b| b.is_ascii_digit()).count();
        let looks_random_tenant = head.len() >= 14 || (head.len() >= 6 && digits * 2 >= head.len());
        if looks_random_tenant {
            labels.remove(0);
        } else {
            break;
        }
    }
    // Cap depth at 3 labels max (`sub.root.tld`) to avoid overly specific tenant subdomains
    while labels.len() > 3 {
        labels.remove(0);
    }
    Some(labels.join("."))
}

const MAX_HTTP_REQ_BYTES: usize = 256 * 1024;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Common heavy browser/OS update CDN domains excluded from metered residential IP routing
/// when `bypass_heavy_domains` is enabled (saves residential proxy GB quotas).
pub const DEFAULT_HEAVY_BYPASS_DOMAINS: &[&str] = &[
    "gvt1.com",
    "update.googleapis.com",
    "dl.google.com",
    "windowsupdate.com",
    "swcdn.apple.com",
];

pub fn pac_script_hash(script: &str) -> String {
    let digest = Sha256::digest(script.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Normalizes a user-supplied PAC routing target:
/// - IPv4 CIDR (`203.0.113.0/24`) -> canonical `203.0.113.0/24`
/// - Single IPv4 or IPv6 (`203.0.113.5`, `[2001:db8::1]:443`) -> `203.0.113.5`, `2001:db8::1`
/// - URL or wildcard domain (`https://claude.ai/chat`, `*.openai.com`) -> `claude.ai`, `openai.com`
pub fn normalize_domain(raw: &str) -> String {
    anchor_gateway::domain_guard::normalize_rule_pattern(raw)
}

fn ipv4_cidr_to_pac_expr(target: &str) -> Option<String> {
    let (ip_str, prefix_str) = target.split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask_u32: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    let net_ip = Ipv4Addr::from(u32::from(ip) & mask_u32);
    let mask_ip = Ipv4Addr::from(mask_u32);
    // Guard `isInNet` with a literal IPv4 regex so Chrome PAC never triggers local OS DNS queries on domain hosts.
    Some(format!(
        "(/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host) && isInNet(host, '{net_ip}', '{mask_ip}'))"
    ))
}

fn pac_condition_for_rule(target: &str) -> String {
    let safe = target.replace('\'', "");
    if let Some(cidr_expr) = ipv4_cidr_to_pac_expr(&safe) {
        return cidr_expr;
    }
    if safe.parse::<IpAddr>().is_ok() {
        if safe.contains(':') {
            return format!("(host === '{safe}' || host === '[{safe}]')");
        }
        return format!("host === '{safe}'");
    }
    format!("host === '{safe}' || dnsDomainIs(host, '.{safe}')")
}

/// Checks whether `host` is bypassed (`DIRECT`) ahead of PAC proxy rules via either
/// `bypass_heavy_domains` defaults or user-configured `bypass_domains`.
pub fn find_matching_bypass_domain(config: &StudioConfig, host: &str) -> Option<String> {
    let clean_host = normalize_domain(host);
    if clean_host.is_empty() {
        return None;
    }
    if config.bypass_heavy_domains {
        for d in DEFAULT_HEAVY_BYPASS_DOMAINS {
            if domain_matches(&clean_host, d) {
                return Some((*d).to_owned());
            }
        }
    }
    for d in &config.bypass_domains {
        let clean_rule = normalize_domain(d);
        if !clean_rule.is_empty() && domain_matches(&clean_host, &clean_rule) {
            return Some(clean_rule);
        }
    }
    None
}

/// Generates a standards-compliant PAC script routing bound domains, single IPs, and IPv4 CIDRs
/// to their dedicated AnchorIP Studio local fixed-IP ports while leaving unbound traffic untouched (`DIRECT`).
/// FAIL-CLOSED INVARIANT: Rules bound to a disabled or deleted line NEVER fall back to `DIRECT`;
/// they point to the stopped local port (or closed loopback `:9`) so connections fail closed.
#[cfg(test)]
pub fn render_pac_script(config: &StudioConfig) -> String {
    render_pac_script_with_temp(config, &[])
}

#[allow(dead_code)]
pub fn render_pac_script_with_temp(
    config: &StudioConfig,
    temp_routes: &[anchor_gateway::SmartRouteRule],
) -> String {
    render_pac_script_full(config, temp_routes, None)
}

pub fn render_pac_script_full(
    config: &StudioConfig,
    temp_routes: &[anchor_gateway::SmartRouteRule],
    sr_listening_port: Option<u16>,
) -> String {
    let mut rules_js = Vec::new();
    let mut bypass_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if config.bypass_heavy_domains {
        for d in DEFAULT_HEAVY_BYPASS_DOMAINS {
            bypass_set.insert((*d).to_owned());
        }
    }
    for d in &config.bypass_domains {
        let clean = normalize_domain(d);
        if !clean.is_empty() {
            bypass_set.insert(clean);
        }
    }

    let now_ms = Utc::now().timestamp_millis();
    let mut has_ipwho_rule = bypass_set.contains("ipwho.is");
    let mut primary_active_pac_port: Option<u16> = None;
    let mut fallback_enabled_pac_port: Option<u16> = None;

    // Temporary 15-min overrides from browser extension sit ABOVE bypass & permanent PAC rules
    // (100% aligned with Smart Router `:18100` precedence in `evaluate_smart_route`).
    // Within each tier, sort by rule specificity descending so `aws.amazon.com` ALWAYS beats `amazon.com`.
    let mut active_temps: Vec<(&anchor_gateway::SmartRouteRule, String, Option<i64>)> = temp_routes
        .iter()
        .filter_map(|tr| {
            let expires_ms = tr.expires_at.map(|exp| exp.timestamp_millis());
            if expires_ms.is_some_and(|exp| exp <= now_ms) {
                return None;
            }
            let target = normalize_domain(&tr.pattern);
            (!target.is_empty()).then_some((tr, target, expires_ms))
        })
        .collect();
    active_temps.sort_by(|a, b| {
        anchor_gateway::domain_guard::rule_pattern_specificity(&b.1)
            .cmp(&anchor_gateway::domain_guard::rule_pattern_specificity(&a.1))
            .then_with(|| a.1.cmp(&b.1))
    });
    for (tr, target, expires_ms) in active_temps {
        let matched_line = config
            .lines
            .iter()
            .find(|l| l.id == tr.line_id && !l.standby && l.local_port > 0);
        let target_port = matched_line
            .map(|l| l.local_port)
            .filter(|&p| p > 0)
            .unwrap_or(9);
        let cond = pac_condition_for_rule(&target);
        // Browsers may keep using this PAC while Studio is offline. Guard both the exact
        // host and its subdomains so the cached override expires without a refresh.
        let cond = match expires_ms {
            Some(exp) => format!("Date.now() < {exp} && ({cond})"),
            None => cond,
        };
        rules_js.push(format!(
            "  if ({cond}) return 'PROXY 127.0.0.1:{target_port}'; // temp override"
        ));
    }

    // Tier 2: Unified specificity-sorted merge across CustomDirect (2), Bypass (1), FixedLine (0).
    // Specificity wins first so a more-specific fixed-IP subdomain ALWAYS beats a parent direct/bypass rule;
    // tie-break priority applies ONLY on equal specificity.
    let effective_sr_port = sr_listening_port.filter(|&p| p > 0 && config.smart_router.tun_bypass_direct);
    enum UnifiedPacEntry {
        Direct { target: String },
        Bypass { target: String },
        Line { target: String, target_port: u16, matched_enabled: bool, paused: bool },
    }
    struct UnifiedPacRow {
        spec: (u8, usize, usize),
        prio: u8,
        norm: String,
        idx: usize,
        entry: UnifiedPacEntry,
    }
    let mut unified: Vec<UnifiedPacRow> = Vec::new();
    for (idx, d) in config.smart_router.direct_domains.iter().enumerate() {
        let target = normalize_domain(d);
        if !target.is_empty() {
            let spec = anchor_gateway::domain_guard::rule_pattern_specificity(&target);
            unified.push(UnifiedPacRow {
                spec,
                prio: 2,
                norm: target.clone(),
                idx,
                entry: UnifiedPacEntry::Direct { target },
            });
        }
    }
    for (idx, target) in bypass_set.iter().enumerate() {
        let spec = anchor_gateway::domain_guard::rule_pattern_specificity(target);
        unified.push(UnifiedPacRow {
            spec,
            prio: 1,
            norm: target.clone(),
            idx,
            entry: UnifiedPacEntry::Bypass {
                target: target.clone(),
            },
        });
    }
    for (idx, rule) in config.pac_rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        let target = normalize_domain(&rule.domain);
        if target.is_empty() {
            continue;
        }
        let matched_line = config
            .lines
            .iter()
            .find(|l| l.id == rule.line_id && !l.standby && l.local_port > 0);
        let target_port = matched_line
            .map(|l| l.local_port)
            .filter(|&p| p > 0)
            .unwrap_or(9);
        let matched_enabled = matched_line.is_some_and(|l| l.enabled && !l.standby && l.local_port > 0);
        let paused = matched_line.is_none_or(|l| l.manual_paused || l.quota_paused);
        let spec = anchor_gateway::domain_guard::rule_pattern_specificity(&target);
        unified.push(UnifiedPacRow {
            spec,
            prio: 0,
            norm: target.clone(),
            idx,
            entry: UnifiedPacEntry::Line {
                target,
                target_port,
                matched_enabled,
                paused,
            },
        });
    }
    unified.sort_by(|a, b| {
        b.spec
            .cmp(&a.spec)
            .then_with(|| b.prio.cmp(&a.prio))
            .then_with(|| a.norm.cmp(&b.norm))
            .then_with(|| a.idx.cmp(&b.idx))
    });
    for row in unified {
        match row.entry {
            UnifiedPacEntry::Direct { target } => {
                let cond = pac_condition_for_rule(&target);
                if let Some(p) = effective_sr_port {
                    rules_js.push(format!(
                        "  if ({cond}) return 'PROXY 127.0.0.1:{p}; DIRECT'; // physical direct"
                    ));
                } else {
                    rules_js.push(format!("  if ({cond}) return 'DIRECT'; // physical direct"));
                }
            }
            UnifiedPacEntry::Bypass { target } => {
                let cond = pac_condition_for_rule(&target);
                rules_js.push(format!("  if ({cond}) return 'DIRECT';"));
            }
            UnifiedPacEntry::Line {
                target,
                target_port,
                matched_enabled,
                paused,
            } => {
                if target == "ipwho.is" {
                    has_ipwho_rule = true;
                }
                if matched_enabled {
                    if !paused && primary_active_pac_port.is_none() {
                        primary_active_pac_port = Some(target_port);
                    } else if fallback_enabled_pac_port.is_none() {
                        fallback_enabled_pac_port = Some(target_port);
                    }
                }
                let cond = pac_condition_for_rule(&target);
                rules_js.push(format!(
                    "  if ({cond}) return 'PROXY 127.0.0.1:{target_port}';"
                ));
            }
        }
    }

    // Route `ipwho.is` through an active non-paused PAC line as a dedicated in-browser PAC witness
    // while leaving `api.ipify.org` untouched (`DIRECT`), allowing `127.0.0.1:18199/verify` to prove
    // both PAC split-tunnel browsers and full-isolation `--proxy-server` browsers accurately.
    if !has_ipwho_rule {
        let witness_port = primary_active_pac_port
            .or_else(|| {
                config
                    .lines
                    .iter()
                    .find(|l| {
                        l.enabled
                            && !l.standby
                            && !l.manual_paused
                            && !l.quota_paused
                            && l.local_port > 0
                    })
                    .map(|l| l.local_port)
            })
            .or(fallback_enabled_pac_port)
            .or_else(|| {
                config
                    .lines
                    .iter()
                    .find(|l| l.enabled && !l.standby && l.local_port > 0)
                    .map(|l| l.local_port)
            });
        if let Some(port) = witness_port {
            rules_js.push(format!(
                "  if (host === 'ipwho.is') return 'PROXY 127.0.0.1:{port}';"
            ));
        }
    }

    format!(
        "// AnchorIP Studio Auto-Generated PAC (Domains, IPs & IPv4 CIDRs -> Fixed-IP Channels)\n\
         function FindProxyForURL(url, host) {{\n\
         {}\n\
           return 'DIRECT';\n\
         }}\n",
        rules_js.join("\n")
    )
}

pub fn spawn_local_api(state: Arc<AppState>) {
    let port = if state.config.read().local_api_port == 0 {
        18199
    } else {
        state.config.read().local_api_port
    };
    tokio::spawn(async move {
        let listener = match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => l,
            Err(err) => {
                state.push_event(GuardEvent {
                    id: Uuid::new_v4().to_string(),
                    ts: Utc::now(),
                    line_id: None,
                    line_name: "本地控制接口".to_owned(),
                    kind: "local_api_bind_failed".to_owned(),
                    severity: "error".to_owned(),
                    message: format!("本地控制端口 127.0.0.1:{port} 被占用，浏览器扩展与快捷方式可能受影响: {err}"),
                    detail: None,
                });
                return;
            }
        };
        loop {
            let (mut socket, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    if !matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::Interrupted
                    ) {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    continue;
                }
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_http_request(&mut socket, st).await;
            });
        }
    });
}

/// Reads a complete HTTP/1.1 request header block plus full `Content-Length` body across arbitrary
/// TCP packet boundaries so split header/body writes from `fetch` or `reqwest` are never truncated.
async fn read_full_http_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> anyhow::Result<Option<(String, String)>> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        if let Some(h_end) = header_end
            && buf.len() >= h_end + content_length
        {
            break;
        }
        if buf.len() >= MAX_HTTP_REQ_BYTES {
            anyhow::bail!("HTTP request exceeds maximum size");
        }
        let n = timeout(HTTP_READ_TIMEOUT, stream.read(&mut chunk)).await??;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        buf.extend_from_slice(&chunk[..n]);

        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let h_end = pos + 4;
            header_end = Some(h_end);
            let head_str = String::from_utf8_lossy(&buf[..pos]);
            for line in head_str.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                    && let Ok(len) = v.trim().parse::<usize>()
                {
                    content_length = len.min(MAX_HTTP_REQ_BYTES.saturating_sub(h_end));
                }
            }
        }
    }

    let Some(h_end) = header_end else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&buf[..h_end - 4]).into_owned();
    let body_end = (h_end + content_length).min(buf.len());
    let body = String::from_utf8_lossy(&buf[h_end..body_end]).into_owned();
    Ok(Some((head, body)))
}

async fn handle_http_request(
    socket: &mut tokio::net::TcpStream,
    state: Arc<AppState>,
) -> anyhow::Result<()> {
    let Some((head, body)) = read_full_http_request(socket).await? else {
        return Ok(());
    };
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let full_path = parts.next().unwrap_or("/");
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));

    let mut origin = String::new();
    let mut auth_header = String::new();
    let mut client_header = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if kl == "origin" {
                origin = v.trim().to_owned();
            } else if kl == "authorization" {
                auth_header = v.trim().to_owned();
            } else if kl == "x-anchorip-client" {
                client_header = v.trim().to_owned();
            }
        }
    }

    let is_exact_loopback_origin = |orig: &str, prefix: &str| -> bool {
        let Some(rest) = orig.strip_prefix(prefix) else {
            return false;
        };
        rest.is_empty()
            || (rest.starts_with(':')
                && rest.len() > 1
                && rest[1..].bytes().all(|b| b.is_ascii_digit()))
    };
    let cors_origin = if origin.starts_with("chrome-extension://")
        || origin.starts_with("moz-extension://")
        || is_exact_loopback_origin(&origin, "http://127.0.0.1")
        || is_exact_loopback_origin(&origin, "http://localhost")
    {
        origin.clone()
    } else {
        String::new()
    };

    if method == "OPTIONS" {
        write_response(socket, 204, "text/plain", "", &cors_origin).await?;
        return Ok(());
    }

    // Public loopback-only PAC endpoint
    if method == "GET" && path == "/proxy.pac" {
        let cfg = state.config.read().clone();
        let active_temp = state.active_temp_routes();
        let sr_snap = state.gateway.smart_router_snapshot();
        let sr_port = sr_snap.listening.then_some(sr_snap.listen_port);
        let pac = render_pac_script_full(&cfg, &active_temp, sr_port);
        write_response(
            socket,
            200,
            "application/x-ns-proxy-autoconfig; charset=utf-8",
            &pac,
            &cors_origin,
        )
        .await?;
        return Ok(());
    }

    // Loopback-only in-browser Exit IP + WebRTC + IPv6 + Timezone/Locale Anti-Correlation Verification Page (v2)
    if method == "GET" && path == "/verify" {
        let expected_port = extract_query_param(query, "port")
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(0);
        let (exp_cc, exp_tz) = {
            let cfg = state.config.read();
            let line = cfg
                .lines
                .iter()
                .find(|l| !l.standby && expected_port > 0 && l.local_port == expected_port);
            if let Some(l) = line {
                let p = state.probes.read().get(&l.id).cloned();
                (
                    p.as_ref()
                        .and_then(|r| r.country_code.clone())
                        .or_else(|| l.locked_country_code.clone()),
                    p.and_then(|r| r.timezone),
                )
            } else {
                (None, None)
            }
        };
        let mut html = render_browser_verify_html(expected_port);
        let v2_card = crate::leak_doctor::build_verify_v2_extra_section(
            exp_cc.as_deref(),
            exp_tz.as_deref(),
        );
        if let Some(pos) = html.rfind("</body>") {
            html.insert_str(pos, &v2_card);
        } else {
            html.push_str(&v2_card);
        }
        write_response(socket, 200, "text/html; charset=utf-8", &html, "").await?;
        return Ok(());
    }

    // Strictly same-origin loopback verification helper called ONLY by `http://127.0.0.1:<port>/verify`.
    // Rejects cross-origin web pages (`https://...`) so external websites can never probe local exit metadata.
    if method == "POST" && path == "/api/v1/verify-ip" {
        let trusted_loopback = origin.starts_with("http://127.0.0.1:")
            || origin.starts_with("http://localhost:")
            || origin.starts_with("chrome-extension://")
            || origin.starts_with("moz-extension://");
        if !trusted_loopback {
            write_json(
                socket,
                403,
                &serde_json::json!({ "error": "forbidden_origin" }),
                "",
            )
            .await?;
            return Ok(());
        }
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        let observed_ip = parsed
            .get("observedIp")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let expected_port = parsed
            .get("expectedPort")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u16;
        let result = match_observed_browser_ip(&state, observed_ip, expected_port);
        write_json(socket, 200, &result, &cors_origin).await?;
        return Ok(());
    }

    // Local 1-click browser extension pairing page (`GET /pair#ticket=...`).
    if method == "GET" && path == "/pair" {
        let html = render_pair_page_html();
        write_response(socket, 200, "text/html; charset=utf-8", html, "").await?;
        return Ok(());
    }

    // Zero-code browser extension pairing endpoints (strictly restricted to extension origins).
    if method == "POST"
        && matches!(
            path,
            "/api/v1/extension/pair-request"
                | "/api/v1/extension/pair-poll"
                | "/api/v1/extension/exchange-ticket"
        )
    {
        if !is_trusted_extension_caller(&origin, &client_header) {
            write_json(
                socket,
                403,
                &serde_json::json!({ "ok": false, "error": "extension_origin_required" }),
                &cors_origin,
            )
            .await?;
            return Ok(());
        }
        match path {
            "/api/v1/extension/pair-request" => {
                match state.extension_pairing.create_pair_request(&client_header, &origin) {
                    Ok((request_id, poll_secret, confirm_code, browser)) => {
                        state.focus_main_window();
                        write_json(
                            socket,
                            200,
                            &serde_json::json!({
                                "ok": true,
                                "requestId": request_id,
                                "pollSecret": poll_secret,
                                "confirmCode": confirm_code,
                                "browser": browser,
                            }),
                            &cors_origin,
                        )
                        .await?;
                    }
                    Err(code) => {
                        write_json(
                            socket,
                            429,
                            &serde_json::json!({ "ok": false, "error": code }),
                            &cors_origin,
                        )
                        .await?;
                    }
                }
            }
            "/api/v1/extension/pair-poll" => {
                let parsed: serde_json::Value =
                    serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                let req_id = parsed.get("requestId").and_then(|v| v.as_str()).unwrap_or("");
                let secret = parsed.get("pollSecret").and_then(|v| v.as_str()).unwrap_or("");
                let res = match state.extension_pairing.poll_request(req_id, secret) {
                    crate::extension_pairing::PollResult::Pending => {
                        serde_json::json!({ "status": "pending" })
                    }
                    crate::extension_pairing::PollResult::Rejected => {
                        serde_json::json!({ "status": "rejected" })
                    }
                    crate::extension_pairing::PollResult::Expired => {
                        serde_json::json!({ "status": "expired" })
                    }
                    crate::extension_pairing::PollResult::Approved => {
                        state.persist_extension_connected(None);
                        let (port, token) = {
                            let cfg = state.config.read();
                            let p = if cfg.local_api_port == 0 {
                                18199
                            } else {
                                cfg.local_api_port
                            };
                            (p, cfg.api_token.clone())
                        };
                        serde_json::json!({
                            "status": "approved",
                            "port": port,
                            "token": token,
                        })
                    }
                };
                write_json(socket, 200, &res, &cors_origin).await?;
            }
            "/api/v1/extension/exchange-ticket" => {
                let parsed: serde_json::Value =
                    serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                let ticket = parsed.get("ticket").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(browser_label) = state
                    .extension_pairing
                    .exchange_ticket(ticket, &client_header, &origin)
                {
                    state.persist_extension_connected(Some(&browser_label));
                    let (port, token) = {
                        let cfg = state.config.read();
                        let p = if cfg.local_api_port == 0 {
                            18199
                        } else {
                            cfg.local_api_port
                        };
                        (p, cfg.api_token.clone())
                    };
                    write_json(
                        socket,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "port": port,
                            "token": token,
                        }),
                        &cors_origin,
                    )
                    .await?;
                } else {
                    write_json(
                        socket,
                        401,
                        &serde_json::json!({ "ok": false, "error": "invalid_or_expired_ticket" }),
                        &cors_origin,
                    )
                    .await?;
                }
            }
            _ => {}
        }
        return Ok(());
    }

    // All /api/v1/* endpoints require a non-empty Bearer token matching api_token
    let expected_token = state.config.read().api_token.clone();
    let provided = auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
        .unwrap_or("")
        .trim();
    if !verify_bearer_token(&expected_token, provided) {
        write_json(
            socket,
            401,
            &serde_json::json!({ "error": "unauthorized", "message": "Invalid AnchorIP Studio local API token" }),
            &cors_origin,
        )
        .await?;
        return Ok(());
    }

    match (method, path) {
        ("POST", "/api/v1/window/show") => {
            state.focus_main_window();
            write_json(socket, 200, &serde_json::json!({ "ok": true }), &cors_origin).await?;
        }
        ("GET", "/api/v1/status") => {
            if let Some(browser_label) = state
                .extension_pairing
                .record_heartbeat(&client_header, &origin)
            {
                state.persist_extension_connected(Some(&browser_label));
            }
            let cfg = state.config.read().clone();
            let active_temp = state.active_temp_routes();
            let sr_snap = state.gateway.smart_router_snapshot();
            let sr_port = sr_snap.listening.then_some(sr_snap.listen_port);
            let pac_script = render_pac_script_full(&cfg, &active_temp, sr_port);
            let safe_lines: Vec<serde_json::Value> = cfg
                .lines
                .iter()
                .filter(|l| !l.standby && l.local_port > 0)
                .map(|l: &FixedLineConfig| {
                    serde_json::json!({
                        "id": l.id,
                        "name": l.name,
                        "regionTag": l.region_tag,
                        "localPort": l.local_port,
                        "enabled": l.enabled,
                        "manualPaused": l.manual_paused,
                        "quotaPaused": l.quota_paused,
                        "chainMode": l.chain_mode,
                        "protectionMode": l.protection_mode,
                        "lockedIp": l.locked_ip,
                        "lockedCountryCode": l.locked_country_code,
                        "tags": l.tags,
                    })
                })
                .collect();
            let safe_workspaces: Vec<serde_json::Value> = cfg
                .workspaces
                .iter()
                .map(|w| {
                    serde_json::json!({
                        "id": w.id,
                        "name": w.name,
                        "kind": w.kind,
                        "lineId": w.line_id,
                        "browser": w.browser,
                        "cdpEnabled": w.cdp_enabled,
                        "cdpPort": w.cdp_port,
                    })
                })
                .collect();
            let pac_hash = pac_script_hash(&pac_script);
            let safe_upstream =
                redact_upstream_health_for_status(state.upstream_health.read().clone());
            let custom_site_bundles = read_custom_site_bundles();
            let payload = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "upstreamHealth": safe_upstream,
                "lines": safe_lines,
                "workspaces": safe_workspaces,
                "snapshots": state.gateway.snapshots(),
                "smartRouter": state.gateway.smart_router_snapshot(),
                "probes": state.probes.read().clone(),
                "pacRules": cfg.pac_rules,
                "tempRoutes": active_temp,
                "bypassHeavyDomains": cfg.bypass_heavy_domains,
                "bypassDomains": cfg.bypass_domains,
                "bypassDomesticDirect": cfg.smart_router.bypass_domestic_direct,
                "tunBypassDirect": cfg.smart_router.tun_bypass_direct,
                "directDomains": cfg.smart_router.direct_domains,
                "domainGuardEnabled": cfg.domain_guard_enabled,
                "ruleSuggestionsEnabled": cfg.rule_suggestions_enabled,
                "customSiteBundles": custom_site_bundles,
                "pacScript": pac_script,
                "pacHash": pac_hash,
            });
            write_json(socket, 200, &payload, &cors_origin).await?;
        }
        ("GET", "/api/v1/observe") => {
            let domain = extract_query_param(query, "domain")
                .map(|d| normalize_domain(&d))
                .unwrap_or_default();
            let since_ms = extract_query_param(query, "since")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let cfg = state.config.read().clone();
            let active_temp = state.active_temp_routes();
            let matched_temp = (!domain.is_empty()).then(|| {
                active_temp
                    .iter()
                    .filter(|r| domain_matches(&domain, &r.pattern))
                    .max_by_key(|r| anchor_gateway::domain_guard::rule_pattern_specificity(&r.pattern))
                    .cloned()
            }).flatten();
            let raw_custom_direct = (!domain.is_empty() && matched_temp.is_none())
                .then(|| {
                    anchor_gateway::match_custom_direct_domain(
                        &domain,
                        &cfg.smart_router.direct_domains,
                    )
                })
                .flatten();
            let raw_bypass = (!domain.is_empty() && matched_temp.is_none())
                .then(|| find_matching_bypass_domain(&cfg, &domain))
                .flatten();
            let underlying_pac_rule = (!domain.is_empty()).then(|| {
                cfg.pac_rules
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.enabled && domain_matches(&domain, &r.domain))
                    .max_by(|(ia, a), (ib, b)| {
                        let na = normalize_domain(&a.domain);
                        let nb = normalize_domain(&b.domain);
                        anchor_gateway::domain_guard::rule_pattern_specificity(&na)
                            .cmp(&anchor_gateway::domain_guard::rule_pattern_specificity(&nb))
                            .then_with(|| nb.cmp(&na))
                            .then_with(|| ib.cmp(ia))
                    })
                    .map(|(_, r)| r)
            }).flatten();
            // Unified specificity-merged Tier 2: specificity wins first; tie-break Direct (2) > Bypass (1) > PAC (0).
            let direct_spec = raw_custom_direct
                .as_deref()
                .map(anchor_gateway::domain_guard::rule_pattern_specificity);
            let bypass_spec = raw_bypass
                .as_deref()
                .map(anchor_gateway::domain_guard::rule_pattern_specificity);
            let pac_spec = underlying_pac_rule
                .map(|r| anchor_gateway::domain_guard::rule_pattern_specificity(&r.domain));
            let winner_rank = |spec: Option<(u8, usize, usize)>, prio: u8| {
                spec.map(|s| (s, prio))
            };
            let best_t2 = [
                (winner_rank(direct_spec, 2), "direct"),
                (winner_rank(bypass_spec, 1), "bypass"),
                (winner_rank(pac_spec, 0), "pac"),
            ]
            .into_iter()
            .filter_map(|(k, kind)| k.map(|key| (key, kind)))
            .max_by_key(|(key, _)| *key)
            .map(|(_, kind)| kind);
            let custom_direct_matched = if matched_temp.is_none() && best_t2 == Some("direct") {
                raw_custom_direct
            } else {
                None
            };
            let bypassed_by = if matched_temp.is_none() && best_t2 == Some("bypass") {
                raw_bypass
            } else {
                None
            };
            let effective_matched = if matched_temp.is_none() && best_t2 == Some("pac") {
                underlying_pac_rule
            } else {
                None
            };
            let sr_snap = state.gateway.smart_router_snapshot();
            let physical_direct_active = custom_direct_matched.is_some()
                && sr_snap.listening
                && sr_snap.listen_port > 0
                && cfg.smart_router.tun_bypass_direct;
            let rule_attribution = if let Some(ref tr) = matched_temp {
                let lname = cfg
                    .lines
                    .iter()
                    .find(|l| l.id == tr.line_id)
                    .map(|l| l.name.clone());
                serde_json::json!({
                    "source": "temp_override",
                    "ruleDomain": tr.pattern,
                    "lineId": tr.line_id,
                    "lineName": lname,
                    "expiresAt": tr.expires_at,
                })
            } else if let Some(ref cd) = custom_direct_matched {
                serde_json::json!({
                    "source": "physical_direct",
                    "ruleDomain": cd,
                    "lineId": serde_json::Value::Null,
                    "lineName": if physical_direct_active { "物理真直连" } else { "浏览器普通直连（总口未开启）" },
                    "expiresAt": serde_json::Value::Null,
                })
            } else if let Some(ref b) = bypassed_by {
                serde_json::json!({
                    "source": "bypass",
                    "ruleDomain": b,
                    "lineId": serde_json::Value::Null,
                    "lineName": "直连省流排除",
                    "expiresAt": serde_json::Value::Null,
                })
            } else if let Some(r) = underlying_pac_rule {
                let lname = cfg
                    .lines
                    .iter()
                    .find(|l| l.id == r.line_id)
                    .map(|l| l.name.clone());
                serde_json::json!({
                    "source": "pac_rule",
                    "ruleDomain": r.domain,
                    "lineId": r.line_id,
                    "lineName": lname,
                    "expiresAt": serde_json::Value::Null,
                })
            } else {
                serde_json::json!({
                    "source": "unmatched",
                    "ruleDomain": serde_json::Value::Null,
                    "lineId": serde_json::Value::Null,
                    "lineName": serde_json::Value::Null,
                    "expiresAt": serde_json::Value::Null,
                })
            };
            let recent = state
                .gateway
                .recent_connections(anchor_gateway::manager::MAX_RECENT_CONNECTIONS);
            let observed_at = Utc::now().timestamp_millis();
            let direct_matched = custom_direct_matched.clone().or_else(|| {
                (!domain.is_empty() && cfg.smart_router.bypass_domestic_direct)
                    .then(|| anchor_gateway::match_domestic_direct_domain(&domain, &[]))
                    .flatten()
            });
            let mut payload = serde_json::json!({
                "domain": domain,
                "matchedRule": effective_matched,
                "tempOverride": matched_temp,
                "ruleAttribution": rule_attribution,
                "overriddenPacRule": (custom_direct_matched.is_some() || bypassed_by.is_some())
                    .then_some(underlying_pac_rule)
                    .flatten(),
                "bypassedBy": bypassed_by,
                "directMatched": direct_matched,
                "customDirectMatched": custom_direct_matched,
                "physicalDirectActive": physical_direct_active,
                "smartRouterListening": sr_snap.listening,
                "observedAt": observed_at,
            });
            if extract_query_param(query, "routeHits").as_deref() == Some("1") {
                // Count before the legacy 16-row limit, without sending any per-connection data.
                let line_id = matched_temp
                    .as_ref()
                    .map(|r| r.line_id.as_str())
                    .or_else(|| effective_matched.map(|r| r.line_id.as_str()));
                payload["routeHitCount"] =
                    count_recent_route_hits(&recent, &domain, line_id, since_ms, observed_at).into();
            } else {
                payload["connections"] =
                    serde_json::json!(filter_observed_connections(recent, &domain, since_ms));
            }
            write_json(socket, 200, &payload, &cors_origin).await?;
        }
        ("POST", "/api/v1/temp-route") => {
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let domain = parsed
                .get("domain")
                .and_then(|v| v.as_str())
                .map(normalize_domain)
                .unwrap_or_default();
            let line_id = parsed
                .get("lineId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_owned();
            let ttl_mins = parsed
                .get("ttlMins")
                .and_then(|v| v.as_i64())
                .unwrap_or(15)
                .clamp(1, 120);
            if domain.is_empty() || line_id.is_empty() {
                write_json(
                    socket,
                    400,
                    &serde_json::json!({ "error": "domain and lineId are required" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            let expires_at = Utc::now() + chrono::Duration::minutes(ttl_mins);
            let bound = {
                let cfg = state.config.read();
                let available = has_pac_line(&cfg, &line_id);
                if available {
                    let mut guard = state.temp_routes.write();
                    guard.retain(|r| !r.pattern.eq_ignore_ascii_case(&domain));
                    guard.push(anchor_gateway::SmartRouteRule {
                        pattern: domain.clone(),
                        line_id,
                        is_temp_override: true,
                        expires_at: Some(expires_at),
                    });
                }
                available
            };
            if !bound {
                write_json(socket, 409, &serde_json::json!({
                    "ok": false, "error": "The selected line is no longer available."
                }), &cors_origin).await?;
                return Ok(());
            }
            state.sync_smart_router_rules_in_place();
            let cfg = state.config.read().clone();
            let active_temp = state.active_temp_routes();
            let sr_snap = state.gateway.smart_router_snapshot();
            let sr_port = sr_snap.listening.then_some(sr_snap.listen_port);
            let pac_script = render_pac_script_full(&cfg, &active_temp, sr_port);
            let pac_hash = pac_script_hash(&pac_script);
            write_json(
                socket,
                200,
                &serde_json::json!({
                    "ok": true,
                    "domain": domain,
                    "expiresAt": expires_at,
                    "tempRoutes": active_temp,
                    "pacScript": pac_script,
                    "pacHash": pac_hash,
                }),
                &cors_origin,
            )
            .await?;
        }
        ("DELETE", "/api/v1/temp-route") => {
            let raw_domain = extract_query_param(query, "domain");
            let clear_all = raw_domain.as_deref().is_none_or(|s| s.trim().is_empty());
            let domain = raw_domain
                .as_deref()
                .map(normalize_domain)
                .unwrap_or_default();
            if !clear_all && domain.is_empty() {
                write_json(
                    socket,
                    400,
                    &serde_json::json!({ "ok": false, "error": "invalid domain parameter" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            {
                let mut guard = state.temp_routes.write();
                if clear_all {
                    guard.clear();
                } else {
                    guard.retain(|r| !r.pattern.eq_ignore_ascii_case(&domain));
                }
            }
            state.sync_smart_router_rules_in_place();
            let cfg = state.config.read().clone();
            let active_temp = state.active_temp_routes();
            let sr_snap = state.gateway.smart_router_snapshot();
            let sr_port = sr_snap.listening.then_some(sr_snap.listen_port);
            let pac_script = render_pac_script_full(&cfg, &active_temp, sr_port);
            let pac_hash = pac_script_hash(&pac_script);
            write_json(
                socket,
                200,
                &serde_json::json!({
                    "ok": true,
                    "tempRoutes": active_temp,
                    "pacScript": pac_script,
                    "pacHash": pac_hash,
                }),
                &cors_origin,
            )
            .await?;
        }
        ("GET", "/api/v1/doctor/deep") => {
            let report = crate::build_deep_doctor_report_live(&state).await;
            write_json(socket, 200, &serde_json::json!(report), &cors_origin).await?;
        }
        ("POST", "/api/v1/workspaces/launch") => {
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let workspace_id = parsed
                .get("workspaceId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_owned();
            let ignore_assoc = parsed
                .get("ignoreAssociationRisk")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if workspace_id.is_empty() {
                write_json(
                    socket,
                    400,
                    &serde_json::json!({ "ok": false, "error": "workspaceId is required" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            if !ignore_assoc {
                let risk = crate::evaluate_workspace_risk_for_state(&state, &workspace_id);
                if risk.has_risk && risk.risk_level == "high" {
                    let block_msg = format!(
                        "{}\n\n为防多账号同 IP 关联封号，桌面快捷方式已自动拦截本次启动；请打开 AnchorIP Studio 主界面一键切换空闲专线或确认继续。",
                        risk.message
                    );
                    write_json(
                        socket,
                        409,
                        &serde_json::json!({ "ok": false, "error": block_msg, "associationRisk": risk }),
                        &cors_origin,
                    )
                    .await?;
                    return Ok(());
                }
            }
            match crate::launch_workspace_internal(&state, &workspace_id).await {
                Ok(msg) => {
                    write_json(
                        socket,
                        200,
                        &serde_json::json!({ "ok": true, "message": msg }),
                        &cors_origin,
                    )
                    .await?;
                }
                Err(err) => {
                    write_json(
                        socket,
                        409,
                        &serde_json::json!({ "ok": false, "error": err }),
                        &cors_origin,
                    )
                    .await?;
                }
            }
        }
        ("POST", "/api/v1/pac-rules" | "/api/v1/pac-rules/batch") => {
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let batch = path.ends_with("/batch");
            let line_id = parsed["lineId"].as_str().unwrap_or_default().trim();
            let domains: Vec<String> = if batch {
                parsed["domains"].as_array().into_iter().flatten()
                    .filter_map(|v| v.as_str()).map(normalize_domain)
                    .filter(|d| !d.is_empty()).collect()
            } else {
                parsed["domain"].as_str().map(normalize_domain)
                    .filter(|d| !d.is_empty()).into_iter().collect()
            };
            if domains.is_empty() || line_id.is_empty() {
                write_json(
                    socket,
                    400,
                    &serde_json::json!({ "error": "A domain and lineId are required" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            let note = if batch {
                parsed["note"].as_str().unwrap_or("Via Browser Extension Bundle")
            } else {
                "Via Browser Extension"
            };
            let req_preset_id = if batch {
                parsed["presetId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            } else {
                None
            };
            let count = domains.len();
            let result = {
                let mut guard = state.config.write();
                if !has_pac_line(&guard, line_id) {
                    Err((409, "The selected line is no longer available."))
                } else {
                    let prev_pac = guard.pac_rules.clone();
                    let prev_direct = guard.smart_router.direct_domains.clone();
                    let prev_bypass = guard.bypass_domains.clone();
                    let mut cleared_overrides = Vec::new();
                    let mut child_direct_conflicts = Vec::new();
                    for domain in &domains {
                        let bound_spec = anchor_gateway::domain_guard::rule_pattern_specificity(domain);
                        guard.smart_router.direct_domains.retain(|d| {
                            let dn = normalize_domain(d);
                            if dn.eq_ignore_ascii_case(domain) {
                                cleared_overrides.push(dn);
                                false
                            } else {
                                true
                            }
                        });
                        guard.bypass_domains.retain(|d| {
                            let dn = normalize_domain(d);
                            if dn.eq_ignore_ascii_case(domain) {
                                cleared_overrides.push(dn);
                                false
                            } else {
                                true
                            }
                        });
                        for d in &guard.smart_router.direct_domains {
                            let dn = normalize_domain(d);
                            if !dn.is_empty()
                                && domain_matches(&dn, domain)
                                && anchor_gateway::domain_guard::rule_pattern_specificity(&dn) > bound_spec
                                && !child_direct_conflicts.contains(&dn)
                            {
                                child_direct_conflicts.push(dn);
                            }
                        }
                        if let Some(existing) = guard
                            .pac_rules
                            .iter_mut()
                            .find(|r| normalize_domain(&r.domain).eq_ignore_ascii_case(domain))
                        {
                            existing.line_id = line_id.to_owned();
                            existing.enabled = true;
                            if batch {
                                existing.note = note.to_owned();
                            }
                            if let Some(ref pid) = req_preset_id {
                                let is_custom_group = pid.starts_with("site-custom-");
                                if !is_custom_group || existing.preset_id.is_some() {
                                    existing.preset_id = Some(pid.clone());
                                }
                            } else {
                                existing.preset_id = None;
                            }
                        } else {
                            guard.pac_rules.push(PacRule {
                                id: format!("pac_{}", &Uuid::new_v4().simple().to_string()[..8]),
                                domain: domain.clone(),
                                line_id: line_id.to_owned(),
                                enabled: true,
                                note: note.to_owned(),
                                preset_id: req_preset_id.clone(),
                            });
                        }
                    }
                    cleared_overrides.sort();
                    cleared_overrides.dedup();
                    if storage::save_config(&guard).is_err() {
                        guard.pac_rules = prev_pac;
                        guard.smart_router.direct_domains = prev_direct;
                        guard.bypass_domains = prev_bypass;
                        Err((500, "Could not save PAC rules."))
                    } else {
                        let active_temp = state.active_temp_routes();
                        let sr_snap = state.gateway.smart_router_snapshot();
                        let sr_port = sr_snap.listening.then_some(sr_snap.listen_port);
                        Ok((
                            guard.pac_rules.clone(),
                            render_pac_script_full(&guard, &active_temp, sr_port),
                            cleared_overrides,
                            child_direct_conflicts,
                        ))
                    }
                }
            };
            let (pac_rules, pac_script, cleared_overrides, child_direct_conflicts) = match result {
                Ok(updated) => updated,
                Err((status, message)) => {
                    write_json(socket, status, &serde_json::json!({ "ok": false, "error": message }), &cors_origin).await?;
                    return Ok(());
                }
            };
            state.sync_smart_router_rules_in_place();
            crate::maybe_auto_push_sync_dir(&state);
            let pac_hash = pac_script_hash(&pac_script);
            write_json(
                socket,
                200,
                &serde_json::json!({
                    "ok": true,
                    "appliedCount": count,
                    "appliedAt": Utc::now().timestamp_millis(),
                    "pacRules": pac_rules,
                    "pacScript": pac_script,
                    "pacHash": pac_hash,
                    "clearedOverrides": cleared_overrides,
                    "childDirectConflicts": child_direct_conflicts,
                }),
                &cors_origin,
            )
            .await?;
        }
        ("DELETE", "/api/v1/pac-rules") => {
            let result = {
                let mut guard = state.config.write();
                delete_pac_rules(&mut guard, query, storage::save_config).map(|changed| {
                    let active_temp = state.active_temp_routes();
                    let sr_snap = state.gateway.smart_router_snapshot();
                    let sr_port = sr_snap.listening.then_some(sr_snap.listen_port);
                    (
                        guard.pac_rules.clone(),
                        render_pac_script_full(&guard, &active_temp, sr_port),
                        changed,
                    )
                })
            };
            let (pac_rules, pac_script, did_change) = match result {
                Ok(updated) => updated,
                Err((status, message)) => {
                    write_json(
                        socket,
                        status,
                        &serde_json::json!({ "ok": false, "error": message }),
                        &cors_origin,
                    )
                    .await?;
                    return Ok(());
                }
            };
            if did_change {
                state.sync_smart_router_rules_in_place();
                crate::maybe_auto_push_sync_dir(&state);
            }
            let pac_hash = pac_script_hash(&pac_script);
            write_json(
                socket,
                200,
                &serde_json::json!({
                    "ok": true,
                    "appliedAt": Utc::now().timestamp_millis(),
                    "pacRules": pac_rules,
                    "pacScript": pac_script,
                    "pacHash": pac_hash,
                }),
                &cors_origin,
            )
            .await?;
        }
        ("POST", "/api/v1/direct-domains") => {
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let mut raw_list = Vec::new();
            if let Some(one) = parsed.get("domain").and_then(|v| v.as_str()) {
                raw_list.push(one.to_owned());
            }
            if let Some(arr) = parsed.get("domains").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        raw_list.push(s.to_owned());
                    }
                }
            }
            let save_res = {
                let mut guard = state.config.write();
                let previous = guard.smart_router.direct_domains.clone();
                let mut added_any = false;
                for raw in raw_list {
                    let norm = anchor_gateway::domain_guard::normalize_rule_pattern(&raw);
                    if norm.is_empty() || anchor_gateway::domain_guard::is_loopback_host(&norm) {
                        continue;
                    }
                    if !guard
                        .smart_router
                        .direct_domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(&norm))
                    {
                        guard.smart_router.direct_domains.push(norm);
                        added_any = true;
                    }
                }
                let save_out = if added_any {
                    match storage::save_config(&guard) {
                        Ok(()) => Ok(()),
                        Err(err) => {
                            guard.smart_router.direct_domains = previous;
                            Err(err)
                        }
                    }
                } else {
                    Ok(())
                };
                let need = save_out.is_ok()
                    && guard.smart_router.tun_bypass_direct
                    && !state.gateway.smart_router_snapshot().listening;
                (save_out, guard.smart_router.direct_domains.clone(), added_any, need)
            };
            let (save_out, direct_domains, added_any, need_start_sr) = save_res;
            if let Err(err) = save_out {
                write_json(
                    socket,
                    500,
                    &serde_json::json!({ "ok": false, "error": err.to_string() }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            if need_start_sr {
                let _ = crate::enable_smart_router_for_local_client(&state).await;
            } else if added_any {
                state.sync_smart_router_rules_in_place();
            }
            if added_any {
                crate::maybe_auto_push_sync_dir(&state);
            }
            let cfg = state.config.read().clone();
            let active_temp = state.active_temp_routes();
            let sr_snap = state.gateway.smart_router_snapshot();
            let sr_port = sr_snap.listening.then_some(sr_snap.listen_port);
            let pac_script = render_pac_script_full(&cfg, &active_temp, sr_port);
            let pac_hash = pac_script_hash(&pac_script);
            write_json(
                socket,
                200,
                &serde_json::json!({
                    "ok": true,
                    "directDomains": direct_domains,
                    "pacScript": pac_script,
                    "pacHash": pac_hash,
                }),
                &cors_origin,
            )
            .await?;
        }
        ("DELETE", "/api/v1/direct-domains") => {
            let clear_all = extract_query_param(query, "all").as_deref() == Some("1");
            let mut targets = std::collections::HashSet::new();
            if let Some(one) = extract_query_param(query, "domain") {
                let norm = anchor_gateway::domain_guard::normalize_rule_pattern(&one);
                if !norm.is_empty() {
                    targets.insert(norm.to_ascii_lowercase());
                }
            }
            if let Some(many) = extract_query_param(query, "domains") {
                for part in many.split(',') {
                    let norm = anchor_gateway::domain_guard::normalize_rule_pattern(part);
                    if !norm.is_empty() {
                        targets.insert(norm.to_ascii_lowercase());
                    }
                }
            }
            if !clear_all && targets.is_empty() {
                write_json(
                    socket,
                    400,
                    &serde_json::json!({ "ok": false, "error": "valid domain or all=1 is required" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            let del_res = {
                let mut guard = state.config.write();
                let previous = guard.smart_router.direct_domains.clone();
                if clear_all {
                    guard.smart_router.direct_domains.clear();
                } else {
                    guard.smart_router.direct_domains.retain(|d| {
                        let norm = anchor_gateway::domain_guard::normalize_rule_pattern(d)
                            .to_ascii_lowercase();
                        !targets.contains(&norm) && !targets.contains(&d.trim().to_ascii_lowercase())
                    });
                }
                let changed = guard.smart_router.direct_domains.len() != previous.len();
                let save_out = if changed {
                    match storage::save_config(&guard) {
                        Ok(()) => Ok(()),
                        Err(err) => {
                            guard.smart_router.direct_domains = previous;
                            Err(err)
                        }
                    }
                } else {
                    Ok(())
                };
                (save_out, guard.smart_router.direct_domains.clone(), changed)
            };
            let (save_out, direct_domains, changed) = del_res;
            if let Err(err) = save_out {
                write_json(
                    socket,
                    500,
                    &serde_json::json!({ "ok": false, "error": err.to_string() }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            if changed {
                state.sync_smart_router_rules_in_place();
                crate::maybe_auto_push_sync_dir(&state);
            }
            let cfg = state.config.read().clone();
            let active_temp = state.active_temp_routes();
            let sr_snap = state.gateway.smart_router_snapshot();
            let sr_port = sr_snap.listening.then_some(sr_snap.listen_port);
            let pac_script = render_pac_script_full(&cfg, &active_temp, sr_port);
            let pac_hash = pac_script_hash(&pac_script);
            write_json(
                socket,
                200,
                &serde_json::json!({
                    "ok": true,
                    "directDomains": direct_domains,
                    "pacScript": pac_script,
                    "pacHash": pac_hash,
                }),
                &cors_origin,
            )
            .await?;
        }
        ("GET", "/api/v1/agent/preflight") => {
            let line_id = extract_query_param(query, "lineId").unwrap_or_default();
            if line_id.trim().is_empty() {
                write_json(
                    socket,
                    400,
                    &serde_json::json!({ "error": "lineId query parameter is required" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            let cfg = state.config.read().clone();
            let Some(line) = cfg.lines.iter().find(|l| l.id == line_id && !l.standby) else {
                write_json(
                    socket,
                    404,
                    &serde_json::json!({ "error": "line not found or in standby pool" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            };
            let snap = state
                .gateway
                .snapshots()
                .into_iter()
                .find(|s| s.line_id == line.id);
            let probe = state.probes.read().get(&line.id).cloned();
            let requires_verified_probe = !matches!(
                line.protection_mode,
                crate::model::ProtectionMode::AlertOnly
            );
            let probe_healthy = match probe.as_ref() {
                Some(p) => p.ok && !p.lock_triggered && !p.rotation_detected,
                None => !requires_verified_probe,
            };
            let ready = line.enabled
                && !line.manual_paused
                && !line.quota_paused
                && probe_healthy
                && snap
                    .as_ref()
                    .is_some_and(|s| s.listening && s.gate_state == anchor_gateway::LineGateState::Active);
            let today_utc = Utc::now().format("%Y-%m-%d").to_string();
            let daily_used_bytes = state
                .telemetry
                .read()
                .daily_traffic_by_line
                .get(&line.id)
                .filter(|d| d.day == today_utc)
                .map(|d| d.accumulated_bytes)
                .unwrap_or(0);
            let daily_limit_bytes = line
                .daily_traffic_limit_mb
                .filter(|&mb| mb > 0)
                .map(|mb| mb.saturating_mul(1024 * 1024));
            let daily_remaining_bytes =
                daily_limit_bytes.map(|lim| lim.saturating_sub(daily_used_bytes));
            write_json(
                socket,
                200,
                &serde_json::json!({
                    "lineId": line.id,
                    "lineName": line.name,
                    "localPort": line.local_port,
                    "ready": ready,
                    "gateState": snap.as_ref().map(|s| s.gate_state),
                    "pauseReason": snap.as_ref().and_then(|s| s.pause_reason.clone()),
                    "exitIp": probe.as_ref().and_then(|p| p.exit_ip.clone()),
                    "countryCode": probe.as_ref().and_then(|p| p.country_code.clone()),
                    "timezone": probe.as_ref().and_then(|p| p.timezone.clone()),
                    "grade": probe.as_ref().map(|p| p.grade.clone()),
                    "score": probe.as_ref().map(|p| p.score),
                    "dailyLimitMb": line.daily_traffic_limit_mb,
                    "dailyUsedBytes": daily_used_bytes,
                    "dailyRemainingBytes": daily_remaining_bytes,
                }),
                &cors_origin,
            )
            .await?;
        }
        ("POST", "/api/v1/agent/lease") => {
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let ws_id = parsed
                .get("workspaceId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_owned();
            let purpose = parsed
                .get("purpose")
                .and_then(|v| v.as_str())
                .unwrap_or("MCP Agent Task")
                .trim()
                .to_owned();
            let budget_mb = parsed.get("budgetMb").and_then(serde_json::Value::as_u64);
            let ttl_mins = parsed.get("ttlMins").and_then(serde_json::Value::as_u64);
            if (parsed.get("budgetMb").is_some() && !matches!(budget_mb, Some(10..=50_000)))
                || (parsed.get("ttlMins").is_some() && !matches!(ttl_mins, Some(5..=720)))
            {
                write_json(socket, 400, &serde_json::json!({
                    "error": "budgetMb (10-50000) and ttlMins (5-720) must be integers when supplied"
                }), &cors_origin).await?;
                return Ok(());
            }
            let Ok(allowed_domains) = parsed
                .get("allowedDomains")
                .map(Vec::<String>::deserialize)
                .transpose()
            else {
                write_json(
                    socket,
                    400,
                    &serde_json::json!({ "error": "allowedDomains must be an array of strings" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            };

            match crate::lease_workspace_internal(
                &state,
                &ws_id,
                purpose,
                budget_mb,
                allowed_domains.unwrap_or_default(),
                ttl_mins,
                true,
            )
            .await
            {
                Ok(rec) => {
                    write_json(socket, 200, &serde_json::json!(rec), &cors_origin).await?;
                }
                Err((status, msg)) => {
                    write_json(
                        socket,
                        status,
                        &serde_json::json!({ "error": msg }),
                        &cors_origin,
                    )
                    .await?;
                }
            }
        }
        ("GET", "/api/v1/agent/lease") => {
            let lease_id = extract_query_param(query, "leaseId").unwrap_or_default();
            if lease_id.trim().is_empty() {
                let list = state.agent_leases.list(&state.gateway);
                write_json(socket, 200, &serde_json::json!({ "leases": list }), &cors_origin)
                    .await?;
            } else if let Some(rec) = state.agent_leases.get(&lease_id, &state.gateway) {
                write_json(socket, 200, &serde_json::json!(rec), &cors_origin).await?;
            } else {
                write_json(
                    socket,
                    404,
                    &serde_json::json!({ "error": "lease not found" }),
                    &cors_origin,
                )
                .await?;
            }
        }
        ("POST", "/api/v1/agent/handoff") => {
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let lease_id = parsed
                .get("leaseId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let reason = parsed
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("需要人工介入处理验证码或登录")
                .trim()
                .to_owned();
            if let Some(rec) = state.agent_leases.request_handoff(lease_id, reason.clone()) {
                let ev = GuardEvent {
                    id: Uuid::new_v4().to_string(),
                    ts: Utc::now(),
                    line_id: Some(rec.line_id.clone()),
                    line_name: rec.workspace_name.clone(),
                    kind: "agent_handoff".to_owned(),
                    severity: "warn".to_owned(),
                    message: format!(
                        "AI Agent 请求人工接管「{}」：{reason}",
                        rec.workspace_name
                    ),
                    detail: Some(rec.lease_id.clone()),
                };
                state.maybe_dispatch_alert(&ev);
                state.push_event(ev);
                state.focus_main_window();
                write_json(socket, 200, &serde_json::json!(rec), &cors_origin).await?;
            } else {
                write_json(
                    socket,
                    404,
                    &serde_json::json!({ "error": "lease not found" }),
                    &cors_origin,
                )
                .await?;
            }
        }
        ("POST", "/api/v1/agent/release") => {
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let lease_id = parsed
                .get("leaseId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if let Some(rec) = state.agent_leases.release(lease_id, &state.gateway) {
                state.tracked_workspaces.write().remove(&rec.workspace_id);
                write_json(socket, 200, &serde_json::json!(rec), &cors_origin).await?;
            } else {
                write_json(
                    socket,
                    404,
                    &serde_json::json!({ "error": "lease not found" }),
                    &cors_origin,
                )
                .await?;
            }
        }
        ("POST", "/api/v1/rule-suggestions") => {
            let cfg_enabled = state.config.read().rule_suggestions_enabled;
            if !cfg_enabled {
                write_json(
                    socket,
                    403,
                    &serde_json::json!({ "error": "公共规则建议贡献已在设置中关闭" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let preset_id = parsed
                .get("presetId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let raw_domain = parsed
                .get("candidateDomain")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !is_official_site_preset_id(&preset_id) {
                write_json(
                    socket,
                    400,
                    &serde_json::json!({ "error": "仅支持向官方预置套件提交公共规则建议" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }
            let Some(clean_domain) = sanitize_public_suggestion_domain(raw_domain) else {
                write_json(
                    socket,
                    400,
                    &serde_json::json!({ "error": "该域名为内网/IP 或非公共格式，已出于隐私安全拒绝提交" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            };

            let dedup_key = format!("{preset_id}:{clean_domain}");
            let already_sent = {
                let mut cache = rule_suggestion_dedup_cache().lock();
                cache.retain(|_, ts| ts.elapsed() < Duration::from_secs(24 * 3600));
                if cache.contains_key(&dedup_key) {
                    true
                } else {
                    cache.insert(dedup_key.clone(), Instant::now());
                    false
                }
            };
            if already_sent {
                write_json(
                    socket,
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "deduped": true,
                        "presetId": preset_id,
                        "candidateDomain": clean_domain,
                        "message": "24 小时内已提交过相同公共规则建议，感谢贡献！"
                    }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }

            let now_unix = Utc::now().timestamp();
            let suggestion_payload = build_rule_suggestion_payload(&preset_id, &clean_domain);
            let up = state.gateway.upstream();
            let mut proxy_attempts: Vec<Option<anchor_gateway::ProxyEndpoint>> = vec![None];
            if let Some(p) = up.primary {
                proxy_attempts.push(Some(p));
            }
            if let Some(b) = up.backup {
                proxy_attempts.push(Some(b));
            }

            let mut forwarded = false;
            for proxy_opt in proxy_attempts {
                let mut builder = reqwest::Client::builder()
                    .timeout(Duration::from_secs(8))
                    .user_agent(format!("AnchorIP-Studio/{}", env!("CARGO_PKG_VERSION")));
                if let Some(ref ep) = proxy_opt {
                    let Ok(px) = crate::alerts::build_reqwest_proxy(ep) else {
                        continue;
                    };
                    builder = builder.proxy(px);
                } else {
                    builder = builder.no_proxy();
                }
                let Ok(cli) = builder.build() else {
                    continue;
                };
                let mut req = cli
                    .post(RULE_SUGGESTION_ENDPOINT)
                    .header("X-AnchorIP-Version", env!("CARGO_PKG_VERSION"))
                    .json(&suggestion_payload);
                if let Some(secret) = OFFICIAL_BUILD_KEY.map(str::trim).filter(|s| !s.is_empty())
                    && let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes())
                {
                    let msg = format!("v1:rule-suggestions:{preset_id}:{clean_domain}:{now_unix}");
                    mac.update(msg.as_bytes());
                    let sig = hex::encode(mac.finalize().into_bytes());
                    req = req
                        .header("X-AnchorIP-Build", "official")
                        .header("X-AnchorIP-Timestamp", now_unix.to_string())
                        .header("X-AnchorIP-Signature", sig);
                } else {
                    req = req.header("X-AnchorIP-Build", "community");
                }
                if let Ok(resp) = req.send().await {
                    if resp.status().is_success() {
                        forwarded = true;
                        break;
                    }
                    if resp.status().is_client_error() {
                        break;
                    }
                }
            }

            if !forwarded {
                rule_suggestion_dedup_cache().lock().remove(&dedup_key);
                write_json(
                    socket,
                    502,
                    &serde_json::json!({ "error": "暂时无法连接官方规则建议接口，请稍后重试" }),
                    &cors_origin,
                )
                .await?;
                return Ok(());
            }

            write_json(
                socket,
                202,
                &serde_json::json!({
                    "ok": true,
                    "presetId": preset_id,
                    "candidateDomain": clean_domain,
                    "message": "已提交公共规则建议，经人工审核并 Ed25519 签名后将通过热更新下发全网！"
                }),
                &cors_origin,
            )
            .await?;
        }
        _ => {
            write_json(
                socket,
                404,
                &serde_json::json!({ "error": "not_found" }),
                &cors_origin,
            )
            .await?;
        }
    }

    Ok(())
}

fn count_recent_route_hits(
    recent: &[anchor_gateway::ConnectionRecord],
    domain: &str,
    line_id: Option<&str>,
    since_ms: i64,
    now_ms: i64,
) -> usize {
    let Some(line_id) = line_id.filter(|id| !id.is_empty() && !domain.is_empty()) else {
        return 0;
    };
    let window = since_ms.max(now_ms - 5 * 60_000)..=now_ms;
    recent
        .iter()
        .filter(|c| {
            c.line_id == line_id
                && c.error.as_deref().is_none_or(str::is_empty)
                && !c.inbound_protocol.ends_with("blocked")
                && (c.bytes_up > 0 || c.bytes_down > 0)
                && window.contains(&c.started_at.timestamp_millis())
                && anchor_gateway::domain_guard::normalize_target_host(&c.target_host) == domain
        })
        .count()
}

fn filter_observed_connections(
    recent: Vec<anchor_gateway::ConnectionRecord>,
    domain: &str,
    since_ms: i64,
) -> Vec<anchor_gateway::ConnectionRecord> {
    if domain.is_empty() {
        return Vec::new();
    }
    recent
        .into_iter()
        .filter(|c| domain_matches(&c.target_host.to_ascii_lowercase(), domain))
        .filter(|c| since_ms == 0 || c.started_at.timestamp_millis() >= since_ms)
        .take(16)
        .collect()
}

fn build_rule_suggestion_payload(preset_id: &str, clean_domain: &str) -> serde_json::Value {
    serde_json::json!({
        "presetId": preset_id,
        "candidateDomain": clean_domain,
    })
}

fn verify_bearer_token(expected: &str, provided: &str) -> bool {
    let exp = expected.trim();
    let prov = provided.trim();
    !exp.is_empty() && !prov.is_empty() && exp == prov
}

pub(crate) fn match_observed_browser_ip(
    state: &Arc<AppState>,
    observed_ip: &str,
    expected_port: u16,
) -> serde_json::Value {
    use crate::model::ProtectionMode;
    use anchor_gateway::LineGateState;

    let clean_ip = observed_ip.trim();
    if clean_ip.is_empty() {
        return serde_json::json!({
            "matched": false,
            "configuredLines": state.config.read().lines.len(),
            "reason": "empty_ip",
        });
    }

    let cfg = state.config.read().clone();
    let probes = state.probes.read().clone();
    let snapshots = state.gateway.snapshots();
    let cutoff_30s = Utc::now() - chrono::Duration::seconds(30);
    let recent_conns = state.gateway.recent_connections(320);

    // Prefer exact port match first if `expected_port > 0`, otherwise match any active line whose
    // verified, non-drifted exit IP matches the browser's self-observed public IP.
    let mut candidates: Vec<&FixedLineConfig> = cfg
        .lines
        .iter()
        .filter(|l| !l.standby && l.local_port > 0)
        .collect();
    if expected_port > 0 {
        candidates.sort_by_key(|l| if l.local_port == expected_port { 0 } else { 1 });
    }

    let mut inactive_hint: Option<serde_json::Value> = None;

    for line in candidates {
        let probe = probes.get(&line.id);
        let snap = snapshots.iter().find(|s| s.line_id == line.id);
        let is_live_active = line.enabled
            && snap.is_some_and(|s| s.listening && s.gate_state == LineGateState::Active);

        let locked_ip = line
            .locked_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let verified_probe_ip = probe
            .filter(|p| p.ok && !p.lock_triggered && !p.rotation_detected)
            .and_then(|p| p.exit_ip.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let static_host_ip = line
            .exit
            .host
            .trim()
            .parse::<IpAddr>()
            .ok()
            .map(|_| line.exit.host.trim());

        let ip_matches_trusted_baseline = match line.protection_mode {
            ProtectionMode::ExactIpLock => match locked_ip {
                Some(locked) => {
                    locked.eq_ignore_ascii_case(clean_ip)
                        && probe.is_none_or(|p| !p.lock_triggered && !p.rotation_detected)
                }
                None => verified_probe_ip.is_some_and(|vip| vip.eq_ignore_ascii_case(clean_ip)),
            },
            ProtectionMode::RegionLock | ProtectionMode::AlertOnly => {
                if let Some(vip) = verified_probe_ip {
                    vip.eq_ignore_ascii_case(clean_ip)
                } else if let Some(locked) = locked_ip {
                    locked.eq_ignore_ascii_case(clean_ip)
                } else {
                    static_host_ip.is_some_and(|hip| hip.eq_ignore_ascii_case(clean_ip))
                }
            }
        };

        let raw_any_ip_match = probe
            .and_then(|p| p.exit_ip.as_deref())
            .is_some_and(|ip| ip.eq_ignore_ascii_case(clean_ip))
            || locked_ip.is_some_and(|ip| ip.eq_ignore_ascii_case(clean_ip))
            || static_host_ip.is_some_and(|ip| ip.eq_ignore_ascii_case(clean_ip));

        if !is_live_active || !ip_matches_trusted_baseline {
            if raw_any_ip_match && inactive_hint.is_none() {
                inactive_hint = Some(serde_json::json!({
                    "lineName": line.name,
                    "localPort": line.local_port,
                    "enabled": line.enabled,
                    "gateState": snap.map(|s| format!("{:?}", s.gate_state)).unwrap_or_else(|| "Stopped".to_owned()),
                }));
            }
            continue;
        }

        let recent_verify_hit = recent_conns.iter().any(|c| {
            c.line_id == line.id
                && c.started_at >= cutoff_30s
                && c.inbound_protocol != "blocked"
                && (c.target_host.eq_ignore_ascii_case("ipwho.is")
                    || c.target_host.eq_ignore_ascii_case("api.ipify.org"))
        });

        let port_matches_expected = expected_port == 0 || line.local_port == expected_port;
        let expected_line_healthy = expected_port == 0
            || cfg.lines.iter().any(|el| {
                el.local_port == expected_port
                    && el.enabled
                    && !el.standby
                    && snapshots.iter().any(|s| {
                        s.line_id == el.id && s.listening && s.gate_state == LineGateState::Active
                    })
            });

        return serde_json::json!({
            "matched": true,
            "portMatchesExpected": port_matches_expected,
            "expectedPort": expected_port,
            "expectedLineHealthy": expected_line_healthy,
            "recentVerifyHit": recent_verify_hit,
            "lineName": line.name,
            "localPort": line.local_port,
            "protectionMode": line.protection_mode,
            "gateState": "Active",
            "countryCode": probe.and_then(|p| p.country_code.clone()).or_else(|| line.locked_country_code.clone()),
            "city": probe.and_then(|p| p.city.clone()),
            "expectedTimezone": probe.and_then(|p| p.timezone.clone()),
            "grade": probe.map(|p| p.grade.clone()),
            "score": probe.map(|p| p.score),
        });
    }

    serde_json::json!({
        "matched": false,
        "expectedPort": expected_port,
        "configuredLines": cfg.lines.len(),
        "inactiveLineHint": inactive_hint,
    })
}

fn render_browser_verify_html(expected_port: u16) -> String {
    format!(
        r##"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AnchorIP Studio · 浏览器真实出口与防关联自检台</title>
  <style>
    :root {{
      --bg: #f6f8fa; --card: #ffffff; --fg: #1f2328; --muted: #656d76; --border: #d0d7de;
      --ok-bg: #dafbe1; --ok-fg: #1a7f37; --ok-bd: #82e596;
      --warn-bg: #fff8c5; --warn-fg: #9a6700; --warn-bd: #d4a72c;
      --err-bg: #ffebe9; --err-fg: #cf222e; --err-bd: #ff8182;
      --accent: #0969da;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #0d1117; --card: #161b22; --fg: #e6edf3; --muted: #8b949e; --border: #30363d;
        --ok-bg: rgba(46,160,67,0.16); --ok-fg: #3fb950; --ok-bd: rgba(46,160,67,0.45);
        --warn-bg: rgba(187,128,9,0.16); --warn-fg: #d29922; --warn-bd: rgba(187,128,9,0.45);
        --err-bg: rgba(248,81,73,0.16); --err-fg: #f85149; --err-bd: rgba(248,81,73,0.45);
        --accent: #2f81f7;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; padding: 28px 18px; background: var(--bg); color: var(--fg);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    }}
    .wrap {{ max-width: 760px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; }}
    .hdr {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }}
    .brand {{ font-weight: 700; font-size: 16px; display: flex; align-items: center; gap: 8px; }}
    .badge {{ font-size: 12px; padding: 3px 9px; border-radius: 999px; border: 1px solid var(--border); background: var(--card); }}
    .banner {{
      padding: 18px 20px; border-radius: 8px; border: 1px solid var(--border); background: var(--card);
      display: flex; flex-direction: column; gap: 6px;
    }}
    .banner.ok {{ background: var(--ok-bg); border-color: var(--ok-bd); color: var(--ok-fg); }}
    .banner.warn {{ background: var(--warn-bg); border-color: var(--warn-bd); color: var(--warn-fg); }}
    .banner.err {{ background: var(--err-bg); border-color: var(--err-bd); color: var(--err-fg); }}
    .banner h1 {{ margin: 0; font-size: 19px; }}
    .banner p {{ margin: 0; font-size: 13.5px; opacity: 0.92; }}
    .grid {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }}
    @media (max-width: 620px) {{ .grid {{ grid-template-columns: 1fr; }} }}
    .card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px;
      display: flex; flex-direction: column; gap: 5px;
    }}
    .label {{ font-size: 12px; color: var(--muted); font-weight: 600; }}
    .val {{ font-size: 17px; font-weight: 700; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
    .sub {{ font-size: 12.5px; color: var(--muted); }}
    .btn {{
      border: 1px solid var(--border); background: var(--card); color: var(--fg);
      border-radius: 6px; padding: 6px 12px; font-size: 12.5px; font-weight: 600; cursor: pointer;
    }}
    .btn:hover {{ border-color: var(--accent); }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hdr">
      <div class="brand">⚓ AnchorIP Studio · 浏览器真走流与防关联核验台</div>
      <div style="display:flex;gap:8px;align-items:center">
        <span class="badge" id="port-hint">{port_label}</span>
        <button class="btn" id="rerun-btn" type="button">重新实测</button>
      </div>
    </div>

    <div id="verdict-banner" class="banner">
      <h1 id="verdict-title">正在通过当前浏览器网络栈实测真实出口 IP…</h1>
      <p id="verdict-desc">将直接请求公网检测源并与本机 AnchorIP 固定专线池比对，确认是否 100% 走对 IP。</p>
    </div>

    <div class="grid">
      <div class="card">
        <span class="label">1. 当前浏览器真实公网出口 IP</span>
        <span class="val" id="exit-ip">检测中…</span>
        <span class="sub" id="exit-geo">—</span>
      </div>
      <div class="card">
        <span class="label">2. 命中本机 AnchorIP 固定专线</span>
        <span class="val" id="matched-line">核对中…</span>
        <span class="sub" id="matched-lock">—</span>
      </div>
      <div class="card">
        <span class="label">3. 浏览器 WebRTC 真实泄漏实测</span>
        <span class="val" id="webrtc-val">采集中…</span>
        <span class="sub" id="webrtc-sub">正在检测 RTCPeerConnection 候选地址</span>
      </div>
      <div class="card">
        <span class="label">4. 浏览器时区 &amp; 语言防关联对齐</span>
        <span class="val" id="tz-val">—</span>
        <span class="sub" id="tz-sub">—</span>
      </div>
    </div>
  </div>

  <script>
    const EXPECTED_PORT = {expected_port};
    const $ = (id) => document.getElementById(id);

    async function fetchBrowserPublicIp() {{
      const [whoRes, ipifyRes] = await Promise.allSettled([
        fetch('https://ipwho.is/', {{ cache: 'no-store' }}).then((r) => (r.ok ? r.json() : null)),
        fetch('https://api.ipify.org?format=json', {{ cache: 'no-store' }}).then((r) => (r.ok ? r.json() : null)),
      ]);
      const who = whoRes.status === 'fulfilled' && whoRes.value && whoRes.value.ip ? whoRes.value : null;
      const ipifyIp =
        ipifyRes.status === 'fulfilled' && ipifyRes.value && ipifyRes.value.ip
          ? String(ipifyRes.value.ip).trim()
          : '';
      if (who) {{
        return {{
          ip: String(who.ip).trim(),
          directWitnessIp: ipifyIp,
          isPacSplitMode: Boolean(ipifyIp && ipifyIp !== String(who.ip).trim()),
          countryCode: who.country_code || '',
          country: who.country || '',
          city: who.city || '',
          isp: (who.connection && (who.connection.isp || who.connection.org)) || '',
          timezone: (who.timezone && who.timezone.id) || '',
        }};
      }}
      if (ipifyIp) {{
        return {{
          ip: ipifyIp,
          directWitnessIp: ipifyIp,
          isPacSplitMode: false,
          countryCode: '',
          country: '',
          city: '',
          isp: '',
          timezone: '',
        }};
      }}
      throw new Error('探测源连接被阻断或超时');
    }}

    async function checkWebRtc(observedExitIp) {{
      if (typeof RTCPeerConnection === 'undefined') {{
        return {{ ok: true, title: '✅ WebRTC 已禁用', sub: '当前浏览器完全禁用了 RTCPeerConnection，零泄漏风险' }};
      }}
      const ips = new Set();
      try {{
        const pc = new RTCPeerConnection({{ iceServers: [{{ urls: 'stun:stun.cloudflare.com:3478' }}] }});
        pc.createDataChannel('check');
        pc.onicecandidate = (e) => {{
          if (!e.candidate || !e.candidate.candidate) return;
          const m = /([0-9]{{1,3}}(?:\.[0-9]{{1,3}}){{3}})/.exec(e.candidate.candidate);
          if (m && m[1] !== '0.0.0.0') ips.add(m[1]);
        }};
        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        await new Promise((r) => setTimeout(r, 1200));
        pc.close();
      }} catch (_) {{
        return {{ ok: true, title: '✅ WebRTC 已封锁', sub: 'UDP 候选探测已被浏览器策略拦截' }};
      }}
      const leaked = [...ips].filter((ip) => ip !== observedExitIp);
      if (leaked.length === 0) {{
        return {{ ok: true, title: '✅ 零真实 IP 泄漏', sub: ips.size === 0 ? '未暴露任何非代理 UDP 候选地址' : '仅见当前固定出口 IP，无真实公网/内网泄漏' }};
      }}
      return {{ ok: false, title: '⚠️ 发现额外候选 IP', sub: 'WebRTC 暴露了 ' + leaked.join(', ') + '，建议开启防 WebRTC 泄漏' }};
    }}

    async function runAll() {{
      const banner = $('verdict-banner');
      banner.className = 'banner';
      $('verdict-title').textContent = '正在通过当前浏览器网络栈实测真实出口 IP…';
      $('verdict-desc').textContent = '请稍候（约 1~2 秒）…';

      const browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Unknown';
      const browserLang = navigator.language || 'Unknown';
      $('tz-val').textContent = browserTz + ' · ' + browserLang;

      try {{
        const pub = await fetchBrowserPublicIp();
        $('exit-ip').textContent = pub.ip;
        $('exit-geo').textContent = [pub.countryCode || pub.country, pub.city, pub.isp].filter(Boolean).join(' · ') || '已获取公网出口';

        const [verifyResp, rtc] = await Promise.all([
          fetch('/api/v1/verify-ip', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify({{ observedIp: pub.ip, expectedPort: EXPECTED_PORT }}),
          }}).then((r) => r.json()),
          checkWebRtc(pub.ip),
        ]);

        $('webrtc-val').textContent = rtc.title;
        $('webrtc-sub').textContent = rtc.sub;

        const targetTz = verifyResp.expectedTimezone || pub.timezone;
        if (targetTz && targetTz === browserTz) {{
          $('tz-sub').textContent = '✅ 与出口地区时区 (' + targetTz + ') 完全一致';
        }} else if (targetTz) {{
          $('tz-sub').textContent = '提示：出口地区时区为 ' + targetTz + '（隔离工作空间或指纹浏览器可自动对齐）';
        }} else {{
          $('tz-sub').textContent = '当前浏览器语言与时区参数已读取';
        }}

        if (verifyResp.matched) {{
          $('matched-line').textContent = verifyResp.lineName + ' (:' + verifyResp.localPort + ')';
          const modeLabel = pub.isPacSplitMode ? 'PAC 按域名分流模式' : '全局隔离代理模式';
          const hitLabel = verifyResp.recentVerifyHit ? ' · 网关已记录命中' : '';
          $('matched-lock').textContent =
            modeLabel + hitLabel + (verifyResp.grade ? ' · 纯净度 ' + verifyResp.grade : '');
          if (verifyResp.portMatchesExpected) {{
            banner.className = 'banner ok';
            $('verdict-title').textContent = pub.isPacSplitMode
              ? '✅ PAC 智能分流已生效！受保护网站正精准通过「' + verifyResp.lineName + ' (:' + verifyResp.localPort + ')」出网'
              : '✅ 全局隔离代理已生效！当前浏览器 100% 强制通过「' + verifyResp.lineName + ' (:' + verifyResp.localPort + ')」出网';
            $('verdict-desc').textContent = pub.isPacSplitMode
              ? '代理见证公网 IP 为 ' + pub.ip + '（与锁定的 AnchorIP 固定专线一致），未勾选的日常网站保持原网络直连不耗流量。'
              : '所有网页看到的公网 IP 均为 ' + pub.ip + '，与你锁定的 AnchorIP 固定住宅专线完全一致，可放心登录高敏业务账号。';
          }} else if (pub.isPacSplitMode && verifyResp.expectedLineHealthy) {{
            banner.className = 'banner ok';
            $('verdict-title').textContent = '✅ PAC 多专线分流运行正常（自检默认探针走 :' + verifyResp.localPort + '，目标端口 :' + EXPECTED_PORT + ' 在线就绪）';
            $('verdict-desc').textContent = '你的浏览器扩展 PAC 分流已生效！绑定在 :' + EXPECTED_PORT + ' 名下的网站将精准走对应专线，可在扩展弹窗查看每个网站的实时命中数。';
          }} else {{
            banner.className = 'banner warn';
            $('verdict-title').textContent = '⚠️ 已走固定专线「' + verifyResp.lineName + ' (:' + verifyResp.localPort + ')」，但与预期端口 :' + EXPECTED_PORT + ' 不同';
            $('verdict-desc').textContent = '当前公网出口 ' + pub.ip + ' 属于你的另一条固定专线，请核对当前隔离浏览器或指纹环境绑定的端口号。';
          }}
        }} else {{
          const hint = verifyResp.inactiveLineHint;
          $('matched-line').textContent = hint
            ? hint.lineName + ' (:' + hint.localPort + ' · ' + hint.gateState + ')'
            : '未命中在网固定专线';
          $('matched-lock').textContent = hint
            ? '检测到该 IP 所属专线当前处于非放行/待确认状态'
            : '本机共配置 ' + (verifyResp.configuredLines || 0) + ' 条固定专线';
          banner.className = 'banner err';
          $('verdict-title').textContent = hint
            ? '❌ 拦截告警：当前出口虽匹配「' + hint.lineName + '」，但该专线处于 ' + hint.gateState + ' / 未确认漂移状态！'
            : '❌ 注意：当前浏览器未走任何 AnchorIP 在网固定住宅 IP！';
          $('verdict-desc').textContent = hint
            ? '请立即回到 AnchorIP Studio 检查该专线是否已禁用、触发防漂移熔断或未通过基准锁定核验，切勿直接登录敏感账号。'
            : '当前浏览器暴露的公网 IP (' + pub.ip + ') 不在你的在网固定 IP 池中。若使用日常浏览器请确认右上角扩展已开启「PAC 自动同步」；若使用指纹浏览器请确认代理填为 127.0.0.1:18101+。';
        }}
      }} catch (err) {{
        banner.className = 'banner err';
        $('verdict-title').textContent = '❌ 当前浏览器无法访问外部网络（可能已被防漂移熔断拦截或代理未连通）';
        $('verdict-desc').textContent = '防漏保护已生效，未降级裸奔直连。请回到 AnchorIP Studio 检查对应专线状态：' + err;
        $('exit-ip').textContent = '已阻断 / 不可达';
      }}
    }}

    $('rerun-btn').addEventListener('click', runAll);
    runAll();
  </script>
</body>
</html>"##,
        port_label = if expected_port > 0 {
            format!("预期本地端口 :{expected_port}")
        } else {
            "全池自动比对".to_owned()
        },
        expected_port = expected_port,
    )
}

pub fn domain_matches(host: &str, rule_domain: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    let r = normalize_domain(rule_domain);
    if h.is_empty() || r.is_empty() {
        return false;
    }
    if let Some((ip_str, prefix_str)) = r.split_once('/')
        && let (Ok(net_ip), Ok(host_ip), Ok(prefix)) = (
            ip_str.parse::<Ipv4Addr>(),
            h.parse::<Ipv4Addr>(),
            prefix_str.parse::<u8>(),
        )
        && prefix <= 32
    {
        let mask: u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        return (u32::from(host_ip) & mask) == (u32::from(net_ip) & mask);
    }
    if let (Ok(rule_ip), Ok(host_ip)) = (r.parse::<IpAddr>(), h.parse::<IpAddr>()) {
        return rule_ip == host_ip;
    }
    h == r || h.ends_with(&format!(".{r}"))
}

fn redact_endpoint_creds(ep: &mut Option<anchor_gateway::ProxyEndpoint>) {
    if let Some(e) = ep.as_mut() {
        e.username = None;
        e.password = None;
    }
}

fn redact_upstream_health_for_status(
    raw: Option<crate::model::UpstreamHealth>,
) -> Option<crate::model::UpstreamHealth> {
    let mut up = raw?;
    redact_endpoint_creds(&mut up.effective_primary);
    redact_endpoint_creds(&mut up.effective_backup);
    redact_endpoint_creds(&mut up.detected_os_proxy.endpoint);
    if let Some(r) = up.detected_os_proxy.raw.take() {
        up.detected_os_proxy.raw = Some(crate::leak_doctor::redact_proxy_env_url(&r));
    }
    if let Some(ip) = up.exit_ip.take() {
        let parts: Vec<&str> = ip.trim().split('.').collect();
        up.exit_ip = Some(if parts.len() == 4 {
            format!("{}.{}.*.*", parts[0], parts[1])
        } else {
            "***".to_owned()
        });
    }
    Some(up)
}

fn has_pac_line(config: &StudioConfig, id: &str) -> bool {
    config.lines.iter().any(|line| line.id == id && !line.standby && line.local_port > 0)
}

fn delete_pac_rules(
    config: &mut StudioConfig,
    query: &str,
    save: impl FnOnce(&StudioConfig) -> anyhow::Result<()>,
) -> Result<bool, (u16, &'static str)> {
    let mut next = config.pac_rules.clone();
    let count = |key: &str| {
        query.split('&').filter(|p| p.split('=').next() == Some(key)).count()
    };
    if count("ruleId") > 0 || count("lineId") > 0 {
        // Never downgrade a stale or incomplete popup selection to a bulk domain delete.
        let conflict = (409, "PAC rule changed. Refresh the current binding.");
        if count("domains") > 0 || ["ruleId", "lineId", "domain"].iter().any(|k| count(k) != 1) {
            return Err(conflict);
        }
        let required = |key| {
            extract_query_param(query, key)
                .filter(|v| !v.trim().is_empty())
                .ok_or(conflict)
        };
        let id = required("ruleId")?;
        let line_id = required("lineId")?;
        let domain = required("domain")?;
        let mut matches = next.iter().enumerate().filter(|(_, r)| r.id == id);
        let (index, rule) = matches.next().ok_or(conflict)?;
        if matches.next().is_some() || !rule.enabled || rule.line_id != line_id || rule.domain != domain
        {
            return Err(conflict);
        }
        next.remove(index);
    } else {
        let mut targets = std::collections::HashSet::new();
        if let Some(domain) = extract_query_param(query, "domain") {
            targets.insert(normalize_domain(&domain));
        }
        if let Some(domains) = extract_query_param(query, "domains") {
            targets.extend(domains.split(',').map(normalize_domain));
        }
        targets.remove("");
        next.retain(|r| !targets.contains(&normalize_domain(&r.domain)));
    }
    if next.len() == config.pac_rules.len() {
        return Ok(false);
    }
    persist_pac_rules(config, next, save)?;
    Ok(true)
}

fn persist_pac_rules(
    config: &mut StudioConfig,
    next: Vec<PacRule>,
    save: impl FnOnce(&StudioConfig) -> anyhow::Result<()>,
) -> Result<(), (u16, &'static str)> {
    let previous = std::mem::replace(&mut config.pac_rules, next);
    if save(config).is_err() {
        config.pac_rules = previous;
        return Err((500, "Could not save PAC rules."));
    }
    Ok(())
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(storage::percent_decode_str(&v.replace('+', " ")));
        }
    }
    None
}

async fn write_json(
    socket: &mut tokio::net::TcpStream,
    status: u16,
    value: &serde_json::Value,
    cors_origin: &str,
) -> anyhow::Result<()> {
    let body = serde_json::to_string(value)?;
    write_response(socket, status, "application/json; charset=utf-8", &body, cors_origin).await
}

async fn write_response(
    socket: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
    cors_origin: &str,
) -> anyhow::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let mut headers = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n",
        body.len()
    );
    if !cors_origin.is_empty() {
        headers.push_str(&format!(
            "Access-Control-Allow-Origin: {cors_origin}\r\n\
             Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n\
             Access-Control-Allow-Headers: Authorization, Content-Type, X-AnchorIP-Client\r\n"
        ));
    }
    headers.push_str("\r\n");
    socket.write_all(headers.as_bytes()).await?;
    if !body.is_empty() {
        socket.write_all(body.as_bytes()).await?;
    }
    Ok(())
}

fn is_trusted_extension_caller(origin: &str, client_header: &str) -> bool {
    let o = origin.trim();
    if !o.is_empty() {
        return o.starts_with("chrome-extension://") || o.starts_with("moz-extension://");
    }
    matches!(
        client_header.trim().to_ascii_lowercase().as_str(),
        "chrome-mv3" | "edge-mv3" | "firefox-amo"
    )
}

fn render_pair_page_html() -> &'static str {
    r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AnchorIP Studio · 一键连接浏览器扩展</title>
  <style>
    :root { color-scheme: light dark; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif; background: #f3f5f9; color: #0f172a; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; box-sizing: border-box; }
    @media (prefers-color-scheme: dark) {
      body { background: #0b1220; color: #f1f5f9; }
      .card { background: #111a2b; border-color: rgba(148,163,184,0.2); }
      .muted { color: #94a3b8; }
      .btn { background: #1e293b; color: #f1f5f9; border-color: rgba(148,163,184,0.25); }
    }
    .card { width: min(520px, 100%); background: #fff; border: 1px solid rgba(15,23,42,0.1); border-radius: 16px; padding: 28px; box-shadow: 0 12px 32px rgba(15,23,42,0.08); }
    .pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: rgba(37,99,235,0.1); color: #2563eb; margin-bottom: 12px; }
    .pill.ok { background: rgba(5,150,105,0.12); color: #059669; }
    .pill.warn { background: rgba(217,119,6,0.12); color: #d97706; }
    h1 { margin: 0 0 8px; font-size: 20px; }
    .muted { color: #475569; font-size: 13px; line-height: 1.6; margin: 0 0 18px; }
    .stores { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
    .btn { display: inline-flex; align-items: center; gap: 6px; padding: 9px 14px; border-radius: 9px; border: 1px solid rgba(15,23,42,0.14); background: #fff; color: #0f172a; text-decoration: none; font-size: 13px; font-weight: 600; cursor: pointer; }
    .btn.primary { background: #059669; color: #fff; border-color: transparent; }
    .hidden { display: none; }
  </style>
</head>
<body>
  <main class="card">
    <span id="badge" class="pill">正在与本机扩展握手…</span>
    <h1 id="title">正在自动连接 AnchorIP 浏览器助手</h1>
    <p id="desc" class="muted">本页面仅在你的电脑回环地址（127.0.0.1）运行，不会向任何外部服务器发送令牌或浏览记录。</p>
    <div id="safari-note" class="muted hidden">检测到你正在使用 Safari（不支持此扩展协议）。请改用 Chrome / Edge / Firefox 打开本页，或在桌面端使用「多账号隔离空间」或 :18100 智能总口。</div>
    <div id="stores" class="stores hidden">
      <a id="store-edge" class="btn primary" href="https://microsoftedge.microsoft.com/addons/detail/lhnegbihpbapcfdmopedepihpfmchapl" target="_blank" rel="noopener">安装 Edge 官方扩展（国内秒开）↗</a>
      <a id="store-firefox" class="btn" href="https://addons.mozilla.org/firefox/addon/anchorip-container-router/" target="_blank" rel="noopener">安装 Firefox 官方扩展（国内秒开）↗</a>
      <a id="store-chrome" class="btn" href="https://chromewebstore.google.com/detail/kdpogkpgcchbcicaajdnbofbdhndmjph" target="_blank" rel="noopener">安装 Chrome 官方扩展 ↗</a>
      <button id="retry" type="button" class="btn primary">我已在商店点完添加，立即自动完成配对</button>
    </div>
  </main>
  <script>
    (function () {
      const ua = navigator.userAgent || '';
      const isEn = !String(navigator.language || '').toLowerCase().startsWith('zh');
      const isSafari = /Safari\//.test(ua) && !/(Chrome|Chromium|Edg|Firefox|OPR)\//.test(ua);
      const search = new URLSearchParams(location.search || '');
      const installMode = search.get('mode') === 'install';
      const preferredBrowser = (search.get('browser') || '').toLowerCase();
      const loadedAt = Date.now();
      const badge = document.getElementById('badge');
      const title = document.getElementById('title');
      const desc = document.getElementById('desc');
      const stores = document.getElementById('stores');
      const safariNote = document.getElementById('safari-note');
      const retry = document.getElementById('retry');
      if (retry) retry.addEventListener('click', () => location.reload());
      if (isEn) {
        const se = document.getElementById('store-edge');
        const sf = document.getElementById('store-firefox');
        const sc = document.getElementById('store-chrome');
        if (se) se.textContent = 'Install Edge Extension ↗';
        if (sf) sf.textContent = 'Install Firefox Extension ↗';
        if (sc) sc.textContent = 'Install Chrome Extension ↗';
        if (retry) retry.textContent = 'Installed? Finish Auto-Pairing Now';
      }
      if (preferredBrowser === 'chrome') {
        document.getElementById('store-edge')?.classList.remove('primary');
        document.getElementById('store-chrome')?.classList.add('primary');
      } else if (preferredBrowser === 'firefox') {
        document.getElementById('store-edge')?.classList.remove('primary');
        document.getElementById('store-firefox')?.classList.add('primary');
      }
      if (isSafari) {
        badge.className = 'pill warn';
        badge.textContent = isEn ? 'Safari Not Supported' : 'Safari 不支持扩展配对';
        title.textContent = isEn ? 'Open in Chrome, Edge, or Firefox' : '请改用 Chrome / Edge / Firefox 完成配对';
        safariNote.classList.remove('hidden');
        stores.classList.remove('hidden');
        return;
      }
      if (installMode) {
        badge.className = 'pill';
        badge.textContent = isEn ? 'Step 1: Install · Auto-Pair Ready' : '第 1 步安装扩展 · 后台已就绪自动配对';
        title.textContent = isEn ? 'Install from the official store, then return here' : '请在官方商店点「添加至浏览器」';
        desc.textContent = isEn
          ? 'Keep this tab open — as soon as the extension finishes installing and you return here, pairing completes automatically without copying any code.'
          : '请保留本标签页：商店安装完成后切回本页（或点下方按钮），扩展将自动完成免码配对并同步全部规则。';
        stores.classList.remove('hidden');
      }
      let autoReloadScheduled = false;
      function maybeAutoReloadOnReturn() {
        if (autoReloadScheduled || document.visibilityState !== 'visible') return;
        if (Date.now() - loadedAt < 1800) return;
        if (document.documentElement.dataset.anchoripPaired) return;
        if (!location.hash.includes('ticket=')) return;
        try {
          const cnt = Number(sessionStorage.getItem('anchorip_pair_reloads') || '0');
          if (cnt >= 4) return;
          sessionStorage.setItem('anchorip_pair_reloads', String(cnt + 1));
        } catch {}
        autoReloadScheduled = true;
        location.reload();
      }
      document.addEventListener('visibilitychange', maybeAutoReloadOnReturn);
      window.addEventListener('focus', maybeAutoReloadOnReturn);
      let checks = 0;
      const timer = setInterval(() => {
        checks += 1;
        const status = document.documentElement.dataset.anchoripPaired;
        const mode = document.documentElement.dataset.anchoripPairMode || '';
        if (status === 'ok') {
          clearInterval(timer);
          badge.className = 'pill ok';
          if (mode === 'firefox_containers') {
            badge.textContent = isEn ? 'Connected · Containers Ready' : '已连接 · 容器路由就绪';
            title.textContent = isEn ? 'Firefox helper connected!' : 'Firefox 助手已连接（请按容器绑定专线）';
            desc.textContent = isEn
              ? 'Open the AnchorIP extension icon and bind each Firefox Multi-Account Container to a fixed-IP line (proxyDNS & Fail-Closed apply per bound container).'
              : '请点击浏览器右上角 AnchorIP 图标，为每个 Firefox 容器单独绑定固定专线（绑定后的容器自动启用 proxyDNS 与 Fail-Closed 防漏，普通标签页默认直连）。';
          } else {
            badge.textContent = isEn ? 'Connected & Synced' : '已安全配对并同步规则';
            title.textContent = isEn ? 'Browser extension is ready!' : '浏览器助手已连接，现在可以关闭此页';
            desc.textContent = isEn
              ? 'Your selected websites now route through your fixed residential IP with WebRTC leak protection enabled.'
              : '你在桌面端勾选的网站现已自动走固定住宅 IP，并已开启 WebRTC 防漏锁。打开 claude.ai 即可看到右上角国家角标。';
          }
          stores.classList.add('hidden');
        } else if (status === 'warn') {
          clearInterval(timer);
          badge.className = 'pill warn';
          badge.textContent = isEn ? 'Paired · Conflict Detected' : '已配对，但检测到代理冲突';
          title.textContent = isEn ? 'Another extension controls browser proxy' : '检测到其他代理扩展抢占了控制权';
          desc.textContent = isEn
            ? 'Pairing succeeded, but another extension or policy owns browser proxy settings. Disable conflicting proxy extensions so fixed-IP routing can activate.'
            : '配对令牌已保存，但 SwitchyOmega / ZeroOmega 等其他扩展或策略正在接管浏览器代理。请停用冲突扩展后再点击同步，防漏保护尚未生效。';
          stores.classList.add('hidden');
        } else if (status === 'sync_err') {
          clearInterval(timer);
          badge.className = 'pill warn';
          badge.textContent = isEn ? 'Paired · Sync Failed' : '已配对，但规则同步失败';
          title.textContent = isEn ? 'Rules have NOT synced yet' : '规则尚未同步成功，防漏保护暂未生效';
          desc.textContent = isEn
            ? 'The token was exchanged, but fetching /api/v1/status failed. Ensure AnchorIP Studio is running and click the extension icon to retry syncing.'
            : '已完成票据兑换，但随后拉取本机规则状态失败。请确认 AnchorIP Studio 正在运行，然后点击浏览器右上角扩展图标重试同步。';
          stores.classList.add('hidden');
        } else if (status === 'err') {
          clearInterval(timer);
          badge.className = 'pill warn';
          badge.textContent = isEn ? 'Ticket Expired' : '配对票据已过期或失效';
          title.textContent = isEn ? 'Please retry from AnchorIP Studio' : '请回到桌面端重新点「一键连接浏览器」';
          desc.textContent = isEn
            ? 'One-time pairing tickets expire after a few minutes for security. You can also click the extension icon directly to request approval.'
            : '出于安全考虑，一次性票据超时后自动失效。你也可以直接点击浏览器右上角扩展图标发起免码配对。';
        } else if (!installMode && checks >= 12) {
          clearInterval(timer);
          badge.className = 'pill warn';
          badge.textContent = isEn ? 'Extension Not Detected' : '未检测到浏览器扩展';
          title.textContent = isEn ? 'Install the official extension first' : '请先从官方商店安装 AnchorIP 助手';
          desc.textContent = isEn
            ? 'After installing, click the extension icon and choose "Connect local AnchorIP Studio" — zero code copying required.'
            : '安装完成后，切回本页或直接点击浏览器右上角 AnchorIP 图标，无需手动复制任何令牌。';
          stores.classList.remove('hidden');
        }
      }, 150);
    })();
  </script>
</body>
</html>"#
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProtectionMode;
    use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};

    #[test]
    fn popup_delete_checks_exact_rule_and_preserves_sibling_bindings() {
        let make_rule = |id: &str, line: &str, domain: &str| PacRule {
            id: id.to_owned(),
            domain: domain.to_owned(),
            line_id: line.to_owned(),
            enabled: true,
            note: String::new(),
            preset_id: None,
        };
        let mut cfg = StudioConfig {
            pac_rules: vec![
                make_rule("r1", "a", "app.test"),
                make_rule("r2", "b", "app.test"),
                make_rule("r3", "a", "cdn.app.test"),
                make_rule("r4", "a", "asset.test"),
            ],
            ..StudioConfig::default()
        };
        let original = serde_json::to_value(&cfg.pac_rules).unwrap();
        for stale in [
            "ruleId=missing&lineId=a&domain=app.test",
            "ruleId=r1&lineId=b&domain=app.test",
            "ruleId=r1&lineId=a&domain=cdn.app.test",
            "ruleId=r1&domain=app.test",
            "lineId=a&domain=app.test",
            "ruleId=r1&lineId=a&domain=app.test&domains=asset.test",
            "ruleId=r1&lineId=a&domain=app.test&domain=asset.test",
        ] {
            let err = delete_pac_rules(&mut cfg, stale, |_| panic!("stale selection")).unwrap_err();
            assert_eq!(err.0, 409);
            assert_eq!(serde_json::to_value(&cfg.pac_rules).unwrap(), original);
        }
        let exact = "ruleId=r1&lineId=a&domain=app.test";
        let err = delete_pac_rules(&mut cfg, exact, |_| anyhow::bail!("disk full")).unwrap_err();
        assert_eq!(err.0, 500);
        assert_eq!(serde_json::to_value(&cfg.pac_rules).unwrap(), original);
        assert!(delete_pac_rules(&mut cfg, exact, |_| Ok(())).unwrap());
        let remaining: Vec<_> = cfg.pac_rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(remaining, ["r2", "r3", "r4"]);
        let legacy = "domain=cdn.app.test&domains=APP.test%2Casset.test";
        assert!(delete_pac_rules(&mut cfg, legacy, |_| Ok(())).unwrap());
        assert!(cfg.pac_rules.is_empty());
    }

    async fn loopback_request(
        state: &Arc<AppState>,
        action: &str,
        body: &str,
        status: u16,
    ) -> serde_json::Value {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let token = state.config.read().api_token.clone();
        let request = format!(
            "{action} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        );
        client.write_all(request.as_bytes()).await.unwrap();
        handle_http_request(&mut server, Arc::clone(state)).await.unwrap();
        drop(server);
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with(&format!("HTTP/1.1 {status} ")));
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    #[tokio::test]
    async fn extension_bindings_are_atomic_when_configuration_cannot_be_saved() {
        let state = Arc::new(AppState::new().unwrap());
        let mut line = storage::parse_batch_proxy_lines("127.0.0.1:9000", &[], ChainMode::Direct, false)
            .pop().unwrap().1;
        line.id = "live".to_owned();
        state.config.write().lines.push(line);
        let single = ("POST /api/v1/pac-rules", r#"{"domain":"app.test","lineId":"live"}"#);
        let batch = ("POST /api/v1/pac-rules/batch", r#"{"domains":["app.test","cdn.test"],"lineId":"live"}"#);
        // The test-only profile is isolated. A directory at the destination reliably blocks rename.
        let path = storage::data_dir().unwrap().join("config.json");
        let backup = path.with_extension("backup");
        std::fs::rename(&path, &backup).unwrap();
        std::fs::create_dir(&path).unwrap();
        for (action, body) in [single, batch] {
            let result = loopback_request(&state, action, body, 500).await;
            assert_eq!(result["ok"], false);
            assert!(state.config.read().pac_rules.is_empty());
        }
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&backup, &path).unwrap();
        for (action, body) in [single, batch] {
            let result = loopback_request(&state, action, body, 200).await;
            assert_eq!(result["ok"], true);
        }
        assert_eq!(storage::load_config().unwrap().pac_rules.len(), 2);
        state.config.write().lines.clear();
        for (action, body) in [single, batch, ("POST /api/v1/temp-route", single.1)] {
            loopback_request(&state, action, body, 409).await;
        }
        assert!(state.active_temp_routes().is_empty());
    }

    #[tokio::test]
    async fn lease_never_substitutes_defaults_for_invalid_explicit_limits() {
        let state = Arc::new(AppState::new().unwrap());
        state.config.write().mcp_control.allow_browser_orchestration = false;
        let action = "POST /api/v1/agent/lease";
        for (field, invalid) in [("budgetMb", ["null", "9", "50001", "11.2", r#""10""#]),
            ("ttlMins", ["false", "4", "721", "5.2", r#""5""#])] {
            for value in invalid {
                let body = format!(r#"{{"workspaceId":"ws","{field}":{value}}}"#);
                let rejected = loopback_request(&state, action, &body, 400).await;
                assert!(rejected["error"].as_str().unwrap().contains(field));
            }
        }
        let valid = r#"{"workspaceId":"ws","budgetMb":10,"ttlMins":720}"#;
        loopback_request(&state, action, valid, 403).await;
    }

    #[tokio::test]
    async fn lease_rejects_malformed_domain_lists_before_authorization() {
        let state = Arc::new(AppState::new().unwrap());
        state.config.write().mcp_control.allow_browser_orchestration = false;
        let action = "POST /api/v1/agent/lease";
        for invalid in [r#""app.test""#, "null", "{}", r#"["app.test",7]"#, "[false]"] {
            let body = format!(r#"{{"workspaceId":"ws","allowedDomains":{invalid}}}"#);
            let rejected = loopback_request(&state, action, &body, 400).await;
            assert!(rejected["error"].as_str().unwrap().contains("allowedDomains"));
        }
        for valid in [
            r#"{"workspaceId":"ws"}"#,
            r#"{"workspaceId":"ws","allowedDomains":[]}"#,
            r#"{"workspaceId":"ws","allowedDomains":["app.test"]}"#,
        ] {
            let denied = loopback_request(&state, action, valid, 403).await;
            assert!(denied["error"].as_str().unwrap().contains("MCP_CONTROL_DISABLED"));
        }
    }

    #[tokio::test]
    async fn observed_binding_conflicts_after_reassignment_over_loopback() {
        async fn request(state: &Arc<AppState>, action: &str, status: u16) -> serde_json::Value {
            loopback_request(state, action, "", status).await
        }

        let state = Arc::new(AppState::new().unwrap());
        state.config.write().pac_rules = vec![PacRule {
            id: "test_rule".into(),
            line_id: "first".into(),
            domain: "app.test".into(),
            enabled: true,
            note: String::new(),
            preset_id: None,
        }];
        let obs = request(&state, "GET /api/v1/observe?domain=api.app.test&since=1", 200).await;
        let selected = &obs["matchedRule"];
        assert_eq!(selected["id"], "test_rule");
        assert_eq!(selected["lineId"], "first");
        assert_eq!(selected["domain"], "app.test");
        assert!(obs["connections"].is_array());
        assert!(obs.get("routeHitCount").is_none());
        let summary = request(&state, "GET /api/v1/observe?domain=api.app.test&routeHits=1", 200).await;
        assert_eq!(summary["matchedRule"], *selected);
        assert_eq!(summary["routeHitCount"], 0);
        assert!(summary.get("connections").is_none());
        state.config.write().pac_rules[0].line_id = "second".into();
        let stale = "DELETE /api/v1/pac-rules?ruleId=test_rule&lineId=first&domain=app.test";
        assert_eq!(request(&state, stale, 409).await["ok"], false);
        assert_eq!(state.config.read().pac_rules[0].line_id, "second");
        let current = stale.replace("lineId=first", "lineId=second");
        assert_eq!(request(&state, &current, 200).await["ok"], true);
        assert!(storage::load_config().unwrap().pac_rules.is_empty());
    }

    #[test]
    fn cached_pac_expires_temp_override_before_falling_through_to_bypass() {
        let cfg = StudioConfig {
            bypass_domains: vec!["app.test".to_owned()],
            ..StudioConfig::default()
        };
        let now = Utc::now();
        let expires = now + chrono::Duration::minutes(15);
        let route = |pattern: &str, expires_at| anchor_gateway::SmartRouteRule {
            pattern: pattern.to_owned(),
            line_id: "missing".to_owned(),
            is_temp_override: true,
            expires_at,
        };
        let script = render_pac_script_with_temp(&cfg, &[
            route("app.test", Some(expires)),
            route("expired.test", Some(now - chrono::Duration::seconds(1))),
            route("unlimited.test", None),
        ]);
        let condition = format!(
            "if (Date.now() < {} && (host === 'app.test' || dnsDomainIs(host, '.app.test'))) return 'PROXY 127.0.0.1:9';",
            expires.timestamp_millis()
        );
        let fallback = "if (host === 'app.test' || dnsDomainIs(host, '.app.test')) return 'DIRECT';";
        assert!(script.find(&condition).unwrap() < script.find(fallback).unwrap());
        assert!(!script.contains("expired.test"));
        assert!(script.contains("if (host === 'unlimited.test' || dnsDomainIs(host, '.unlimited.test')) return 'PROXY 127.0.0.1:9';"));
    }

    #[test]
    fn renders_pac_for_domains_exact_ips_ipv4_cidrs_and_fails_closed_when_disabled() {
        assert_eq!(normalize_domain("https://Claude.ai/chat"), "claude.ai");
        assert_eq!(normalize_domain("*.openai.com"), "openai.com");
        assert_eq!(normalize_domain("203.0.113.5"), "203.0.113.5");
        assert_eq!(normalize_domain("203.0.113.42/24"), "203.0.113.0/24");

        let mut cfg = StudioConfig::default();
        cfg.lines.push(FixedLineConfig {
            id: "l1".to_owned(),
            name: "US".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18101,
            enabled: false, // Disabled line MUST still fail closed in PAC, never fall back to DIRECT!
            chain_mode: ChainMode::Direct,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "1.2.3.4".to_owned(),
                port: 1080,
                username: None,
                password: None,
            },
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
            standby: false,
            domain_guard: anchor_gateway::LineDomainGuard::default(),
            sticky_session: None,
            auto_failover_standby: false,
            failover_consecutive_threshold: 3,
            created_at: None,
            note: String::new(),
        });
        cfg.bypass_domains.push("video-cdn.example.com".to_owned());
        cfg.pac_rules = vec![
            PacRule { id: "1".to_owned(), domain: "chatgpt.com".to_owned(), line_id: "l1".to_owned(), enabled: true, note: String::new(), preset_id: None },
            PacRule { id: "2".to_owned(), domain: "203.0.113.5".to_owned(), line_id: "l1".to_owned(), enabled: true, note: String::new(), preset_id: None },
            PacRule { id: "3".to_owned(), domain: "198.51.100.12/24".to_owned(), line_id: "missing_line".to_owned(), enabled: true, note: String::new(), preset_id: None },
        ];

        let pac = render_pac_script(&cfg);
        assert!(pac.contains("if (host === 'gvt1.com' || dnsDomainIs(host, '.gvt1.com')) return 'DIRECT';"));
        assert!(pac.contains("if (host === 'video-cdn.example.com' || dnsDomainIs(host, '.video-cdn.example.com')) return 'DIRECT';"));
        assert!(pac.contains("if (host === 'chatgpt.com' || dnsDomainIs(host, '.chatgpt.com')) return 'PROXY 127.0.0.1:18101';"));
        assert!(pac.contains("if (host === '203.0.113.5') return 'PROXY 127.0.0.1:18101';"));
        assert!(pac.contains("if ((/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host) && isInNet(host, '198.51.100.0', '255.255.255.0'))) return 'PROXY 127.0.0.1:9';"));
        // Disabled line must NOT inject an enabled witness port for ipwho.is
        assert!(!pac.contains("host === 'ipwho.is'"));

        // Once an enabled line exists, PAC automatically injects ipwho.is as the in-browser PAC self-test witness
        cfg.lines[0].enabled = true;
        let pac_enabled = render_pac_script(&cfg);
        assert!(pac_enabled.contains("if (host === 'ipwho.is') return 'PROXY 127.0.0.1:18101';"));

        // If line 1 is manually/budget-paused while line 2 is active, PAC witness prefers active line 2 (:18102)
        cfg.lines[0].manual_paused = true;
        let mut line2 = cfg.lines[0].clone();
        line2.id = "l2".to_owned();
        line2.local_port = 18102;
        line2.manual_paused = false;
        cfg.lines.push(line2);
        let pac_prefer_active = render_pac_script(&cfg);
        assert!(pac_prefer_active.contains("if (host === 'ipwho.is') return 'PROXY 127.0.0.1:18102';"));

        assert!(domain_matches("api.openai.com", "openai.com"));
        assert!(domain_matches("198.51.100.88", "198.51.100.0/24"));
        assert!(!domain_matches("198.51.101.1", "198.51.100.0/24"));
        assert_eq!(
            find_matching_bypass_domain(&cfg, "r2---sn.gvt1.com").as_deref(),
            Some("gvt1.com")
        );
        assert_eq!(
            find_matching_bypass_domain(&cfg, "dl.video-cdn.example.com").as_deref(),
            Some("video-cdn.example.com")
        );
        cfg.bypass_heavy_domains = false;
        assert_eq!(find_matching_bypass_domain(&cfg, "r2---sn.gvt1.com"), None);
        assert!(!verify_bearer_token("", ""));
        assert!(!verify_bearer_token("ast_123", ""));
        assert!(verify_bearer_token("ast_123", "ast_123"));

        // URL-encoded comma-separated bundle domains parse cleanly for atomic companion unbinding
        let multi = extract_query_param(
            "domains=chatgpt.com%2Copenai.com%2Coaistatic.com",
            "domains",
        )
        .unwrap();
        let parsed_bundle: Vec<String> = multi.split(',').map(normalize_domain).collect();
        assert_eq!(
            parsed_bundle,
            vec!["chatgpt.com", "openai.com", "oaistatic.com"]
        );
    }

    #[tokio::test]
    async fn reassembles_http_post_body_split_across_tcp_packets() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let writer = tokio::spawn(async move {
            let mut cli = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let body = r#"{"workspaceId":"ws_claude","domain":"203.0.113.0/24"}"#;
            let hdr = format!(
                "POST /api/v1/workspaces/launch HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            cli.write_all(hdr.as_bytes()).await.unwrap();
            cli.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(25)).await;
            cli.write_all(&body.as_bytes()[..15]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            cli.write_all(&body.as_bytes()[15..]).await.unwrap();
        });

        let (mut srv_sock, _) = listener.accept().await.unwrap();
        let (_, body) = read_full_http_request(&mut srv_sock).await.unwrap().unwrap();
        writer.await.unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["workspaceId"], "ws_claude");
        assert_eq!(parsed["domain"], "203.0.113.0/24");
    }

    #[test]
    fn public_rule_suggestion_sanitizer_rejects_private_hosts_and_strips_personal_subdomains() {
        assert!(is_official_site_preset_id("site-claude"));
        assert!(!is_official_site_preset_id("my-custom-app"));

        assert_eq!(sanitize_public_suggestion_domain("192.168.1.10"), None);
        assert_eq!(sanitize_public_suggestion_domain("203.0.113.10"), None);
        assert_eq!(sanitize_public_suggestion_domain("nas.local"), None);
        assert_eq!(sanitize_public_suggestion_domain("localhost"), None);
        assert_eq!(
            sanitize_public_suggestion_domain("https://user99887766.cdn.claude.ai/assets/a.js"),
            Some("cdn.claude.ai".to_owned())
        );
        assert_eq!(
            sanitize_public_suggestion_domain("claudeusercontent.com."),
            Some("claudeusercontent.com".to_owned())
        );

        // Rule suggestion body MUST send strictly the 2 promised JSON fields (matching PRIVACY.md verbatim)
        let payload = build_rule_suggestion_payload("site-claude", "cdn.claude.ai");
        let obj = payload.as_object().unwrap();
        assert_eq!(obj.len(), 2);
        assert_eq!(obj.get("presetId").and_then(|v| v.as_str()), Some("site-claude"));
        assert_eq!(obj.get("candidateDomain").and_then(|v| v.as_str()), Some("cdn.claude.ai"));
        assert!(!obj.contains_key("clientVersion"));
    }

    fn sample_connection() -> anchor_gateway::ConnectionRecord {
        anchor_gateway::ConnectionRecord {
            id: "c1".to_owned(),
            line_id: "l1".to_owned(),
            line_name: "US".to_owned(),
            target_host: "claude.ai".to_owned(),
            target_port: 443,
            inbound_protocol: "https-connect".to_owned(),
            client_pid: None,
            client_process: None,
            bytes_up: 100,
            bytes_down: 200,
            up_bps: 0,
            down_bps: 0,
            started_at: Utc::now(),
            closed_at: None,
            active: true,
            via_upstream: None,
            error: None,
        }
    }

    #[test]
    fn observed_route_hits_include_exact_successes_beyond_the_legacy_sample() {
        let hit = sample_connection();
        let now = hit.started_at.timestamp_millis();
        let host = &hit.target_host;
        let mut child = hit.clone();
        child.target_host = format!("cdn.{host}");
        let mut recent = vec![child; 16];
        recent.extend([
            anchor_gateway::ConnectionRecord { line_id: "l2".into(), ..hit.clone() },
            anchor_gateway::ConnectionRecord { error: Some("failed".into()), ..hit.clone() },
            anchor_gateway::ConnectionRecord { inbound_protocol: "guard-blocked".into(), ..hit.clone() },
            anchor_gateway::ConnectionRecord { bytes_up: 0, bytes_down: 0, ..hit.clone() },
            hit.clone(),
        ]);
        for offset in [-1, 300_000, 300_001] {
            let mut record = hit.clone();
            record.started_at -= chrono::Duration::milliseconds(offset);
            recent.push(record);
        }
        let sample = filter_observed_connections(recent.clone(), host, 0);
        assert_eq!(sample.len(), 16);
        assert!(sample.iter().all(|c| c.target_host != *host));
        assert_eq!(count_recent_route_hits(&recent, host, Some("l1"), 0, now), 2);
        assert_eq!(count_recent_route_hits(&recent, host, Some("l1"), now, now), 1);
        assert_eq!(count_recent_route_hits(&recent, host, None, 0, now), 0);
        assert_eq!(count_recent_route_hits(&recent, "", Some("l1"), 0, now), 0);
    }

    #[test]
    fn observe_never_dumps_cross_site_connections_on_empty_domain_and_pac_ignores_standby() {
        let sample_conn = sample_connection();
        assert!(
            filter_observed_connections(vec![sample_conn.clone()], "", 0).is_empty(),
            "empty domain MUST return empty connections array"
        );
        let since = sample_conn.started_at.timestamp_millis();
        let mut stale = sample_conn.clone();
        stale.started_at -= chrono::Duration::milliseconds(1);
        let observed = filter_observed_connections(vec![stale, sample_conn], "claude.ai", since);
        assert_eq!(observed.len(), 1);
        let record = serde_json::to_value(&observed[0]).unwrap();
        assert_eq!(record["lineId"], "l1");
        assert_eq!(record["targetHost"], "claude.ai");
        assert_eq!(record["inboundProtocol"], "https-connect");
        assert_eq!(record["bytesUp"], 100);
        assert_eq!(record["bytesDown"], 200);
        assert!(record["startedAt"].is_string());

        // PAC rules bound to a standby line MUST fail closed to `:9` and never emit `:0` or witness
        let mut cfg = StudioConfig::default();
        cfg.lines.push(FixedLineConfig {
            id: "sb1".to_owned(),
            name: "Standby US".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18105, // Even if a stale non-zero port existed, `standby: true` must exclude it!
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "1.2.3.4".to_owned(),
                port: 1080,
                username: None,
                password: None,
            },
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
            standby: true,
            domain_guard: anchor_gateway::LineDomainGuard::default(),
            sticky_session: None,
            auto_failover_standby: false,
            failover_consecutive_threshold: 3,
            created_at: None,
            note: String::new(),
        });
        cfg.pac_rules.push(PacRule {
            id: "r1".to_owned(),
            domain: "claude.ai".to_owned(),
            line_id: "sb1".to_owned(),
            enabled: true,
            note: String::new(),
            preset_id: None,
        });
        let pac = render_pac_script(&cfg);
        assert!(pac.contains("return 'PROXY 127.0.0.1:9';"));
        assert!(!pac.contains("18105"));
        assert!(!pac.contains("ipwho.is"));

        // Redacted `/api/v1/status` upstreamHealth strips all credentials and masks exit IP
        let raw_up = crate::model::UpstreamHealth {
            detected_os_proxy: crate::model::DetectedOsProxy {
                enabled: true,
                endpoint: Some(ProxyEndpoint {
                    protocol: ProxyProtocol::Http,
                    host: "127.0.0.1".to_owned(),
                    port: 7897,
                    username: Some("corp_user".to_owned()),
                    password: Some("top_secret_pw".to_owned()),
                }),
                raw: Some("http://corp_user:top_secret_pw@127.0.0.1:7897".to_owned()),
                source: "env-readonly".to_owned(),
            },
            effective_primary: Some(ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: 7897,
                username: Some("corp_user".to_owned()),
                password: Some("top_secret_pw".to_owned()),
            }),
            effective_backup: None,
            active_slot: Some("primary".to_owned()),
            reachable: true,
            direct_online: true,
            direct_country_code: Some("JP".to_owned()),
            direct_latency_ms: Some(40),
            probe_source: Some("cloudflare".to_owned()),
            exit_ip: Some("198.51.100.77".to_owned()),
            country: Some("Japan".to_owned()),
            country_code: Some("JP".to_owned()),
            city: Some("Tokyo".to_owned()),
            latency_ms: Some(55),
            region_drifted: false,
            previous_country_code: None,
            checked_at: Utc::now(),
            error: None,
        };
        let safe_up = redact_upstream_health_for_status(Some(raw_up)).unwrap();
        let up_json = serde_json::to_string(&safe_up).unwrap();
        assert!(!up_json.contains("top_secret_pw"));
        assert!(!up_json.contains("corp_user"));
        assert!(!up_json.contains("198.51.100.77"));
        assert_eq!(safe_up.exit_ip.as_deref(), Some("198.51.*.*"));
    }

    #[tokio::test]
    async fn extension_pairing_http_endpoints_enforce_extension_origin_and_one_time_secrets() {
        let state = Arc::new(AppState::new().unwrap());
        state.config.write().api_token = "ast_test_pair_token".to_owned();
        state.config.write().local_api_port = 18199;

        async fn send_raw(state: &Arc<crate::AppState>, raw: String) -> (u16, serde_json::Value) {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let st = state.clone();
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                handle_http_request(&mut sock, st).await.unwrap();
            });
            let mut cli = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            cli.write_all(raw.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            cli.read_to_end(&mut buf).await.unwrap();
            srv.await.unwrap();
            let text = String::from_utf8_lossy(&buf);
            let status: u16 = text
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("{}");
            (status, serde_json::from_str(body).unwrap_or(serde_json::Value::Null))
        }

        // Evil web origin, sandboxed null origin, and headerless requests MUST receive 403
        let evil = "POST /api/v1/extension/pair-request HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nX-AnchorIP-Client: firefox-amo\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(send_raw(&state, evil.to_owned()).await.0, 403);
        let null_orig = "POST /api/v1/extension/pair-request HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: null\r\nX-AnchorIP-Client: firefox-amo\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(send_raw(&state, null_orig.to_owned()).await.0, 403);
        let no_origin = "POST /api/v1/extension/exchange-ticket HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(send_raw(&state, no_origin.to_owned()).await.0, 403);

        // Firefox MV2 privileged background omitting Origin succeeds when X-AnchorIP-Client matches
        let ff_no_orig = "POST /api/v1/extension/pair-request HTTP/1.1\r\nHost: 127.0.0.1\r\nX-AnchorIP-Client: firefox-amo\r\nContent-Length: 2\r\n\r\n{}";
        let (ff_st, ff_j) = send_raw(&state, ff_no_orig.to_owned()).await;
        assert_eq!(ff_st, 200);
        if let Some(id) = ff_j["requestId"].as_str() {
            let _ = state.extension_pairing.reject_request(id);
        }

        // Full pair-request -> approve -> poll returns token once, then expires
        let req_raw = "POST /api/v1/extension/pair-request HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: chrome-extension://abcdef\r\nX-AnchorIP-Client: chrome-mv3\r\nContent-Length: 2\r\n\r\n{}";
        let (st, j) = send_raw(&state, req_raw.to_owned()).await;
        assert_eq!(st, 200);
        let req_id = j["requestId"].as_str().unwrap().to_owned();
        let secret = j["pollSecret"].as_str().unwrap().to_owned();
        assert!(state.extension_pairing.approve_request(&req_id));

        let poll_body = serde_json::json!({ "requestId": req_id, "pollSecret": secret }).to_string();
        let poll_raw = format!(
            "POST /api/v1/extension/pair-poll HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: chrome-extension://abcdef\r\nContent-Length: {}\r\n\r\n{}",
            poll_body.len(),
            poll_body
        );
        let (st2, j2) = send_raw(&state, poll_raw.clone()).await;
        assert_eq!(st2, 200);
        assert_eq!(j2["status"], "approved");
        assert_eq!(j2["token"], "ast_test_pair_token");
        let (_, j3) = send_raw(&state, poll_raw).await;
        assert_eq!(j3["status"], "expired");

        // One-time ticket exchange works once from moz-extension:// then rejects replay
        let ticket = state.extension_pairing.create_ticket();
        let ex_body = serde_json::json!({ "ticket": ticket }).to_string();
        let ex_raw = format!(
            "POST /api/v1/extension/exchange-ticket HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: moz-extension://1234\r\nX-AnchorIP-Client: firefox-amo\r\nContent-Length: {}\r\n\r\n{}",
            ex_body.len(),
            ex_body
        );
        let (exs1, exj1) = send_raw(&state, ex_raw.clone()).await;
        assert_eq!(exs1, 200);
        assert_eq!(exj1["token"], "ast_test_pair_token");
        assert_eq!(send_raw(&state, ex_raw).await.0, 401);
    }

    #[tokio::test]
    async fn direct_domains_delete_rejects_empty_and_observe_enforces_5_tier_precedence() {
        let state = Arc::new(AppState::new().unwrap());
        {
            let mut cfg = state.config.write();
            cfg.lines.push(FixedLineConfig {
                id: "line_us".to_owned(),
                name: "US".to_owned(),
                region_tag: "US".to_owned(),
                local_port: 18101,
                enabled: true,
                chain_mode: ChainMode::Direct,
                jump: None,
                ssh_jump: None,
                exit: ProxyEndpoint {
                    protocol: ProxyProtocol::Socks5,
                    host: "198.51.100.10".to_owned(),
                    port: 1080,
                    username: None,
                    password: None,
                },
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
                standby: false,
                domain_guard: anchor_gateway::LineDomainGuard::default(),
                sticky_session: None,
                auto_failover_standby: false,
                failover_consecutive_threshold: 3,
                created_at: None,
                note: String::new(),
            });
            cfg.smart_router.direct_domains = vec!["dl.115cdn.net".to_owned()];
            cfg.pac_rules = vec![
                PacRule {
                    id: "r_amz".to_owned(),
                    domain: "amazon.com".to_owned(),
                    line_id: "line_us".to_owned(),
                    enabled: true,
                    note: String::new(),
                    preset_id: None,
                },
                PacRule {
                    id: "r_aws".to_owned(),
                    domain: "aws.amazon.com".to_owned(),
                    line_id: "line_us".to_owned(),
                    enabled: true,
                    note: String::new(),
                    preset_id: None,
                },
                PacRule {
                    id: "r_115".to_owned(),
                    domain: "115cdn.net".to_owned(),
                    line_id: "line_us".to_owned(),
                    enabled: true,
                    note: String::new(),
                    preset_id: None,
                },
            ];
        }

        // Malformed / missing domain on DELETE must return 400 and NEVER wipe existing direct_domains
        let bad_del = loopback_request(&state, "DELETE /api/v1/direct-domains?domain=///", "", 400).await;
        assert_eq!(bad_del["ok"], false);
        assert_eq!(state.config.read().smart_router.direct_domains, vec!["dl.115cdn.net"]);

        // 5-tier precedence: custom physical_direct overrides pac_rule in /api/v1/observe
        let obs = loopback_request(&state, "GET /api/v1/observe?domain=dl.115cdn.net", "", 200).await;
        assert_eq!(obs["ruleAttribution"]["source"], "physical_direct");
        assert!(obs["matchedRule"].is_null());
        assert_eq!(obs["overriddenPacRule"]["domain"], "115cdn.net");
        // #9: Smart Router is NOT listening in this unit test, so physicalDirectActive MUST be false
        assert_eq!(obs["smartRouterListening"], false);
        assert_eq!(obs["physicalDirectActive"], false);

        // Specificity ordering in PAC script: aws.amazon.com MUST appear before amazon.com
        let pac = render_pac_script(&state.config.read());
        let aws_idx = pac.find("aws.amazon.com").expect("aws.amazon.com in PAC");
        let amz_idx = pac.find("host === 'amazon.com'").expect("amazon.com in PAC");
        assert!(aws_idx < amz_idx, "more-specific rule must precede parent rule in PAC");
    }

    #[tokio::test]
    async fn pac_rules_post_clears_exact_direct_conflict_reports_child_and_preserves_manual_owner() {
        let state = Arc::new(AppState::new().unwrap());
        {
            let mut cfg = state.config.write();
            cfg.lines.push(FixedLineConfig {
                id: "line_us".to_owned(),
                name: "US".to_owned(),
                region_tag: "US".to_owned(),
                local_port: 18101,
                enabled: true,
                chain_mode: ChainMode::Direct,
                jump: None,
                ssh_jump: None,
                exit: ProxyEndpoint {
                    protocol: ProxyProtocol::Socks5,
                    host: "198.51.100.10".to_owned(),
                    port: 1080,
                    username: None,
                    password: None,
                },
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
                standby: false,
                domain_guard: anchor_gateway::LineDomainGuard::default(),
                sticky_session: None,
                auto_failover_standby: false,
                failover_consecutive_threshold: 3,
                created_at: None,
                note: String::new(),
            });
            cfg.smart_router.direct_domains = vec![
                "example.com".to_owned(),
                "sub.example.com".to_owned(),
            ];
            cfg.pac_rules = vec![PacRule {
                id: "r_manual".to_owned(),
                domain: "manual.example.com".to_owned(),
                line_id: "line_us".to_owned(),
                enabled: true,
                note: "manual".to_owned(),
                preset_id: None,
            }];
        }

        // #1: Binding example.com clears exact direct entry `example.com` and reports child `sub.example.com`
        let res = loopback_request(
            &state,
            "POST /api/v1/pac-rules",
            &serde_json::json!({ "domain": "example.com", "lineId": "line_us" }).to_string(),
            200,
        )
        .await;
        assert_eq!(res["ok"], true);
        let cleared = res["clearedOverrides"].as_array().unwrap();
        assert!(cleared.iter().any(|v| v == "example.com"));
        let children = res["childDirectConflicts"].as_array().unwrap();
        assert!(children.iter().any(|v| v == "sub.example.com"));
        assert!(!state.config.read().smart_router.direct_domains.contains(&"example.com".to_owned()));

        // #4: Custom group site-custom-1 must NOT steal ownership of manual rule (preset_id: None)
        let _ = loopback_request(
            &state,
            "POST /api/v1/pac-rules",
            &serde_json::json!({
                "domain": "manual.example.com",
                "lineId": "line_us",
                "presetId": "site-custom-1"
            })
            .to_string(),
            200,
        )
        .await;
        let manual = state
            .config
            .read()
            .pac_rules
            .iter()
            .find(|r| r.domain == "manual.example.com")
            .unwrap()
            .clone();
        assert_eq!(manual.preset_id, None);
    }
}
