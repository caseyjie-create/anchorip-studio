//! Anonymous Global Residential ASN Quality Radar Client (Zero User IPs Transmitted).
//!
//! Privacy & accuracy invariants:
//! - Strictly gated by `StudioConfig::telemetry_enabled`.
//! - Pulse payloads ONLY contain standardized ASN (`AS\d+`), 2-letter ISO country code,
//!   bucketed provider ID, boolean site-pass flags, and a daily salted `device_asn_hash`.
//!   ZERO public IPs, proxy hosts, credentials, or visited URLs ever leave the device.
//! - Query results are cached in memory for 6 hours; negative warnings are NEVER surfaced
//!   unless `samples >= 10`.

use crate::model::{FixedLineConfig, ProbeReport, SiteCheckResult};
use crate::telemetry::{
    build_telemetry_attestation_headers, compute_anonymous_device_hash, normalize_provider_bucket,
};
use chrono::Utc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{Duration, Instant};

const RADAR_BASE_URL: &str = "https://api.anchor-ip.cc";
const CACHE_TTL_SECS: u64 = 6 * 3600;
pub const RADAR_MIN_SAMPLES: u32 = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsnRadarPulse {
    pub asn: String,
    pub country_code: String,
    pub provider_bucket: String,
    pub device_asn_hash: String,
    pub dual_isp: bool,
    pub a_grade: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enrichment_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claude_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chatgpt_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amazon_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tiktok_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sse_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsnRadarReport {
    pub asn: String,
    pub status: String, // "ok" | "insufficient_samples" | "unavailable"
    pub samples: u32,
    #[serde(default)]
    pub dual_isp_pct: Option<u8>,
    #[serde(default)]
    pub a_grade_pct: Option<u8>,
    #[serde(default)]
    pub claude_pass_pct: Option<u8>,
    #[serde(default)]
    pub chatgpt_pass_pct: Option<u8>,
    #[serde(default)]
    pub amazon_pass_pct: Option<u8>,
    #[serde(default)]
    pub tiktok_pass_pct: Option<u8>,
    #[serde(default)]
    pub stripe_pass_pct: Option<u8>,
    #[serde(default)]
    pub sse_pass_pct: Option<u8>,
    #[serde(default)]
    pub risk_level: String, // "good" | "caution" | "avoid" | "unknown"
    #[serde(default)]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderRadarItem {
    pub provider_bucket: String,
    pub samples: u32,
    pub a_grade_pct: u8,
    pub dual_isp_pct: u8,
    #[serde(default)]
    pub claude_pass_pct: Option<u8>,
    #[serde(default)]
    pub amazon_pass_pct: Option<u8>,
}

pub struct AsnRadarCache {
    entries: RwLock<HashMap<String, (Instant, AsnRadarReport)>>,
    providers_cache: RwLock<Option<(Instant, Vec<ProviderRadarItem>)>>,
}

impl Default for AsnRadarCache {
    fn default() -> Self {
        Self::new()
    }
}

impl AsnRadarCache {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            providers_cache: RwLock::new(None),
        }
    }

    pub fn get_cached(&self, asn: &str) -> Option<AsnRadarReport> {
        let norm = normalize_asn_code(asn)?;
        let guard = self.entries.read();
        let (ts, rep) = guard.get(&norm)?;
        (ts.elapsed() < Duration::from_secs(CACHE_TTL_SECS)).then(|| rep.clone())
    }

    pub fn put_cached(&self, report: AsnRadarReport) {
        if let Some(norm) = normalize_asn_code(&report.asn) {
            self.entries
                .write()
                .insert(norm, (Instant::now(), report));
        }
    }

    pub fn get_cached_providers(&self) -> Option<Vec<ProviderRadarItem>> {
        let guard = self.providers_cache.read();
        let (ts, items) = guard.as_ref()?;
        (ts.elapsed() < Duration::from_secs(CACHE_TTL_SECS)).then(|| items.clone())
    }

    pub fn put_cached_providers(&self, items: Vec<ProviderRadarItem>) {
        *self.providers_cache.write() = Some((Instant::now(), items));
    }
}

/// Validates and normalizes an ASN string into canonical `AS12345` format.
pub fn normalize_asn_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_uppercase();
    let digits = trimmed.strip_prefix("AS").unwrap_or(&trimmed);
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("AS{digits}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsnPulseScope {
    Base,
    Sites,
    Sse,
}

pub fn build_asn_radar_pulse_scoped(
    fallback_salt_id: &str,
    line: &FixedLineConfig,
    probe: &ProbeReport,
    site_results: Option<&[SiteCheckResult]>,
    sse_ok: Option<bool>,
    scope: AsnPulseScope,
) -> Option<AsnRadarPulse> {
    if !probe.ok {
        return None;
    }
    let asn = normalize_asn_code(probe.asn.as_deref()?)?;
    let cc = probe
        .country_code
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))?;
    let provider_bucket = normalize_provider_bucket(line.provider_name.as_deref())
        .unwrap_or("other")
        .to_owned();
    let device_hash = compute_anonymous_device_hash(fallback_salt_id);
    let day = Utc::now().format("%Y-%m-%d").to_string();
    let scope_tag = match scope {
        AsnPulseScope::Base => "anchorip:asn-radar",
        AsnPulseScope::Sites => "anchorip:asn-radar:sites",
        AsnPulseScope::Sse => "anchorip:asn-radar:sse",
    };
    let mut h = Sha256::new();
    h.update(format!("{scope_tag}:{day}:{device_hash}:{asn}:{cc}").as_bytes());
    let device_asn_hash = hex::encode(&h.finalize()[..12]);

    let site_pass = |needle: &str| -> Option<bool> {
        let list = site_results?;
        let item = list.iter().find(|r| {
            r.id.to_ascii_lowercase().contains(needle)
                || r.name.to_ascii_lowercase().contains(needle)
        })?;
        // Never treat a local per-line Domain Guard firewall block as an upstream ASN failure,
        // while preserving genuine remote HTTP 403/451/5xx upstream blocks as `Some(false)`!
        if item.detail.contains("本机专线域名防火墙") {
            return None;
        }
        Some(item.status == "reachable")
    };

    let claude_ok = site_pass("claude");
    let chatgpt_ok = site_pass("chatgpt");
    let amazon_ok = site_pass("amazon");
    let tiktok_ok = site_pass("tiktok");
    let stripe_ok = site_pass("stripe");

    match scope {
        AsnPulseScope::Base => {}
        AsnPulseScope::Sites => {
            if claude_ok.is_none()
                && chatgpt_ok.is_none()
                && amazon_ok.is_none()
                && tiktok_ok.is_none()
                && stripe_ok.is_none()
            {
                return None;
            }
        }
        AsnPulseScope::Sse => {
            sse_ok?;
        }
    }

    Some(AsnRadarPulse {
        asn,
        country_code: cc,
        provider_bucket,
        device_asn_hash,
        dual_isp: probe.is_dual_isp.unwrap_or(false),
        a_grade: matches!(probe.grade.as_str(), "A+" | "A"),
        enrichment_only: scope != AsnPulseScope::Base,
        claude_ok: if scope == AsnPulseScope::Sites { claude_ok } else { None },
        chatgpt_ok: if scope == AsnPulseScope::Sites { chatgpt_ok } else { None },
        amazon_ok: if scope == AsnPulseScope::Sites { amazon_ok } else { None },
        tiktok_ok: if scope == AsnPulseScope::Sites { tiktok_ok } else { None },
        stripe_ok: if scope == AsnPulseScope::Sites { stripe_ok } else { None },
        sse_ok: if scope == AsnPulseScope::Sse { sse_ok } else { None },
    })
}

pub fn summarize_asn_warning(report: &AsnRadarReport) -> Option<String> {
    if report.status != "ok" || report.samples < RADAR_MIN_SAMPLES {
        return None;
    }
    if let Some(ref w) = report.warning
        && !w.trim().is_empty()
    {
        return Some(w.clone());
    }
    // Only synthesize a fallback text when the server itself flagged `risk_level == "avoid"`,
    // preventing false-positive `Claude 0%` warnings when `claude_tot < 10`.
    if report.risk_level != "avoid" {
        return None;
    }
    if let Some(claude) = report.claude_pass_pct
        && claude < 40
    {
        return Some(format!(
            "{} 近30天全网 Claude 直通率仅 {}%（样本 {}），建议避坑",
            report.asn, claude, report.samples
        ));
    }
    if let Some(a_pct) = report.a_grade_pct
        && a_pct < 35
    {
        return Some(format!(
            "{} 近30天全网 A/A+ 纯净率仅 {}%（样本 {}），风控偏高",
            report.asn, a_pct, report.samples
        ));
    }
    None
}

pub async fn query_asn_radar(
    cache: &AsnRadarCache,
    raw_asn: &str,
    fallback_proxy: Option<&anchor_gateway::ProxyEndpoint>,
) -> AsnRadarReport {
    let Some(asn) = normalize_asn_code(raw_asn) else {
        return AsnRadarReport {
            asn: raw_asn.to_owned(),
            status: "unavailable".to_owned(),
            samples: 0,
            dual_isp_pct: None,
            a_grade_pct: None,
            claude_pass_pct: None,
            chatgpt_pass_pct: None,
            amazon_pass_pct: None,
            tiktok_pass_pct: None,
            stripe_pass_pct: None,
            sse_pass_pct: None,
            risk_level: "unknown".to_owned(),
            warning: None,
        };
    };

    if let Some(cached) = cache.get_cached(&asn) {
        return cached;
    }

    let url = format!("{RADAR_BASE_URL}/api/v1/asn-radar?asn={asn}");
    let fetched = fetch_json_with_fallback::<AsnRadarReport>(&url, fallback_proxy).await;
    if let Some(mut rep) = fetched {
        if rep.samples < RADAR_MIN_SAMPLES {
            rep.status = "insufficient_samples".to_owned();
            rep.risk_level = "unknown".to_owned();
            rep.warning = None;
        } else if rep.warning.is_none() {
            rep.warning = summarize_asn_warning(&rep);
        }
        cache.put_cached(rep.clone());
        return rep;
    }

    AsnRadarReport {
        asn,
        status: "unavailable".to_owned(),
        samples: 0,
        dual_isp_pct: None,
        a_grade_pct: None,
        claude_pass_pct: None,
        chatgpt_pass_pct: None,
        amazon_pass_pct: None,
        tiktok_pass_pct: None,
        stripe_pass_pct: None,
        sse_pass_pct: None,
        risk_level: "unknown".to_owned(),
        warning: None,
    }
}

pub async fn query_provider_radar(
    cache: &AsnRadarCache,
    fallback_proxy: Option<&anchor_gateway::ProxyEndpoint>,
) -> Vec<ProviderRadarItem> {
    if let Some(cached) = cache.get_cached_providers() {
        return cached;
    }
    #[derive(Deserialize)]
    struct Wrapper {
        #[serde(default)]
        items: Vec<ProviderRadarItem>,
    }
    let url = format!("{RADAR_BASE_URL}/api/v1/provider-radar");
    if let Some(w) = fetch_json_with_fallback::<Wrapper>(&url, fallback_proxy).await {
        let filtered: Vec<ProviderRadarItem> = w
            .items
            .into_iter()
            .filter(|i| i.samples >= RADAR_MIN_SAMPLES)
            .collect();
        cache.put_cached_providers(filtered.clone());
        return filtered;
    }
    Vec::new()
}

pub async fn submit_asn_radar_pulse(
    pulse: &AsnRadarPulse,
    fallback_proxy: Option<&anchor_gateway::ProxyEndpoint>,
) {
    let build_secret = option_env!("ANCHORIP_OFFICIAL_BUILD_KEY");
    let headers = build_telemetry_attestation_headers(
        &pulse.device_asn_hash,
        Utc::now().timestamp(),
        build_secret,
    );
    let url = format!("{RADAR_BASE_URL}/api/v1/asn-radar/pulse");

    let send_once = |proxy: Option<anchor_gateway::ProxyEndpoint>| {
        let headers = headers.clone();
        let url = url.clone();
        let pulse = pulse.clone();
        async move {
            let mut builder = reqwest::Client::builder()
                .timeout(Duration::from_secs(6))
                .user_agent(format!("AnchorIP-Studio/{}", env!("CARGO_PKG_VERSION")));
            if let Some(ep) = proxy {
                builder = builder.proxy(crate::alerts::build_reqwest_proxy(&ep).ok()?);
            } else {
                builder = builder.no_proxy();
            }
            let client = builder.build().ok()?;
            let mut req = client.post(&url).json(&pulse);
            for (k, v) in headers {
                req = req.header(k, v);
            }
            let resp = req.send().await.ok()?;
            resp.status().is_success().then_some(())
        }
    };

    if send_once(None).await.is_none()
        && let Some(ep) = fallback_proxy
    {
        let _ = send_once(Some(ep.clone())).await;
    }
}

async fn fetch_json_with_fallback<T: for<'de> Deserialize<'de>>(
    url: &str,
    fallback_proxy: Option<&anchor_gateway::ProxyEndpoint>,
) -> Option<T> {
    let try_get = |proxy: Option<anchor_gateway::ProxyEndpoint>| {
        let url = url.to_owned();
        async move {
            let mut builder = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .user_agent(format!("AnchorIP-Studio/{}", env!("CARGO_PKG_VERSION")));
            if let Some(ep) = proxy {
                builder = builder.proxy(crate::alerts::build_reqwest_proxy(&ep).ok()?);
            } else {
                builder = builder.no_proxy();
            }
            let client = builder.build().ok()?;
            let resp = client.get(&url).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            resp.json::<T>().await.ok()
        }
    };

    if let Some(v) = try_get(None).await {
        return Some(v);
    }
    if let Some(ep) = fallback_proxy {
        return try_get(Some(ep.clone())).await;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_asn_strictly_and_enforces_min_sample_threshold_before_warning() {
        assert_eq!(normalize_asn_code("as7922"), Some("AS7922".to_owned()));
        assert_eq!(normalize_asn_code("7922"), Some("AS7922".to_owned()));
        assert_eq!(normalize_asn_code("203.0.113.10"), None);
        assert_eq!(normalize_asn_code("AS7922; DROP TABLE"), None);

        let small_sample = AsnRadarReport {
            asn: "AS7922".to_owned(),
            status: "ok".to_owned(),
            samples: 9,
            dual_isp_pct: Some(10),
            a_grade_pct: Some(10),
            claude_pass_pct: Some(10),
            chatgpt_pass_pct: None,
            amazon_pass_pct: None,
            tiktok_pass_pct: None,
            stripe_pass_pct: None,
            sse_pass_pct: None,
            risk_level: "avoid".to_owned(),
            warning: None,
        };
        assert!(
            summarize_asn_warning(&small_sample).is_none(),
            "samples < 10 MUST never raise negative warning"
        );

        let enough_samples = AsnRadarReport {
            samples: 25,
            ..small_sample
        };
        assert!(summarize_asn_warning(&enough_samples).is_some());
    }

    #[test]
    fn scoped_pulses_exclude_domain_guard_blocks_and_mark_enrichment_only() {
        use crate::model::ProtectionMode;
        use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};

        let line = FixedLineConfig {
            id: "l1".to_owned(),
            name: "US".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.10".to_owned(),
                port: 1080,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: None,
            locked_country_code: None,
            provider_name: Some("IPDeep".to_owned()),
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
        };
        let probe = ProbeReport {
            line_id: "l1".to_owned(),
            ok: true,
            exit_ip: Some("203.0.113.10".to_owned()),
            secondary_ip: None,
            dual_source_match: true,
            witness_count: 2,
            witness_ips: Vec::new(),
            rotation_detected: false,
            sentinel_checked_at: None,
            latency_ms: Some(120),
            country: Some("United States".to_owned()),
            country_code: Some("US".to_owned()),
            city: None,
            timezone: Some("America/New_York".to_owned()),
            asn: Some("AS7922".to_owned()),
            asn_type: Some("isp".to_owned()),
            org: Some("Comcast Cable".to_owned()),
            company_type: Some("isp".to_owned()),
            is_dual_isp: Some(true),
            is_datacenter: Some(false),
            is_proxy: Some(false),
            is_vpn: Some(false),
            is_tor: Some(false),
            is_abuser: Some(false),
            degraded_risk_signals: false,
            score: 94,
            grade: "A+".to_owned(),
            verdict: "ok".to_owned(),
            intel_provider: None,
            fraud_score: None,
            secondary_intel_source: None,
            lock_triggered: false,
            lock_message: None,
            probed_at: Utc::now(),
            error: None,
        };
        let blocked_only = vec![SiteCheckResult {
            id: "claude".to_owned(),
            name: "Claude".to_owned(),
            url: "https://claude.ai".to_owned(),
            category: "ai".to_owned(),
            status: "blocked".to_owned(),
            http_status: Some(403),
            latency_ms: Some(1),
            region: None,
            unlock_tier: Some("blocked".to_owned()),
            detail: "HTTP 403 · 本机专线域名防火墙已拦截".to_owned(),
            checked_at: Utc::now(),
        }];
        assert!(
            build_asn_radar_pulse_scoped(
                "salt1",
                &line,
                &probe,
                Some(&blocked_only),
                None,
                AsnPulseScope::Sites
            )
            .is_none(),
            "Local DomainGuard blocked sites must NOT submit false negative ASN site pulses"
        );

        let remote_403 = vec![SiteCheckResult {
            id: "claude".to_owned(),
            name: "Claude".to_owned(),
            url: "https://claude.ai".to_owned(),
            category: "ai".to_owned(),
            status: "blocked".to_owned(),
            http_status: Some(403),
            latency_ms: Some(180),
            region: None,
            unlock_tier: Some("blocked".to_owned()),
            detail: "HTTP 403 Forbidden (Cloudflare / Geo-block)".to_owned(),
            checked_at: Utc::now(),
        }];
        let sites_p = build_asn_radar_pulse_scoped(
            "salt1",
            &line,
            &probe,
            Some(&remote_403),
            None,
            AsnPulseScope::Sites,
        )
        .expect("Genuine remote HTTP 403 block MUST be reported as claude_ok=false");
        assert_eq!(sites_p.claude_ok, Some(false));
        assert!(sites_p.enrichment_only);

        let base_p = build_asn_radar_pulse_scoped("salt1", &line, &probe, Some(&remote_403), None, AsnPulseScope::Base).unwrap();
        let sse_p = build_asn_radar_pulse_scoped("salt1", &line, &probe, None, Some(true), AsnPulseScope::Sse).unwrap();
        assert!(!base_p.enrichment_only);
        assert_eq!(
            base_p.claude_ok, None,
            "Base pulse MUST NOT carry site_results fields (prevents double-counting site totals)"
        );
        assert!(sse_p.enrichment_only);
        assert_ne!(base_p.device_asn_hash, sse_p.device_asn_hash);

        // A `good` risk_level report MUST NEVER synthesize a fallback `avoid` warning
        let good_rep = AsnRadarReport {
            asn: "AS4713".to_owned(),
            status: "ok".to_owned(),
            samples: 15,
            dual_isp_pct: Some(100),
            a_grade_pct: Some(100),
            claude_pass_pct: Some(0),
            chatgpt_pass_pct: None,
            amazon_pass_pct: None,
            tiktok_pass_pct: None,
            stripe_pass_pct: None,
            sse_pass_pct: None,
            risk_level: "good".to_owned(),
            warning: None,
        };
        assert_eq!(summarize_asn_warning(&good_rep), None);
    }
}
