use crate::model::{ProbeReport, ProtectionMode, StudioConfig};
use crate::providers::StarPromptConfig;
use anchor_gateway::{ChainMode, ProxyEndpoint};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;
use uuid::Uuid;

const TELEMETRY_ENDPOINT: &str = "https://api.anchor-ip.cc/api/v1/telemetry";
const DEVICE_HASH_SALT_PREFIX: &str = "anchorip-studio-l2-v1:";
const OFFICIAL_BUILD_KEY: Option<&str> = option_env!("ANCHORIP_OFFICIAL_BUILD_KEY");

type HmacSha256 = Hmac<Sha256>;

fn default_today_utc() -> String {
    Utc::now().format("%Y-%m-%d").to_string()
}

fn default_random_id() -> String {
    Uuid::new_v4().to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceLaunchFootprint {
    pub workspace_id: String,
    pub workspace_name: String,
    pub line_id: String,
    pub exit_ip: String,
    pub subnet_24: Option<String>,
    pub launched_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DailyLineTraffic {
    pub day: String,
    pub last_gateway_bytes: u64,
    pub accumulated_bytes: u64,
    pub warned_80: bool,
    pub paused_100: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CycleLineTraffic {
    pub cycle_key: String,
    pub cycle_start_date: String,
    pub accumulated_bytes: u64,
    pub warned_80: bool,
    pub paused_100: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycleTrafficSummary {
    pub cycle_key: String,
    pub cycle_start_date: String,
    pub accumulated_bytes: u64,
    pub limit_bytes: Option<u64>,
    pub days_elapsed: u32,
    pub estimated_days_remaining: Option<f64>,
}

pub fn days_in_month(year: i32, month: u32) -> u32 {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let first_next = NaiveDate::from_ymd_opt(next_year, next_month, 1).unwrap();
    let first_cur = NaiveDate::from_ymd_opt(year, month, 1).unwrap();
    (first_next - first_cur).num_days().max(28) as u32
}

/// Computes the start date of the active monthly billing cycle containing `now`,
/// clamping `reset_day` (1..=31) to each month's actual length so Feb 28/29 never gets stuck.
pub fn compute_billing_cycle_start(now: DateTime<Utc>, reset_day: u8) -> NaiveDate {
    let target_day = reset_day.clamp(1, 31) as u32;
    let today = now.date_naive();
    let cur_clamped = target_day.min(days_in_month(today.year(), today.month()));
    if today.day() >= cur_clamped {
        NaiveDate::from_ymd_opt(today.year(), today.month(), cur_clamped).unwrap_or(today)
    } else {
        let (prev_year, prev_month) = if today.month() == 1 {
            (today.year() - 1, 12)
        } else {
            (today.year(), today.month() - 1)
        };
        let prev_clamped = target_day.min(days_in_month(prev_year, prev_month));
        NaiveDate::from_ymd_opt(prev_year, prev_month, prev_clamped).unwrap_or(today)
    }
}

/// Estimates remaining days until the billing-cycle quota exhausts based on observed burn rate.
pub fn estimate_cycle_days_remaining(
    accumulated_bytes: u64,
    limit_bytes: u64,
    days_elapsed: u32,
) -> Option<f64> {
    if limit_bytes == 0 {
        return None;
    }
    if accumulated_bytes >= limit_bytes {
        return Some(0.0);
    }
    if accumulated_bytes == 0 {
        return None;
    }
    let elapsed = (days_elapsed.max(1)) as f64;
    let bytes_per_day = accumulated_bytes as f64 / elapsed;
    if bytes_per_day <= 0.0 {
        return None;
    }
    let remaining_bytes = (limit_bytes - accumulated_bytes) as f64;
    let days = (remaining_bytes / bytes_per_day).min(999.0);
    Some((days * 10.0).round() / 10.0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssociationRiskCheck {
    pub has_risk: bool,
    pub risk_level: String, // "none" | "medium" | "high"
    pub conflict_workspace_name: Option<String>,
    pub conflict_minutes_ago: Option<i64>,
    pub conflict_exit_ip: Option<String>,
    pub message: String,
    pub suggested_line_id: Option<String>,
    pub suggested_line_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderQualityBucket {
    pub avg_score: u8,
    pub avg_latency_ms: u64,
    pub sample_lines: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryStore {
    // An unreadable quota ledger is not evidence of zero usage.
    #[serde(skip)]
    pub ledger_unreadable: bool,
    #[serde(default = "default_today_utc")]
    pub install_cohort_date: String,
    #[serde(default = "default_random_id")]
    pub fallback_salt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id_mode: Option<String>,
    #[serde(default)]
    pub active_usage_secs: u64,
    #[serde(default)]
    pub total_drift_blocks: u64,
    #[serde(default)]
    pub last_heartbeat_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_heartbeat_local_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_heartbeat_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_heartbeat_unix: Option<i64>,
    #[serde(default)]
    pub pending_partner_clicks: BTreeMap<String, u32>,
    #[serde(default)]
    pub star_snoozed_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub star_prompt_count: u32,
    #[serde(default)]
    pub workspace_footprints: Vec<WorkspaceLaunchFootprint>,
    #[serde(default)]
    pub daily_traffic_by_line: BTreeMap<String, DailyLineTraffic>,
    #[serde(default)]
    pub cycle_traffic_by_line: BTreeMap<String, CycleLineTraffic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_digest_date: Option<String>,
}

impl Default for TelemetryStore {
    fn default() -> Self {
        Self {
            ledger_unreadable: false,
            install_cohort_date: default_today_utc(),
            fallback_salt_id: default_random_id(),
            device_id_mode: Some("v3_install_stamp".to_owned()),
            active_usage_secs: 0,
            total_drift_blocks: 0,
            last_heartbeat_date: None,
            last_heartbeat_local_date: None,
            last_heartbeat_version: None,
            last_heartbeat_unix: None,
            pending_partner_clicks: BTreeMap::new(),
            star_snoozed_until: None,
            star_prompt_count: 0,
            workspace_footprints: Vec::new(),
            daily_traffic_by_line: BTreeMap::new(),
            cycle_traffic_by_line: BTreeMap::new(),
            last_digest_date: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HopMixCounts {
    pub direct: u32,
    pub two_hop: u32,
    pub three_hop: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeatureUsageSummary {
    pub line_count: u32,
    pub enabled_line_count: u32,
    pub workspace_count: u32,
    pub pac_rule_count: u32,
    pub app_route_count: u32,
    pub hop_mix: HopMixCounts,
    pub exact_lock_count: u32,
    pub region_lock_count: u32,
    pub lan_share_count: u32,
    pub guard_enabled: bool,
    pub launch_at_login: bool,
    pub webhook_alerts_enabled: bool,
    #[serde(default)]
    pub smart_router_enabled: bool,
    #[serde(default)]
    pub extension_paired: bool,
    #[serde(default)]
    pub custom_ai_client_count: u32,
    #[serde(default)]
    pub direct_domain_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct L2TelemetryPayload {
    pub schema_version: u32,
    pub device_hash: String,
    pub install_cohort_date: String,
    pub app_version: String,
    pub build_channel: String,
    pub os: String,
    pub arch: String,
    pub ui_lang: String,
    pub ui_theme: String,
    pub active_usage_hours: f64,
    pub total_drift_blocks: u64,
    pub features: FeatureUsageSummary,
    /// ISO-3166-1 alpha-2 uppercase country counts ONLY (never exit IPs or cities).
    pub exit_countries: BTreeMap<String, u32>,
    /// Standardized provider bucket counts ONLY (free-form custom text bucketed into `"other"`).
    pub provider_mix: BTreeMap<String, u32>,
    /// Anonymous per-provider-bucket average purity/latency for future real-world quality index (zero IPs).
    pub provider_quality: BTreeMap<String, ProviderQualityBucket>,
    pub partner_clicks: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StarPromptStatus {
    pub should_show: bool,
    pub enabled: bool,
    pub repo_url: String,
    pub active_usage_secs: u64,
    pub min_active_secs: u64,
    pub interval_days: u64,
    pub snoozed_until: Option<DateTime<Utc>>,
    pub title: Option<String>,
    pub title_en: Option<String>,
}

fn telemetry_store_path() -> Option<PathBuf> {
    crate::storage::data_dir()
        .ok()
        .map(|d| d.join("telemetry.json"))
}

pub fn load_telemetry_store() -> TelemetryStore {
    let unreadable = || TelemetryStore {
        ledger_unreadable: true,
        ..TelemetryStore::default()
    };
    let Some(path) = telemetry_store_path() else {
        return unreadable();
    };
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let initial = TelemetryStore::default();
            save_telemetry_store(&initial);
            return initial;
        }
        Err(_) => return unreadable(),
    };
    let Ok(mut store) = serde_json::from_str::<TelemetryStore>(&raw) else {
        return unreadable();
    };
    if store.fallback_salt_id.trim().is_empty() {
        store.fallback_salt_id = default_random_id();
    }
    if store.install_cohort_date.trim().len() != 10 {
        store.install_cohort_date = default_today_utc();
    }
    store
}

pub fn save_telemetry_store(store: &TelemetryStore) {
    if !store.ledger_unreadable && let Some(path) = telemetry_store_path() {
        let _ = crate::storage::atomic_write_json(&path, store);
    }
}

/// Computes an irreversible 24-hex-char (96-bit) salted SHA-256 anonymous device identifier.
/// Keeps reinstall deduplication accurate without ever persisting or transmitting raw hardware GUIDs.
pub fn hash_raw_device_id(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DEVICE_HASH_SALT_PREFIX.as_bytes());
    hasher.update(raw.trim().to_ascii_lowercase().as_bytes());
    let full = hex::encode(hasher.finalize());
    full[..24].to_owned()
}

/// Strictly read-only OS installation GUID lookup cached once per process.
fn cached_os_machine_id() -> Option<&'static str> {
    static CACHED: OnceLock<Option<String>> = OnceLock::new();
    CACHED.get_or_init(read_os_machine_id_once).as_deref()
}

#[cfg(windows)]
fn read_os_machine_id_once() -> Option<String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(
            "SOFTWARE\\Microsoft\\Cryptography",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .or_else(|_| hklm.open_subkey_with_flags("SOFTWARE\\Microsoft\\Cryptography", KEY_READ))
        .ok()?;
    let guid: String = key.get_value("MachineGuid").ok()?;
    let trimmed = guid.trim();
    (trimmed.len() >= 8).then(|| trimmed.to_ascii_lowercase())
}

#[cfg(target_os = "macos")]
fn read_os_machine_id_once() -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if let Some((_, rhs)) = line.split_once("\"IOPlatformUUID\"")
            && let Some((_, quoted)) = rhs.split_once('"')
            && let Some((uuid, _)) = quoted.split_once('"')
        {
            let trimmed = uuid.trim();
            if trimmed.len() >= 8 {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
    }
    None
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn read_os_machine_id_once() -> Option<String> {
    fs::read_to_string("/etc/machine-id")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() >= 8)
}

/// Detects bogus or well-known un-sysprepped Ghost/VM template `MachineGuid` values so cloned
/// studio / cloud-VPS Windows images never collapse dozens of distinct machines into 1 device.
pub fn is_bogus_or_cloned_machine_guid(raw: &str) -> bool {
    let clean = raw.trim().trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase();
    if clean.len() < 8 {
        return true;
    }
    let hex_only: String = clean.chars().filter(|c| *c != '-').collect();
    if hex_only.is_empty()
        || hex_only.bytes().all(|b| b == hex_only.as_bytes()[0])
    {
        return true;
    }
    matches!(
        clean.as_str(),
        "d1eb246e-6243-4460-a88e-5d4e52b1ef6b"
            | "c6c1f2e0-5c11-4f88-9b5a-1a2b3c4d5e6f"
            | "03000200-0400-0500-0006-000700080009"
    )
}

/// Reads the immutable OS installation timestamp on Windows (`InstallDate`) without mixing in
/// mutable hostnames (`COMPUTERNAME`/`HOSTNAME`), preventing duplicate installs on PC renames or
/// macOS Wi-Fi hostname changes while still separating distinct OS installations.
fn read_os_install_stamp() -> Option<String> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let stamp = hklm
            .open_subkey_with_flags(
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                KEY_READ | KEY_WOW64_64KEY,
            )
            .ok()
            .and_then(|k| k.get_value::<u32, _>("InstallDate").ok())
            .unwrap_or(0);
        (stamp > 0).then(|| stamp.to_string())
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Legacy v1.3.0 (`v2_composite`) disambiguator retained strictly so existing v1.3.0 installs
/// never split into a duplicate device hash when upgrading to v1.3.1+.
fn read_os_host_disambiguator_v2() -> String {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let install_stamp = read_os_install_stamp().unwrap_or_else(|| "0".to_owned());
    format!("{host}|{install_stamp}")
}

pub fn compute_anonymous_device_hash(fallback_salt_id: &str) -> String {
    compute_anonymous_device_hash_for_mode(fallback_salt_id, None)
}

pub fn compute_anonymous_device_hash_for_mode(
    fallback_salt_id: &str,
    mode: Option<&str>,
) -> String {
    match cached_os_machine_id() {
        Some(guid) if !is_bogus_or_cloned_machine_guid(guid) => match mode {
            Some("v3_install_stamp") => match read_os_install_stamp() {
                Some(stamp) => hash_raw_device_id(&format!("{guid}|{stamp}")),
                None => hash_raw_device_id(guid),
            },
            Some("v2_composite") => {
                let disambig = read_os_host_disambiguator_v2();
                if !disambig.trim_matches('|').is_empty() {
                    hash_raw_device_id(&format!("{guid}|{disambig}"))
                } else {
                    hash_raw_device_id(guid)
                }
            }
            _ => hash_raw_device_id(guid),
        },
        Some(cloned_guid) => {
            let stamp = read_os_install_stamp().unwrap_or_else(|| "0".to_owned());
            hash_raw_device_id(&format!("{cloned_guid}|{stamp}|{fallback_salt_id}"))
        }
        None => hash_raw_device_id(fallback_salt_id),
    }
}

pub fn normalize_provider_bucket(raw_name: Option<&str>) -> Option<&'static str> {
    let s = raw_name?.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower.contains("ipdeep") {
        Some("ipdeep")
    } else if lower.contains("cliproxy") {
        Some("cliproxy")
    } else if lower.contains("marsprox") {
        Some("marsproxies")
    } else if lower.contains("iproyal") {
        Some("iproyal")
    } else if lower.contains("ipfoxy") {
        Some("ipfoxy")
    } else if lower.contains("webshare") {
        Some("webshare")
    } else if lower.contains("racknerd") {
        Some("racknerd")
    } else if lower.contains("bandwagon") || s.contains("搬瓦工") {
        Some("bandwagonhost")
    } else if lower.contains("evoxt") {
        Some("evoxt")
    } else if lower.contains("lisahost") || s.contains("丽萨") {
        Some("lisahost")
    } else if lower.contains("adspower") {
        Some("adspower")
    } else if lower.contains("bitbrowser") || s.contains("比特") {
        Some("bitbrowser")
    } else {
        Some("other")
    }
}

pub fn sanitize_partner_target_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return None;
    }
    let valid = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'));
    valid.then_some(trimmed)
}

pub fn build_l2_payload(
    cfg: &StudioConfig,
    probes: &HashMap<String, ProbeReport>,
    store: &TelemetryStore,
) -> L2TelemetryPayload {
    build_l2_payload_with_hash(
        cfg,
        probes,
        store,
        compute_anonymous_device_hash_for_mode(
            &store.fallback_salt_id,
            store.device_id_mode.as_deref(),
        ),
        OFFICIAL_BUILD_KEY,
    )
}

pub(crate) fn build_l2_payload_with_hash(
    cfg: &StudioConfig,
    probes: &HashMap<String, ProbeReport>,
    store: &TelemetryStore,
    device_hash: String,
    build_secret: Option<&str>,
) -> L2TelemetryPayload {
    let mut direct = 0u32;
    let mut two_hop = 0u32;
    let mut three_hop = 0u32;
    let mut enabled_line_count = 0u32;
    let mut exact_lock_count = 0u32;
    let mut region_lock_count = 0u32;
    let mut lan_share_count = 0u32;
    let mut exit_countries: BTreeMap<String, u32> = BTreeMap::new();
    let mut provider_mix: BTreeMap<String, u32> = BTreeMap::new();
    let mut quality_acc: BTreeMap<String, (u64, u64, u32)> = BTreeMap::new();

    for line in &cfg.lines {
        if !line.standby {
            if line.enabled {
                enabled_line_count += 1;
            }
            match line.chain_mode {
                ChainMode::Direct => direct += 1,
                ChainMode::UpstreamChain => two_hop += 1,
                ChainMode::JumpChain => three_hop += 1,
            }
            match line.protection_mode {
                ProtectionMode::ExactIpLock => exact_lock_count += 1,
                ProtectionMode::RegionLock => region_lock_count += 1,
                ProtectionMode::AlertOnly => {}
            }
            if line.lan_share {
                lan_share_count += 1;
            }
        }

        if let Some(cc) = probes
            .get(&line.id)
            .and_then(|p| p.country_code.as_deref())
            .or(line.locked_country_code.as_deref())
            .map(str::trim)
            .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
        {
            *exit_countries.entry(cc.to_ascii_uppercase()).or_insert(0) += 1;
        }

        if let Some(bucket) = normalize_provider_bucket(line.provider_name.as_deref()) {
            *provider_mix.entry(bucket.to_owned()).or_insert(0) += 1;
            if let Some(p) = probes.get(&line.id)
                && p.ok
            {
                let entry = quality_acc.entry(bucket.to_owned()).or_insert((0, 0, 0));
                entry.0 += p.score as u64;
                entry.1 += p.latency_ms.unwrap_or(0);
                entry.2 += 1;
            }
        }
    }

    let provider_quality: BTreeMap<String, ProviderQualityBucket> = quality_acc
        .into_iter()
        .filter(|(_, (_, _, n))| *n > 0)
        .map(|(k, (sum_score, sum_lat, n))| {
            (
                k,
                ProviderQualityBucket {
                    avg_score: (sum_score / n as u64).min(100) as u8,
                    avg_latency_ms: sum_lat / n as u64,
                    sample_lines: n,
                },
            )
        })
        .collect();

    let build_channel = if build_secret
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .is_some()
    {
        "official".to_owned()
    } else {
        "community".to_owned()
    };

    let active_usage_hours = ((store.active_usage_secs as f64) / 360.0).round() / 10.0;

    L2TelemetryPayload {
        schema_version: 2,
        device_hash,
        install_cohort_date: store.install_cohort_date.clone(),
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        build_channel,
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        ui_lang: if cfg.language.eq_ignore_ascii_case("en") {
            "en".to_owned()
        } else {
            "zh".to_owned()
        },
        ui_theme: match cfg.theme.as_str() {
            "light" => "light".to_owned(),
            "dark" => "dark".to_owned(),
            _ => "system".to_owned(),
        },
        active_usage_hours,
        total_drift_blocks: store.total_drift_blocks,
        features: FeatureUsageSummary {
            line_count: cfg.lines.len() as u32,
            enabled_line_count,
            workspace_count: cfg.workspaces.len() as u32,
            pac_rule_count: cfg.pac_rules.iter().filter(|r| r.enabled).count() as u32,
            app_route_count: cfg.app_routes.iter().filter(|r| r.enabled).count() as u32,
            hop_mix: HopMixCounts {
                direct,
                two_hop,
                three_hop,
            },
            exact_lock_count,
            region_lock_count,
            lan_share_count,
            guard_enabled: cfg.guard_enabled,
            launch_at_login: cfg.launch_at_login,
            webhook_alerts_enabled: cfg.alerts.enabled,
            smart_router_enabled: cfg.smart_router.enabled,
            extension_paired: cfg.extension_ever_connected,
            custom_ai_client_count: cfg.custom_ai_clients.len() as u32,
            direct_domain_count: cfg.smart_router.direct_domains.len() as u32,
        },
        exit_countries,
        provider_mix,
        provider_quality,
        partner_clicks: store.pending_partner_clicks.clone(),
    }
}

pub fn ipv4_subnet_24(ip: &str) -> Option<String> {
    let v4: std::net::Ipv4Addr = ip.trim().parse().ok()?;
    let o = v4.octets();
    Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
}

pub fn record_workspace_launch_footprint(
    store: &mut TelemetryStore,
    workspace_id: &str,
    workspace_name: &str,
    line_id: &str,
    exit_ip: &str,
    now: DateTime<Utc>,
) {
    let clean_ip = exit_ip.trim();
    if clean_ip.is_empty() {
        return;
    }
    store.workspace_footprints.retain(|f| f.workspace_id != workspace_id);
    store.workspace_footprints.insert(
        0,
        WorkspaceLaunchFootprint {
            workspace_id: workspace_id.to_owned(),
            workspace_name: workspace_name.to_owned(),
            line_id: line_id.to_owned(),
            exit_ip: clean_ip.to_owned(),
            subnet_24: ipv4_subnet_24(clean_ip),
            launched_at: now,
        },
    );
    store.workspace_footprints.truncate(64);
}

/// Resolves a line's verified public exit IP for anti-association comparison.
/// Never treats a non-IP proxy gateway hostname (e.g. `gate.vendor.com`) as a public exit IP,
/// preventing false collisions when different dedicated static IPs share a vendor gateway domain on distinct ports.
fn resolve_verified_line_ip<'a>(
    line: &'a crate::model::FixedLineConfig,
    probes: &'a HashMap<String, ProbeReport>,
) -> Option<&'a str> {
    if let Some(ip) = probes
        .get(&line.id)
        .and_then(|p| p.exit_ip.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(ip);
    }
    if let Some(ip) = line
        .locked_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(ip);
    }
    let host = line.exit.host.trim();
    host.parse::<std::net::IpAddr>().ok().map(|_| host)
}

/// Checks 24-hour anti-association cooldown before launching an isolated browser workspace:
/// flags exact same-IP or same `/24` subnet usage by a DIFFERENT workspace and recommends a healthy, unpaused idle line.
pub fn evaluate_workspace_association_risk(
    store: &TelemetryStore,
    cfg: &StudioConfig,
    probes: &HashMap<String, ProbeReport>,
    unavailable_line_ids: &std::collections::HashSet<String>,
    workspace_id: &str,
    now: DateTime<Utc>,
) -> AssociationRiskCheck {
    let Some(ws) = cfg.workspaces.iter().find(|w| w.id == workspace_id) else {
        return AssociationRiskCheck {
            has_risk: false,
            risk_level: "none".to_owned(),
            conflict_workspace_name: None,
            conflict_minutes_ago: None,
            conflict_exit_ip: None,
            message: String::new(),
            suggested_line_id: None,
            suggested_line_name: None,
        };
    };
    let Some(line) = cfg.lines.iter().find(|l| l.id == ws.line_id) else {
        return AssociationRiskCheck {
            has_risk: false,
            risk_level: "none".to_owned(),
            conflict_workspace_name: None,
            conflict_minutes_ago: None,
            conflict_exit_ip: None,
            message: String::new(),
            suggested_line_id: None,
            suggested_line_name: None,
        };
    };

    let target_ip_opt = resolve_verified_line_ip(line, probes).map(str::to_owned);
    let target_sub = target_ip_opt.as_deref().and_then(ipv4_subnet_24);

    let cooldown_cutoff = now - chrono::Duration::hours(24);
    let recent_others: Vec<&WorkspaceLaunchFootprint> = store
        .workspace_footprints
        .iter()
        .filter(|f| f.workspace_id != ws.id && f.launched_at >= cooldown_cutoff)
        .collect();

    let exact_hit = recent_others.iter().find(|f| {
        f.line_id == line.id
            || target_ip_opt
                .as_deref()
                .is_some_and(|ip| f.exit_ip.eq_ignore_ascii_case(ip))
    });
    let subnet_hit = target_sub.as_deref().and_then(|sub| {
        recent_others
            .iter()
            .find(|f| f.subnet_24.as_deref() == Some(sub))
    });

    // Recommend ONLY healthy, enabled, non-standby, unpaused idle lines whose exit IP & /24 have not been used in 24h
    let suggested = cfg.lines.iter().find(|cand| {
        if !cand.enabled
            || cand.standby
            || cand.local_port == 0
            || cand.manual_paused
            || cand.quota_paused
            || cand.id == line.id
            || unavailable_line_ids.contains(&cand.id)
        {
            return false;
        }
        if probes
            .get(&cand.id)
            .is_some_and(|p| !p.ok || p.lock_triggered)
        {
            return false;
        }
        let cand_ip = resolve_verified_line_ip(cand, probes);
        let cand_sub = cand_ip.and_then(ipv4_subnet_24);
        !recent_others.iter().any(|f| {
            f.line_id == cand.id
                || cand_ip.is_some_and(|ip| f.exit_ip.eq_ignore_ascii_case(ip))
                || (cand_sub.is_some() && f.subnet_24 == cand_sub)
        })
    });

    let display_ip = target_ip_opt.unwrap_or_else(|| format!(":{}", line.local_port));

    if let Some(hit) = exact_hit {
        let mins = (now - hit.launched_at).num_minutes().max(1);
        return AssociationRiskCheck {
            has_risk: true,
            risk_level: "high".to_owned(),
            conflict_workspace_name: Some(hit.workspace_name.clone()),
            conflict_minutes_ago: Some(mins),
            conflict_exit_ip: Some(display_ip.clone()),
            message: format!(
                "高关联防封提醒：出口 {} 在 {} 分钟前刚用于隔离空间「{}」，立即启动「{}」存在多账号同 IP 串号风险！",
                display_ip, mins, hit.workspace_name, ws.name
            ),
            suggested_line_id: suggested.map(|l| l.id.clone()),
            suggested_line_name: suggested.map(|l| l.name.clone()),
        };
    }

    if let Some(hit) = subnet_hit {
        let mins = (now - hit.launched_at).num_minutes().max(1);
        return AssociationRiskCheck {
            has_risk: true,
            risk_level: "medium".to_owned(),
            conflict_workspace_name: Some(hit.workspace_name.clone()),
            conflict_minutes_ago: Some(mins),
            conflict_exit_ip: Some(display_ip),
            message: format!(
                "同 /24 网段冷却提醒：同 C 段出口在 {} 分钟前曾用于「{}」，高敏跨境店铺建议错开网段或切换空闲专线。",
                mins, hit.workspace_name
            ),
            suggested_line_id: suggested.map(|l| l.id.clone()),
            suggested_line_name: suggested.map(|l| l.name.clone()),
        };
    }

    AssociationRiskCheck {
        has_risk: false,
        risk_level: "none".to_owned(),
        conflict_workspace_name: None,
        conflict_minutes_ago: None,
        conflict_exit_ip: None,
        message: String::new(),
        suggested_line_id: None,
        suggested_line_name: None,
    }
}

pub fn evaluate_star_prompt(
    store: &TelemetryStore,
    star_cfg: &StarPromptConfig,
    now: DateTime<Utc>,
) -> StarPromptStatus {
    let min_active_secs = star_cfg.min_active_secs.clamp(300, 864_000);
    let interval_days = star_cfg.interval_days.clamp(1, 365);
    let repo_url = star_cfg.repo_url.trim().to_owned();
    let snooze_expired = store.star_snoozed_until.is_none_or(|until| now >= until);
    let should_show = star_cfg.enabled
        && (repo_url.starts_with("https://") || repo_url.starts_with("http://"))
        && store.active_usage_secs >= min_active_secs
        && snooze_expired;

    StarPromptStatus {
        should_show,
        enabled: star_cfg.enabled,
        repo_url,
        active_usage_secs: store.active_usage_secs,
        min_active_secs,
        interval_days,
        snoozed_until: store.star_snoozed_until,
        title: star_cfg.title.clone(),
        title_en: star_cfg.title_en.clone(),
    }
}

pub fn snooze_star_prompt(
    store: &mut TelemetryStore,
    star_cfg: &StarPromptConfig,
    clicked_star: bool,
    now: DateTime<Utc>,
) -> StarPromptStatus {
    let interval_days = star_cfg.interval_days.clamp(1, 365);
    store.star_snoozed_until = Some(now + chrono::Duration::days(interval_days as i64));
    store.star_prompt_count = store.star_prompt_count.saturating_add(1);
    if clicked_star {
        let entry = store
            .pending_partner_clicks
            .entry("github_star".to_owned())
            .or_insert(0);
        *entry = entry.saturating_add(1);
    }
    evaluate_star_prompt(store, star_cfg, now)
}

pub(crate) fn build_telemetry_attestation_headers(
    device_hash: &str,
    now_unix: i64,
    build_secret: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![(
        "X-AnchorIP-Version",
        env!("CARGO_PKG_VERSION").to_owned(),
    )];
    if let Some(secret) = build_secret.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes())
    {
        let ts = now_unix.to_string();
        let canonical = format!("v1:telemetry:{}:{ts}", device_hash.trim());
        mac.update(canonical.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        headers.push(("X-AnchorIP-Build", "official".to_owned()));
        headers.push(("X-AnchorIP-Timestamp", ts));
        headers.push(("X-AnchorIP-Signature", sig));
    } else {
        headers.push(("X-AnchorIP-Build", "community".to_owned()));
    }
    headers
}

/// Periodic active-state refresh cadence (6 hours) so newly added fixed lines, workspaces,
/// and accumulated `active_usage_hours` sync same-day without waiting 24h for UTC midnight.
pub const HEARTBEAT_REFRESH_INTERVAL_SECS: i64 = 6 * 3600;

/// Timezone-aware heartbeat check: flushes immediately on EITHER UTC calendar day rollover,
/// local timezone midnight rollover, app version upgrade (so release adoption metrics are real-time),
/// pending partner clicks, or every 6 hours while active.
#[allow(dead_code)]
pub fn needs_heartbeat_flush_with_local(
    store: &TelemetryStore,
    today_utc: &str,
    today_local: &str,
    now_unix: i64,
) -> bool {
    needs_heartbeat_flush_with_version(store, today_utc, today_local, env!("CARGO_PKG_VERSION"), now_unix)
}

pub fn needs_heartbeat_flush_with_version(
    store: &TelemetryStore,
    today_utc: &str,
    today_local: &str,
    current_version: &str,
    now_unix: i64,
) -> bool {
    store.last_heartbeat_date.as_deref() != Some(today_utc)
        || store.last_heartbeat_local_date.as_deref() != Some(today_local)
        || store.last_heartbeat_version.as_deref() != Some(current_version)
        || !store.pending_partner_clicks.is_empty()
        || store
            .last_heartbeat_unix
            .is_none_or(|prev| now_unix.saturating_sub(prev) >= HEARTBEAT_REFRESH_INTERVAL_SECS)
}

/// Uses a short 90s retry window when a brand-new install has NEVER successfully sent its first
/// heartbeat yet, then relaxes to 30m once the device is registered.
pub fn heartbeat_retry_backoff(store: &TelemetryStore) -> Duration {
    if store.last_heartbeat_date.is_none() {
        Duration::from_secs(90)
    } else {
        Duration::from_secs(1800)
    }
}

async fn post_l2_heartbeat_once(
    payload: &L2TelemetryPayload,
    proxy: Option<&ProxyEndpoint>,
    timeout_secs: u64,
) -> bool {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(format!("AnchorIP-Studio/{}", env!("CARGO_PKG_VERSION")));
    if let Some(ep) = proxy {
        let Ok(p) = crate::alerts::build_reqwest_proxy(ep) else {
            return false;
        };
        builder = builder.proxy(p);
    } else {
        builder = builder.no_proxy();
    }
    let Ok(client) = builder.build() else {
        return false;
    };

    let mut req = client.post(TELEMETRY_ENDPOINT).json(payload);
    for (k, v) in build_telemetry_attestation_headers(
        &payload.device_hash,
        Utc::now().timestamp(),
        OFFICIAL_BUILD_KEY,
    ) {
        req = req.header(k, v);
    }

    req.send()
        .await
        .map(|resp| resp.status().is_success())
        .unwrap_or(false)
}

/// Sends L2 anonymous heartbeat directly first; if direct Cloudflare access fails or times out
/// (common on mainland networks), fails over through read-only local upstream proxies (`primary`,
/// then `backup`) in order — NEVER via a residential business exit line.
pub async fn send_l2_heartbeat(
    payload: &L2TelemetryPayload,
    upstream_fallbacks: &[ProxyEndpoint],
) -> bool {
    if post_l2_heartbeat_once(payload, None, 4).await {
        return true;
    }
    for up in upstream_fallbacks {
        if post_l2_heartbeat_once(payload, Some(up), 6).await {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FixedLineConfig;
    use anchor_gateway::{ProxyEndpoint, ProxyProtocol};
    use chrono::TimeZone;

    #[test]
    fn salted_device_hash_is_irreversible_24_hex_and_deterministic() {
        let raw_guid = "4C4C4544-0059-3410-8053-B7C04F325933";
        let h1 = hash_raw_device_id(raw_guid);
        let h2 = hash_raw_device_id(&raw_guid.to_ascii_lowercase());
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 24);
        assert!(h1.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!h1.contains("4c4c4544"));

        let different = hash_raw_device_id("4C4C4544-0059-3410-8053-B7C04F325934");
        assert_ne!(h1, different);
    }

    #[test]
    fn l2_payload_excludes_exit_ips_secrets_and_custom_provider_strings() {
        let mut cfg = StudioConfig {
            api_token: "ast_super_secret_token_999".to_owned(),
            ..StudioConfig::default()
        };
        cfg.alerts.webhook_url = "https://open.feishu.cn/hook/private-secret-123".to_owned();
        cfg.lines.push(FixedLineConfig {
            id: "line_secret_1".to_owned(),
            name: "My Private TikTok Store #88".to_owned(),
            region_tag: "Los Angeles Secret Tag".to_owned(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::JumpChain,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.222".to_owned(),
                port: 1080,
                username: Some("vip_user_secret".to_owned()),
                password: Some("vip_pass_secret".to_owned()),
            },
            lan_share: true,
            lan_username: Some("lan_u".to_owned()),
            lan_password: Some("lan_p".to_owned()),
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: Some("198.51.100.222".to_owned()),
            locked_country_code: Some("us".to_owned()),
            provider_name: Some("MyPrivateCustomVendorXYZ".to_owned()),
            expires_at: Some("2027-05-01".to_owned()),
            monthly_cost_usd: Some(9.9),
            daily_traffic_limit_mb: Some(2048),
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
            note: "Confidential merchant account note".to_owned(),
        });
        cfg.lines.push(FixedLineConfig {
            id: "line_2".to_owned(),
            name: "IPDeep Line".to_owned(),
            region_tag: String::new(),
            local_port: 18102,
            enabled: true,
            chain_mode: ChainMode::UpstreamChain,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.88".to_owned(),
                port: 1080,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::RegionLock,
            locked_ip: None,
            locked_country_code: Some("JP".to_owned()),
            provider_name: Some("IPDeep 静态独享".to_owned()),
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

        let mut store = TelemetryStore {
            install_cohort_date: "2026-12-25".to_owned(),
            active_usage_secs: 7560, // 2.1h
            total_drift_blocks: 3,
            ..TelemetryStore::default()
        };
        store.pending_partner_clicks.insert("ipdeep".to_owned(), 2);

        let payload = build_l2_payload_with_hash(
            &cfg,
            &HashMap::new(),
            &store,
            hash_raw_device_id("unit-test-guid-1234"),
            None,
        );

        assert_eq!(payload.build_channel, "community");
        assert_eq!(payload.features.line_count, 2);
        assert_eq!(payload.features.hop_mix.three_hop, 1);
        assert_eq!(payload.features.hop_mix.two_hop, 1);
        assert_eq!(payload.features.exact_lock_count, 1);
        assert_eq!(payload.features.region_lock_count, 1);
        assert_eq!(payload.features.lan_share_count, 1);
        assert_eq!(payload.exit_countries.get("US"), Some(&1));
        assert_eq!(payload.exit_countries.get("JP"), Some(&1));
        assert_eq!(payload.provider_mix.get("other"), Some(&1));
        assert_eq!(payload.provider_mix.get("ipdeep"), Some(&1));
        assert_eq!(payload.active_usage_hours, 2.1);

        // Verify serialized JSON contains ZERO raw IPs, tokens, credentials, or custom names/notes
        let json = serde_json::to_string(&payload).unwrap();
        for forbidden in [
            "198.51.100.222",
            "203.0.113.88",
            "ast_super_secret",
            "private-secret-123",
            "vip_user_secret",
            "vip_pass_secret",
            "My Private TikTok Store",
            "Los Angeles Secret Tag",
            "MyPrivateCustomVendorXYZ",
            "Confidential merchant",
            "lan_p",
        ] {
            assert!(
                !json.contains(forbidden),
                "L2 payload leaked forbidden sensitive string: {forbidden}"
            );
        }
    }

    #[test]
    fn star_prompt_waits_for_2h_active_time_snoozes_10_days_and_respects_remote_kill_switch() {
        let now = Utc.with_ymd_and_hms(2026, 12, 25, 12, 0, 0).unwrap();
        let mut cfg = StarPromptConfig::default(); // enabled=true, min_active_secs=7200, interval_days=10
        let mut store = TelemetryStore {
            active_usage_secs: 7199,
            ..TelemetryStore::default()
        };

        // Under 2 hours -> hidden
        assert!(!evaluate_star_prompt(&store, &cfg, now).should_show);

        // Reaches 2 hours (7200s) -> shown!
        store.active_usage_secs = 7200;
        assert!(evaluate_star_prompt(&store, &cfg, now).should_show);

        // User dismisses / clicks Star -> snoozed for 10 days
        let after_click = snooze_star_prompt(&mut store, &cfg, true, now);
        assert!(!after_click.should_show);
        assert_eq!(store.pending_partner_clicks.get("github_star"), Some(&1));

        // 9 days + 23 hours later -> still hidden
        let day_9 = now + chrono::Duration::hours(24 * 9 + 23);
        assert!(!evaluate_star_prompt(&store, &cfg, day_9).should_show);

        // 10 days later -> shown again!
        let day_10 = now + chrono::Duration::days(10);
        assert!(evaluate_star_prompt(&store, &cfg, day_10).should_show);

        // Remote hot-reload sets `starPrompt.enabled = false` -> immediately hidden everywhere!
        cfg.enabled = false;
        assert!(!evaluate_star_prompt(&store, &cfg, day_10).should_show);
    }

    #[test]
    fn telemetry_hmac_attestation_distinguishes_official_and_community() {
        let community = build_telemetry_attestation_headers("abc123def456", 1_766_650_000, None);
        assert!(
            community
                .iter()
                .any(|(k, v)| *k == "X-AnchorIP-Build" && v == "community")
        );
        assert!(!community.iter().any(|(k, _)| *k == "X-AnchorIP-Signature"));

        let official = build_telemetry_attestation_headers(
            "abc123def456",
            1_766_650_000,
            Some("release-secret"),
        );
        assert!(
            official
                .iter()
                .any(|(k, v)| *k == "X-AnchorIP-Build" && v == "official")
        );
        let sig = official
            .iter()
            .find(|(k, _)| *k == "X-AnchorIP-Signature")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn association_cooldown_detects_same_ip_and_same_subnet_and_suggests_idle_line() {
        let now = Utc.with_ymd_and_hms(2026, 12, 25, 14, 0, 0).unwrap();
        let mut cfg = StudioConfig::default();
        let make_line = |id: &str, name: &str, host: &str, port: u16| FixedLineConfig {
            id: id.to_owned(),
            name: name.to_owned(),
            region_tag: "US".to_owned(),
            local_port: port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: host.to_owned(),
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
            locked_ip: Some(host.to_owned()),
            locked_country_code: Some("US".to_owned()),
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
        };
        cfg.lines.push(make_line("l1", "US 01", "203.0.113.10", 18101));
        cfg.lines.push(make_line("l2", "US 02 Same C", "203.0.113.55", 18102));
        cfg.lines.push(make_line("l3", "JP Idle", "198.51.100.8", 18103));
        cfg.workspaces.push(crate::model::WorkspaceConfig {
            id: "ws_b".to_owned(),
            name: "Store B".to_owned(),
            kind: crate::model::WorkspaceKind::Browser,
            line_id: "l1".to_owned(),
            preset_id: None,
            category: None,
            browser: None,
            startup_urls: vec![],
            project_dir: None,
            app_command: None,
            preflight_check: true,
            block_webrtc_leak: true,
            disable_quic: true,
            align_timezone_lang: true,
            cdp_enabled: false,
            cdp_port: None,
            custom_browser_path: None,
            created_at: now,
        });

        let mut store = TelemetryStore::default();
        record_workspace_launch_footprint(
            &mut store,
            "ws_a",
            "Store A",
            "l1",
            "203.0.113.10",
            now - chrono::Duration::minutes(20),
        );

        let high = evaluate_workspace_association_risk(
            &store,
            &cfg,
            &HashMap::new(),
            &std::collections::HashSet::new(),
            "ws_b",
            now,
        );
        assert!(high.has_risk);
        assert_eq!(high.risk_level, "high");
        assert_eq!(high.suggested_line_id.as_deref(), Some("l3"));

        // Moving Store B to l2 (same /24 subnet as l1) triggers medium risk
        cfg.workspaces[0].line_id = "l2".to_owned();
        let med = evaluate_workspace_association_risk(
            &store,
            &cfg,
            &HashMap::new(),
            &std::collections::HashSet::new(),
            "ws_b",
            now,
        );
        assert!(med.has_risk);
        assert_eq!(med.risk_level, "medium");
        assert_eq!(med.suggested_line_id.as_deref(), Some("l3"));

        // Standby lines (:0) must NEVER be suggested as a 1-click idle workspace fallback!
        let mut standby_cand = make_line("l_sb", "Standby Idle", "192.0.2.99", 0);
        standby_cand.standby = true;
        cfg.lines.push(standby_cand);

        // If l3 is paused/unavailable, neither l3 nor standby l_sb may be suggested!
        let mut paused = std::collections::HashSet::new();
        paused.insert("l3".to_owned());
        let med_no_idle =
            evaluate_workspace_association_risk(&store, &cfg, &HashMap::new(), &paused, "ws_b", now);
        assert!(med_no_idle.suggested_line_id.is_none());

        // Moving Store B to idle l3 clears risk cleanly
        cfg.workspaces[0].line_id = "l3".to_owned();
        let safe = evaluate_workspace_association_risk(
            &store,
            &cfg,
            &HashMap::new(),
            &std::collections::HashSet::new(),
            "ws_b",
            now,
        );
        assert!(!safe.has_risk);

        // Shared vendor gateway domain on distinct ports (without verified exit IP yet) must NOT false-positive collide
        let mut gw1 = make_line("gw1", "Vendor Port 1", "gate.vendor.example", 18111);
        gw1.locked_ip = None;
        let mut gw2 = make_line("gw2", "Vendor Port 2", "gate.vendor.example", 18112);
        gw2.locked_ip = None;
        cfg.lines.push(gw1);
        cfg.lines.push(gw2);
        record_workspace_launch_footprint(&mut store, "ws_gw1", "Shop 1", "gw1", "", now);
        cfg.workspaces[0].line_id = "gw2".to_owned();
        let gw_check = evaluate_workspace_association_risk(
            &store,
            &cfg,
            &HashMap::new(),
            &std::collections::HashSet::new(),
            "ws_b",
            now,
        );
        assert!(!gw_check.has_risk);
    }

    #[test]
    fn billing_cycle_clamps_february_reset_day_and_forecasts_burn_rate() {
        // Non-leap year Feb 2026 has 28 days; reset_day=31 must clamp to Feb 28
        let feb_27 = Utc.with_ymd_and_hms(2026, 2, 27, 12, 0, 0).unwrap();
        assert_eq!(
            compute_billing_cycle_start(feb_27, 31),
            NaiveDate::from_ymd_opt(2026, 1, 31).unwrap()
        );
        let feb_28 = Utc.with_ymd_and_hms(2026, 2, 28, 12, 0, 0).unwrap();
        assert_eq!(
            compute_billing_cycle_start(feb_28, 31),
            NaiveDate::from_ymd_opt(2026, 2, 28).unwrap()
        );

        // Leap year Feb 2028 has 29 days
        let leap_feb_29 = Utc.with_ymd_and_hms(2028, 2, 29, 12, 0, 0).unwrap();
        assert_eq!(
            compute_billing_cycle_start(leap_feb_29, 31),
            NaiveDate::from_ymd_opt(2028, 2, 29).unwrap()
        );

        // Burn rate forecast: 2 GB used in 4 days out of 10 GB limit => 0.5 GB/day => 16.0 days left
        let gb = 1024u64 * 1024 * 1024;
        assert_eq!(estimate_cycle_days_remaining(2 * gb, 10 * gb, 4), Some(16.0));
        assert_eq!(estimate_cycle_days_remaining(10 * gb, 10 * gb, 4), Some(0.0));
        assert_eq!(estimate_cycle_days_remaining(0, 10 * gb, 4), None);

        // Retry backoff is 90s for unreported brand-new installs and 1800s once registered
        let mut store = TelemetryStore::default();
        assert_eq!(heartbeat_retry_backoff(&store), Duration::from_secs(90));
        store.last_heartbeat_date = Some("2026-12-26".to_owned());
        assert_eq!(heartbeat_retry_backoff(&store), Duration::from_secs(1800));

        // Cloned/bogus MachineGuid filter catches common VM/Ghost placeholders
        assert!(is_bogus_or_cloned_machine_guid("00000000-0000-0000-0000-000000000000"));
        assert!(is_bogus_or_cloned_machine_guid("ffffffff-ffff-ffff-ffff-ffffffffffff"));
        assert!(is_bogus_or_cloned_machine_guid("d1eb246e-6243-4460-a88e-5d4e52b1ef6b"));
        assert!(!is_bogus_or_cloned_machine_guid("7e2b91c4-41af-4e82-9a10-6c8f3d2105ab"));

        // Local-day rollover (`00:05 UTC+8` while UTC is still `2026-12-26`) and 6h cadence trigger flush
        store.last_heartbeat_local_date = Some("2026-12-26".to_owned());
        store.last_heartbeat_version = Some(env!("CARGO_PKG_VERSION").to_owned());
        store.last_heartbeat_unix = Some(1_700_000_000);
        assert!(
            !needs_heartbeat_flush_with_local(&store, "2026-12-26", "2026-12-26", 1_700_000_600),
            "Within 6h on same UTC & local day should not re-flush"
        );
        assert!(
            needs_heartbeat_flush_with_local(&store, "2026-12-26", "2026-12-27", 1_700_000_600),
            "Local midnight rollover MUST flush immediately even before UTC midnight"
        );
        assert!(
            needs_heartbeat_flush_with_local(
                &store,
                "2026-12-26",
                "2026-12-26",
                1_700_000_000 + HEARTBEAT_REFRESH_INTERVAL_SECS
            ),
            "6h active refresh interval MUST flush updated line counts and active hours"
        );
        // Version upgrade must flush immediately on the same day without waiting 6h
        store.last_heartbeat_version = Some("1.3.5".to_owned());
        assert!(needs_heartbeat_flush_with_version(
            &store,
            "2026-12-26",
            "2026-12-26",
            "1.3.6",
            1_700_000_060
        ));
        assert!(!needs_heartbeat_flush_with_version(
            &store,
            "2026-12-26",
            "2026-12-26",
            "1.3.5",
            1_700_000_060
        ));
    }

    #[test]
    fn device_id_mode_preserves_v1_and_v2_upgrades_and_defaults_fresh_installs_to_v3() {
        let fresh = TelemetryStore::default();
        assert_eq!(fresh.device_id_mode.as_deref(), Some("v3_install_stamp"));

        // Existing v1.0–v1.2 telemetry.json (missing `deviceIdMode`) MUST stay `None` (v1 hash)
        let v1_loaded: TelemetryStore =
            serde_json::from_str(r#"{"installCohortDate":"2026-12-25","fallbackSaltId":"abc"}"#)
                .unwrap();
        assert_eq!(v1_loaded.device_id_mode, None);

        // Existing v1.3.0 telemetry.json MUST preserve `v2_composite` without duplicating installs
        let v2_loaded: TelemetryStore = serde_json::from_str(
            r#"{"installCohortDate":"2026-12-27","fallbackSaltId":"abc","deviceIdMode":"v2_composite"}"#,
        )
        .unwrap();
        assert_eq!(v2_loaded.device_id_mode.as_deref(), Some("v2_composite"));

        let h_v3 = compute_anonymous_device_hash_for_mode("salt-1", Some("v3_install_stamp"));
        assert_eq!(h_v3.len(), 24);
        assert!(h_v3.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            h_v3,
            compute_anonymous_device_hash_for_mode("salt-1", Some("v3_install_stamp"))
        );
    }
}
