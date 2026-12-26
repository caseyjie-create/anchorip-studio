use anchor_gateway::{ChainMode, LineDomainGuard, ProxyEndpoint};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ProtectionMode {
    #[default]
    AlertOnly,
    RegionLock,
    ExactIpLock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixedLineConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub region_tag: String,
    pub local_port: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_chain_mode")]
    pub chain_mode: ChainMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump: Option<ProxyEndpoint>,
    pub exit: ProxyEndpoint,
    #[serde(default)]
    pub lan_share: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_password: Option<String>,
    #[serde(default)]
    pub manual_paused: bool,
    #[serde(default)]
    pub quota_paused: bool,
    #[serde(default)]
    pub protection_mode: ProtectionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_traffic_limit_mb: Option<u64>,
    #[serde(default = "default_true")]
    pub pause_on_traffic_limit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_cycle_limit_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_cycle_reset_day: Option<u8>,
    #[serde(default = "default_true")]
    pub pause_on_cycle_limit: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub standby: bool,
    #[serde(default)]
    pub domain_guard: LineDomainGuard,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamSettings {
    #[serde(default = "default_true")]
    pub auto_detect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<ProxyEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<ProxyEndpoint>,
    #[serde(default = "default_true")]
    pub alert_on_region_change: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_country_code: Option<String>,
}

impl Default for UpstreamSettings {
    fn default() -> Self {
        Self {
            auto_detect: true,
            primary: None,
            backup: None,
            alert_on_region_change: true,
            expected_country_code: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WorkspaceKind {
    Browser,
    Terminal,
    App,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BrowserKind {
    Chrome,
    Edge,
    Brave,
    Firefox,
    Camoufox,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceConfig {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_command: Option<String>,
    #[serde(default = "default_true")]
    pub preflight_check: bool,
    #[serde(default = "default_true")]
    pub block_webrtc_leak: bool,
    #[serde(default = "default_true")]
    pub align_timezone_lang: bool,
    #[serde(default)]
    pub cdp_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_browser_path: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PacRule {
    pub id: String,
    pub domain: String,
    pub line_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum AlertChannelKind {
    #[default]
    Feishu,
    Dingtalk,
    Wecom,
    Telegram,
    Discord,
    Slack,
    Bark,
    GenericWebhook,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub channel: AlertChannelKind,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub telegram_chat_id: String,
    #[serde(default = "default_true")]
    pub use_upstream_fallback: bool,
    #[serde(default = "default_true")]
    pub on_lock_pause: bool,
    #[serde(default = "default_true")]
    pub on_upstream_down: bool,
    #[serde(default = "default_true")]
    pub on_upstream_drift: bool,
    #[serde(default = "default_true")]
    pub on_expiry_soon: bool,
    #[serde(default)]
    pub quiet_hours_enabled: bool,
    #[serde(default = "default_quiet_start")]
    pub quiet_start_hour: u8,
    #[serde(default = "default_quiet_end")]
    pub quiet_end_hour: u8,
    #[serde(default = "default_true")]
    pub quiet_allow_lock_pause: bool,
    #[serde(default)]
    pub daily_digest_enabled: bool,
    #[serde(default = "default_digest_hour")]
    pub daily_digest_hour: u8,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            channel: AlertChannelKind::Feishu,
            webhook_url: String::new(),
            telegram_chat_id: String::new(),
            use_upstream_fallback: true,
            on_lock_pause: true,
            on_upstream_down: true,
            on_upstream_drift: true,
            on_expiry_soon: true,
            quiet_hours_enabled: false,
            quiet_start_hour: default_quiet_start(),
            quiet_end_hour: default_quiet_end(),
            quiet_allow_lock_pause: true,
            daily_digest_enabled: false,
            daily_digest_hour: default_digest_hour(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncDirSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub folder_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub auto_push: bool,
    #[serde(default)]
    pub auto_pull_on_startup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRouteBinding {
    pub id: String,
    pub app_name: String,
    pub executable_name: String,
    pub line_id: String,
    #[serde(default = "default_true")]
    pub include_children: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioConfig {
    #[serde(default = "default_config_version")]
    pub version: u32,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_true")]
    pub guard_enabled: bool,
    #[serde(default = "default_guard_interval")]
    pub guard_interval_secs: u64,
    #[serde(default = "default_sentinel_interval")]
    pub sentinel_interval_secs: u64,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub launch_at_login: bool,
    #[serde(default)]
    pub start_minimized: bool,
    #[serde(default = "default_true")]
    pub reprobe_on_wake: bool,
    #[serde(default = "default_true")]
    pub telemetry_enabled: bool,
    #[serde(default = "default_true")]
    pub bypass_heavy_domains: bool,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
    /// Global opt-in master toggle for per-line gateway Domain Guard (default OFF so v1.1 upgrades never break traffic).
    #[serde(default)]
    pub domain_guard_enabled: bool,
    /// Opt-in UI toggle for displaying explicit community rule suggestion buttons in the browser extension (never auto-uploads).
    #[serde(default = "default_true")]
    pub rule_suggestions_enabled: bool,
    #[serde(default)]
    pub sync_dir: SyncDirSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxycheck_api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipqs_api_key: Option<String>,
    #[serde(default)]
    pub upstream: UpstreamSettings,
    #[serde(default)]
    pub alerts: AlertSettings,
    #[serde(default)]
    pub lines: Vec<FixedLineConfig>,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceConfig>,
    #[serde(default)]
    pub pac_rules: Vec<PacRule>,
    #[serde(default)]
    pub app_routes: Vec<AppRouteBinding>,
    #[serde(default = "default_local_api_port")]
    pub local_api_port: u16,
    #[serde(default = "default_api_token")]
    pub api_token: String,
}

impl Default for StudioConfig {
    fn default() -> Self {
        Self {
            version: default_config_version(),
            language: default_language(),
            theme: default_theme(),
            guard_enabled: true,
            guard_interval_secs: default_guard_interval(),
            sentinel_interval_secs: default_sentinel_interval(),
            minimize_to_tray: true,
            launch_at_login: true,
            start_minimized: false,
            reprobe_on_wake: true,
            telemetry_enabled: true,
            bypass_heavy_domains: true,
            bypass_domains: Vec::new(),
            domain_guard_enabled: false,
            rule_suggestions_enabled: true,
            sync_dir: SyncDirSettings::default(),
            proxycheck_api_key: None,
            ipqs_api_key: None,
            upstream: UpstreamSettings::default(),
            alerts: AlertSettings::default(),
            lines: Vec::new(),
            workspaces: Vec::new(),
            pac_rules: Vec::new(),
            app_routes: Vec::new(),
            local_api_port: default_local_api_port(),
            api_token: default_api_token(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedOsProxy {
    pub enabled: bool,
    pub endpoint: Option<ProxyEndpoint>,
    pub raw: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamHealth {
    pub detected_os_proxy: DetectedOsProxy,
    pub effective_primary: Option<ProxyEndpoint>,
    pub effective_backup: Option<ProxyEndpoint>,
    pub active_slot: Option<String>,
    pub reachable: bool,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub latency_ms: Option<u64>,
    pub region_drifted: bool,
    pub previous_country_code: Option<String>,
    pub checked_at: DateTime<Utc>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeReport {
    pub line_id: String,
    pub ok: bool,
    pub exit_ip: Option<String>,
    pub secondary_ip: Option<String>,
    pub dual_source_match: bool,
    #[serde(default)]
    pub witness_count: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_ips: Vec<String>,
    #[serde(default)]
    pub rotation_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentinel_checked_at: Option<DateTime<Utc>>,
    pub latency_ms: Option<u64>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    pub asn: Option<String>,
    pub asn_type: Option<String>,
    pub org: Option<String>,
    pub company_type: Option<String>,
    pub is_dual_isp: Option<bool>,
    pub is_datacenter: Option<bool>,
    pub is_proxy: Option<bool>,
    pub is_vpn: Option<bool>,
    pub is_tor: Option<bool>,
    pub is_abuser: Option<bool>,
    pub degraded_risk_signals: bool,
    pub score: u8,
    pub grade: String,
    pub verdict: String,
    pub intel_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fraud_score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_intel_source: Option<String>,
    pub lock_triggered: bool,
    pub lock_message: Option<String>,
    pub probed_at: DateTime<Utc>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreverifiedBatchImportItem {
    pub raw_proxy: String,
    pub report: ProbeReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteCheckResult {
    pub id: String,
    pub name: String,
    pub url: String,
    pub category: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub detail: String,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardEvent {
    pub id: String,
    pub ts: DateTime<Utc>,
    pub line_id: Option<String>,
    pub line_name: String,
    pub kind: String,
    pub severity: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledBrowser {
    pub kind: BrowserKind,
    pub name: String,
    pub executable: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimePaths {
    pub mcp_server_path: Option<String>,
    pub cli_bin_path: Option<String>,
    pub secret_storage_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRuntimeInfo {
    pub workspace_id: String,
    pub profile_exists: bool,
    pub profile_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_lang: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pid: Option<u32>,
    #[serde(default)]
    pub gateway_hits: usize,
    #[serde(default)]
    pub bypass_leaks: usize,
    #[serde(default = "default_receipt_state")]
    pub receipt_state: String,
}

fn default_receipt_state() -> String {
    "not_running".to_owned()
}
fn default_sentinel_interval() -> u64 {
    30
}

fn default_true() -> bool {
    true
}
fn default_chain_mode() -> ChainMode {
    ChainMode::UpstreamChain
}
fn default_config_version() -> u32 {
    1
}
fn default_language() -> String {
    "zh".to_owned()
}
fn default_theme() -> String {
    "system".to_owned()
}
fn default_guard_interval() -> u64 {
    300
}
fn default_api_token() -> String {
    format!("ast_{}", uuid::Uuid::new_v4().simple())
}
fn default_local_api_port() -> u16 {
    18199
}
fn default_quiet_start() -> u8 {
    23
}
fn default_quiet_end() -> u8 {
    8
}
fn default_digest_hour() -> u8 {
    9
}

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_gateway::DomainGuardMode;

    /// Regression invariant: a real v1.1.0 `config.json` without ANY v1.2 fields MUST deserialize
    /// cleanly with all opt-in guards/sync/quotas/quiet-hours safely defaulted to OFF.
    #[test]
    fn v11_config_json_deserializes_with_safe_v12_defaults() {
        let v11_json = r#"{
            "version": 1,
            "language": "zh",
            "theme": "light",
            "guardEnabled": true,
            "guardIntervalSecs": 300,
            "sentinelIntervalSecs": 30,
            "minimizeToTray": true,
            "launchAtLogin": true,
            "startMinimized": false,
            "reprobeOnWake": true,
            "telemetryEnabled": true,
            "bypassHeavyDomains": true,
            "bypassDomains": ["cdn.example.com"],
            "upstream": { "autoDetect": true, "alertOnRegionChange": true },
            "alerts": { "enabled": true, "channel": "feishu", "webhookUrl": "https://open.feishu.cn/hook/abc" },
            "lines": [{
                "id": "line_legacy",
                "name": "US Claude",
                "regionTag": "US",
                "localPort": 18101,
                "enabled": true,
                "chainMode": "upstreamChain",
                "exit": { "protocol": "socks5", "host": "203.0.113.10", "port": 1080 },
                "lanShare": false,
                "manualPaused": false,
                "protectionMode": "exactIpLock",
                "dailyTrafficLimitMb": 500,
                "pauseOnTrafficLimit": true,
                "note": "legacy"
            }],
            "workspaces": [],
            "pacRules": [],
            "appRoutes": [],
            "localApiPort": 18199,
            "apiToken": "ast_legacy_token"
        }"#;

        let cfg: StudioConfig = serde_json::from_str(v11_json).expect("v1.1 config must deserialize");
        assert!(!cfg.domain_guard_enabled, "Domain Guard master switch must default OFF");
        assert!(cfg.rule_suggestions_enabled);
        assert!(!cfg.sync_dir.enabled, "Sync dir must default OFF");
        assert!(!cfg.alerts.quiet_hours_enabled);
        assert!(cfg.alerts.quiet_allow_lock_pause);
        assert!(!cfg.alerts.daily_digest_enabled);
        assert!(cfg.alerts.use_upstream_fallback);
        assert_eq!(cfg.alerts.quiet_start_hour, 23);
        assert_eq!(cfg.alerts.quiet_end_hour, 8);
        assert_eq!(cfg.alerts.daily_digest_hour, 9);

        let line = &cfg.lines[0];
        assert!(!line.standby);
        assert!(!line.quota_paused);
        assert!(line.tags.is_empty());
        assert_eq!(line.domain_guard.mode, DomainGuardMode::Off);
        assert!(!line.domain_guard.block_heavy_updates);
        assert!(line.billing_cycle_limit_gb.is_none());
        assert!(line.pause_on_cycle_limit);
    }
}
