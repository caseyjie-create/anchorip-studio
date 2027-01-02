use anchor_gateway::{
    ChainMode, DEFAULT_SMART_ROUTER_PORT, LineDomainGuard, ProxyEndpoint, SmartFallbackMode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum SshAuthMethod {
    #[default]
    Password,
    PrivateKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshJumpConfig {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_ssh_user")]
    pub username: String,
    #[serde(default)]
    pub auth_method: SshAuthMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Machine-local private key file path (excluded from cross-machine sync_dir).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_passphrase: Option<String>,
    #[serde(default = "default_true")]
    pub via_local_proxy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_host_fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartRouterSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_smart_router_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub fallback_mode: SmartFallbackMode,
    #[serde(default)]
    pub allow_wsl_docker_bridge: bool,
    #[serde(default)]
    pub lan_share: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_password: Option<String>,
    #[serde(default = "default_true")]
    pub bypass_domestic_direct: bool,
    #[serde(default = "default_true")]
    pub tun_bypass_direct: bool,
    #[serde(default)]
    pub direct_domains: Vec<String>,
}

impl Default for SmartRouterSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_port: DEFAULT_SMART_ROUTER_PORT,
            fallback_mode: SmartFallbackMode::UpstreamOrDirect,
            allow_wsl_docker_bridge: false,
            lan_share: false,
            lan_username: None,
            lan_password: None,
            bypass_domestic_direct: true,
            tun_bypass_direct: true,
            direct_domains: Vec::new(),
        }
    }
}

fn default_ssh_port() -> u16 {
    22
}

fn default_ssh_user() -> String {
    "root".to_owned()
}

fn default_smart_router_port() -> u16 {
    DEFAULT_SMART_ROUTER_PORT
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ProtectionMode {
    #[default]
    AlertOnly,
    RegionLock,
    ExactIpLock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StickySessionConfig {
    #[serde(default)]
    pub enabled: bool,
    pub template_username: String,
    #[serde(default = "default_sticky_ttl_mins")]
    pub ttl_mins: u32,
    #[serde(default = "default_sticky_min_grade")]
    pub target_min_grade: String,
    #[serde(default = "default_sticky_max_attempts")]
    pub max_roll_attempts: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
}

fn default_sticky_ttl_mins() -> u32 {
    30
}

fn default_sticky_min_grade() -> String {
    "A".to_owned()
}

fn default_sticky_max_attempts() -> u8 {
    6
}

fn default_failover_threshold() -> u8 {
    3
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemotePanelSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_remote_panel_port")]
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_secret: Option<String>,
}

impl Default for RemotePanelSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_port: default_remote_panel_port(),
            signing_secret: None,
        }
    }
}

fn default_remote_panel_port() -> u16 {
    18198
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_jump: Option<SshJumpConfig>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky_session: Option<StickySessionConfig>,
    #[serde(default)]
    pub auto_failover_standby: bool,
    #[serde(default = "default_failover_threshold")]
    pub failover_consecutive_threshold: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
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
    CloakBrowser,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpControlSettings {
    /// Security invariant: defaults OFF so existing read-only MCP contract never silently unlocks writes.
    #[serde(default)]
    pub allow_browser_orchestration: bool,
    #[serde(default)]
    pub allowed_workspace_ids: Vec<String>,
    #[serde(default = "default_agent_budget_mb")]
    pub default_budget_mb: u64,
    #[serde(default = "default_agent_ttl_mins")]
    pub default_ttl_mins: u64,
    #[serde(default = "default_true")]
    pub require_preflight_pass: bool,
}

impl Default for McpControlSettings {
    fn default() -> Self {
        Self {
            allow_browser_orchestration: false,
            allowed_workspace_ids: Vec::new(),
            default_budget_mb: default_agent_budget_mb(),
            default_ttl_mins: default_agent_ttl_mins(),
            require_preflight_pass: true,
        }
    }
}

fn default_agent_budget_mb() -> u64 {
    100
}

fn default_agent_ttl_mins() -> u64 {
    60
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SceneRoutine {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub workspace_ids: Vec<String>,
    #[serde(default = "default_scene_stagger")]
    pub stagger_secs: u64,
    #[serde(default = "default_true")]
    pub preflight_all_lines: bool,
    #[serde(default = "default_scene_close_action")]
    pub close_action: String, // "pause_non_bg" | "keep_lines"
}

fn default_scene_stagger() -> u64 {
    2
}

fn default_scene_close_action() -> String {
    "pause_non_bg".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub disable_quic: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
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
    /// Opt-in OS launch-at-login (defaults to OFF on fresh installs so unsigned first launch never
    /// writes `HKCU\...\Run` before user consent, preventing domestic AV false positives).
    #[serde(default)]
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
    #[serde(default)]
    pub smart_router: SmartRouterSettings,
    #[serde(default)]
    pub mcp_control: McpControlSettings,
    #[serde(default)]
    pub scenes: Vec<SceneRoutine>,
    #[serde(default)]
    pub remote_panel: RemotePanelSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panic_hotkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roi_baseline_at: Option<DateTime<Utc>>,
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
    /// Machine-local path overrides for built-in AI client presets (excluded from cross-machine sync_dir).
    #[serde(default)]
    pub ai_client_paths: std::collections::BTreeMap<String, String>,
    /// Machine-local user-added custom AI desktop apps & CLI coding agents (excluded from cross-machine sync_dir).
    #[serde(default)]
    pub custom_ai_clients: Vec<CustomAiClientConfig>,
    /// Persisted browser extension pairing marker so restarts retain "already installed" UX state.
    #[serde(default)]
    pub extension_ever_connected: bool,
    #[serde(default)]
    pub paired_extension_browsers: Vec<String>,
    #[serde(default = "default_local_api_port")]
    pub local_api_port: u16,
    // A missing field must follow the same persisted migration as an empty token.
    #[serde(default)]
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
            launch_at_login: false,
            start_minimized: false,
            reprobe_on_wake: true,
            telemetry_enabled: true,
            bypass_heavy_domains: true,
            bypass_domains: Vec::new(),
            domain_guard_enabled: false,
            rule_suggestions_enabled: true,
            sync_dir: SyncDirSettings::default(),
            smart_router: SmartRouterSettings::default(),
            mcp_control: McpControlSettings::default(),
            scenes: Vec::new(),
            remote_panel: RemotePanelSettings::default(),
            panic_hotkey: None,
            roi_baseline_at: None,
            proxycheck_api_key: None,
            ipqs_api_key: None,
            upstream: UpstreamSettings::default(),
            alerts: AlertSettings::default(),
            lines: Vec::new(),
            workspaces: Vec::new(),
            pac_rules: Vec::new(),
            app_routes: Vec::new(),
            ai_client_paths: std::collections::BTreeMap::new(),
            custom_ai_clients: Vec::new(),
            extension_ever_connected: false,
            paired_extension_browsers: Vec::new(),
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
    #[serde(default)]
    pub direct_online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_source: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock_tier: Option<String>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum AiClientCategory {
    #[default]
    Ide,
    DesktopApp,
    FinanceApp,
    CliAgent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum AiLaunchStrategy {
    ElectronChromium,
    #[default]
    NativeEnvOnly,
    TauriWebview,
    JvmIde,
    TerminalCli,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum IdeProxyConfigKind {
    #[default]
    None,
    VscodeSettingsJson { folder: String },
    ZedSettingsJson,
    CustomJsonKey { settings_path: String, json_key: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomAiClientConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub category: AiClientCategory,
    pub executable_path: String,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub launch_strategy: AiLaunchStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub associated_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub single_instance_check: bool,
    #[serde(default)]
    pub ide_proxy_kind: IdeProxyConfigKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectedExecutableInfo {
    pub input_path: String,
    pub resolved_executable: String,
    pub display_name: String,
    pub process_names: Vec<String>,
    pub detected_strategy: AiLaunchStrategy,
    pub exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningProcessCandidate {
    pub pid: u32,
    pub process_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAiApp {
    pub app_id: String,
    pub name: String,
    pub executable: String,
    pub display_path: String,
    pub supports_ide_settings: bool,
    pub ide_proxy_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ide_proxy_value: Option<String>,
    #[serde(default)]
    pub category: AiClientCategory,
    #[serde(default)]
    pub launch_strategy: AiLaunchStrategy,
    #[serde(default = "default_true")]
    pub detected: bool,
    #[serde(default)]
    pub is_custom: bool,
    #[serde(default)]
    pub is_path_overridden: bool,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub associated_domains: Vec<String>,
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_hint: Option<String>,
}

/// Summary of local browser extension presence (intentionally omits timestamps for zero delta churn).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionStatusSummary {
    pub ever_connected: bool,
    pub online: bool,
    #[serde(default)]
    pub connected_browsers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingExtensionPairingPrompt {
    pub request_id: String,
    pub browser: String,
    pub confirm_code: String,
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
        assert!(!cfg.smart_router.enabled, "Smart Router must default OFF on upgrade");
        assert_eq!(cfg.smart_router.listen_port, DEFAULT_SMART_ROUTER_PORT);
        assert!(!cfg.smart_router.allow_wsl_docker_bridge);
        assert!(!cfg.mcp_control.allow_browser_orchestration);
        assert!(cfg.scenes.is_empty());
        assert!(line.ssh_jump.is_none());
        assert!(line.sticky_session.is_none());
        assert!(!line.auto_failover_standby, "Auto standby failover MUST default OFF");
        assert_eq!(line.failover_consecutive_threshold, 3);
        assert!(line.created_at.is_none());
        assert!(!cfg.remote_panel.enabled, "Remote LAN panel MUST default OFF");
        assert_eq!(cfg.remote_panel.listen_port, 18198);
        assert!(cfg.panic_hotkey.is_none());
        assert!(line.billing_cycle_limit_gb.is_none());
        assert!(line.pause_on_cycle_limit);
        // Existing v1.1–v1.3.1 users who had `"launchAtLogin": true` keep it enabled on upgrade,
        // while fresh installs default to `false` to avoid unsigned first-boot registry writes.
        assert!(cfg.launch_at_login);
        assert!(!StudioConfig::default().launch_at_login);
    }
}
