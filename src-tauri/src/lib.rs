mod agent_lease;
mod alerts;
mod antidetect;
mod app_router;
mod asn_radar;
mod auto_failover;
mod autostart;
mod backup;
mod batch_verify;
mod cookie_bridge;
mod dashboard_delta;
mod extension_pairing;
mod health;
mod hotkey;
mod launcher;
mod leak_doctor;
mod line_benchmark;
mod local_api;
mod mcp_installer;
mod model;
mod probe;
mod probe_scheduler;
mod project;
mod providers;
mod remote_panel;
mod roi_audit;
mod secrets;
mod site_probe;
mod snapshots;
mod ssh_jump;
mod sticky;
mod storage;
mod sync_dir;
mod telemetry;
mod traffic_ledger;
mod tray;
mod tray_idle;
#[cfg(windows)]
mod tray_memory;
mod upstream;
mod vps_deploy;

use anchor_gateway::{
    AuditTarget, ChainMode, ConnectionRecord, DomainGuardMode, DomainGuardPolicies, GatewayManager,
    DynamicAppRadarSpec, LineGateState, LineRuntimeSnapshot, LineSpec, ProcessBypassAudit,
    ProxyEndpoint, RunningAppRadarItem, SMART_DIRECT_DOMESTIC_LINE_ID, SMART_FALLBACK_LINE_ID,
    audit_processes_for_bypasses, is_pid_alive, list_running_processes_basic,
    scan_running_apps_extended,
};
use app_router::AppRouterStatus;
use chrono::{DateTime, Local, NaiveDate, Utc};
use health::{HealthSample, HealthStore, LineHealthSummary};
use model::{
    AiLaunchStrategy, AlertSettings, AppRouteBinding, CustomAiClientConfig, ExtensionStatusSummary,
    FixedLineConfig, GuardEvent, InspectedExecutableInfo, InstalledAiApp, InstalledBrowser,
    PacRule, PendingExtensionPairingPrompt, PreverifiedBatchImportItem, ProbeReport,
    ProtectionMode, RunningProcessCandidate, RuntimePaths, SiteCheckResult, StudioConfig,
    UpstreamHealth, UpstreamSettings, WorkspaceConfig, WorkspaceRuntimeInfo,
};
use parking_lot::RwLock;
use providers::ProviderCatalog;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager, State, WindowEvent};
use uuid::Uuid;

const GUARD_TICK_SECS: u64 = 5;
const WAKE_JUMP_THRESHOLD_SECS: i64 = 25;
const UPSTREAM_ALERT_COOLDOWN_SECS: i64 = 1800;
const BROWSER_CACHE_TTL: Duration = Duration::from_secs(60);
const LAN_IP_CACHE_TTL: Duration = Duration::from_secs(30);
const PROFILE_SIZE_CACHE_TTL: Duration = Duration::from_secs(60);
const BYPASS_AUDIT_CACHE_TTL: Duration = Duration::from_secs(4);
const RUNNING_APP_RADAR_CACHE_TTL: Duration = Duration::from_secs(6);
const AI_APPS_CACHE_TTL: Duration = Duration::from_secs(60);
const ACTIVE_USAGE_FLUSH_SECS: u64 = 60;
const UPSTREAM_OFFLINE_RETRY_SECS: u64 = 20;

type ProfileFootprintEntry = (Instant, bool, u64, Option<String>);
type TrackedWorkspaceEntry = (u32, String, String, String, u16, Option<u16>, DateTime<Utc>);

pub(crate) struct AppState {
    tray_session: tray_idle::TraySession,
    dashboard_delta: dashboard_delta::DashboardCache,
    pub(crate) app_handle: RwLock<Option<tauri::AppHandle>>,
    pub(crate) config: RwLock<StudioConfig>,
    pub(crate) gateway: Arc<GatewayManager>,
    pub(crate) ssh_jump: Arc<ssh_jump::SshJumpSupervisor>,
    pub(crate) agent_leases: Arc<agent_lease::AgentLeaseManager>,
    pub(crate) sticky_rolls: Arc<sticky::StickyRollCoordinator>,
    pub(crate) auto_failover: Arc<auto_failover::AutoFailoverCoordinator>,
    pub(crate) asn_radar: Arc<asn_radar::AsnRadarCache>,
    pub(crate) remote_panel: Arc<remote_panel::RemotePanelManager>,
    pub(crate) hotkey: Arc<hotkey::GlobalHotkeyManager>,
    pub(crate) lease_alloc_lock: tokio::sync::Mutex<()>,
    pub(crate) wake_grace_until: RwLock<Option<DateTime<Utc>>>,
    pub(crate) workspace_fs_locks: RwLock<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    pub(crate) temp_routes: RwLock<Vec<anchor_gateway::SmartRouteRule>>,
    pub(crate) upstream_health: RwLock<Option<UpstreamHealth>>,
    pub(crate) probes: RwLock<HashMap<String, ProbeReport>>,
    pub(crate) site_probes: RwLock<HashMap<String, Vec<SiteCheckResult>>>,
    pub(crate) health: RwLock<HealthStore>,
    pub(crate) events: RwLock<Vec<GuardEvent>>,
    pub(crate) quitting: AtomicBool,
    verification_epoch: AtomicU64,
    pub(crate) last_upstream_down_alert: RwLock<Option<DateTime<Utc>>>,
    pub(crate) expiry_alerts_sent: RwLock<HashMap<String, String>>,
    pub(crate) cached_runtime_paths: RuntimePaths,
    pub(crate) cached_app_router: RwLock<Option<AppRouterStatus>>,
    pub(crate) cached_browsers: RwLock<Option<(Instant, Vec<InstalledBrowser>)>>,
    pub(crate) cached_lan_ip: RwLock<Option<(Instant, Option<String>)>>,
    pub(crate) cached_profile_footprints: RwLock<HashMap<String, ProfileFootprintEntry>>,
    pub(crate) tracked_workspaces: RwLock<HashMap<String, TrackedWorkspaceEntry>>,
    pub(crate) cached_bypass_audits: RwLock<Option<(Instant, Vec<ProcessBypassAudit>)>>,
    pub(crate) cached_running_app_radar: RwLock<Option<(Instant, Vec<RunningAppRadarItem>)>>,
    pub(crate) cached_ai_apps: RwLock<Option<(Instant, Vec<InstalledAiApp>)>>,
    pub(crate) extension_pairing: Arc<extension_pairing::ExtensionPairingState>,
    pub(crate) catalog: RwLock<providers::CatalogRuntimeState>,
    pub(crate) catalog_refresh_lock: tokio::sync::Mutex<()>,
    pub(crate) telemetry: RwLock<telemetry::TelemetryStore>,
    pub(crate) traffic_ledger: RwLock<traffic_ledger::TrafficLedgerState>,
    pub(crate) telemetry_flushing: AtomicBool,
    pub(crate) telemetry_retry_pending: AtomicBool,
    pub(crate) last_telemetry_attempt: RwLock<Option<Instant>>,
    pub(crate) digest_sending: AtomicBool,
    pub(crate) last_digest_attempt: RwLock<Option<Instant>>,
    pub(crate) sync_push_lock: parking_lot::Mutex<()>,
    pub(crate) update_installing: AtomicBool,
    pub(crate) vps_deploying: AtomicBool,
    pub(crate) last_tray_fingerprint: AtomicU64,
}

fn reserved_local_ports(cfg: &StudioConfig) -> Vec<u16> {
    let mut ports = Vec::with_capacity(cfg.lines.len() + 4);
    if cfg.local_api_port > 0 {
        ports.push(cfg.local_api_port);
    }
    let sr_port = if cfg.smart_router.listen_port == 0 {
        anchor_gateway::DEFAULT_SMART_ROUTER_PORT
    } else {
        cfg.smart_router.listen_port
    };
    ports.push(sr_port);
    let panel_port = if cfg.remote_panel.listen_port > 0 {
        cfg.remote_panel.listen_port
    } else {
        18198
    };
    ports.push(panel_port); // Reserved for opt-in LAN remote panel
    for l in &cfg.lines {
        if !l.standby && l.local_port > 0 {
            ports.push(l.local_port);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn build_domain_guard_policies(cfg: &StudioConfig) -> DomainGuardPolicies {
    let mut lines = HashMap::new();
    for line in &cfg.lines {
        if line.domain_guard.has_effective_rules() {
            lines.insert(line.id.clone(), line.domain_guard.clone());
        }
    }
    DomainGuardPolicies {
        global_enabled: cfg.domain_guard_enabled,
        lines,
    }
}

pub(crate) fn has_unconfirmed_drift_lock(
    line: &FixedLineConfig,
    last_probe: Option<&ProbeReport>,
) -> Option<String> {
    let probe = last_probe?;
    match line.protection_mode {
        ProtectionMode::ExactIpLock => {
            let locked_opt = line.locked_ip.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let witness_mismatch = locked_opt.is_some_and(|locked| {
                probe
                    .witness_ips
                    .iter()
                    .any(|w| !locked.eq_ignore_ascii_case(w.trim()))
            });
            let drifted = probe.lock_triggered
                || probe.rotation_detected
                || witness_mismatch
                || match (
                    locked_opt,
                    probe.exit_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                ) {
                    (Some(locked), Some(actual)) => !locked.eq_ignore_ascii_case(actual),
                    _ => false,
                };
            drifted.then(|| {
                probe.lock_message.clone().unwrap_or_else(|| {
                    "上次运行已触发精确 IP 防漂移断网保护，请复测确认后恢复".to_owned()
                })
            })
        }
        ProtectionMode::RegionLock => {
            let drifted = probe.lock_triggered
                || match (
                    line.locked_country_code
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    probe
                        .country_code
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) {
                    (Some(locked), Some(actual)) => !locked.eq_ignore_ascii_case(actual),
                    _ => false,
                };
            drifted.then(|| {
                probe.lock_message.clone().unwrap_or_else(|| {
                    "上次运行已触发地区锁定断网保护，请复测确认后恢复".to_owned()
                })
            })
        }
        ProtectionMode::AlertOnly => None,
    }
}

fn same_line_route(a: &FixedLineConfig, b: &FixedLineConfig) -> bool {
    a.id == b.id
        && a.exit == b.exit
        && a.jump == b.jump
        && a.ssh_jump == b.ssh_jump
        && a.chain_mode == b.chain_mode
        && a.local_port == b.local_port
        && a.standby == b.standby
        && a.enabled == b.enabled
}

fn same_probe_target(a: &FixedLineConfig, b: &FixedLineConfig) -> bool {
    same_line_route(a, b)
        && a.protection_mode == b.protection_mode
        && a.locked_ip == b.locked_ip
        && a.locked_country_code == b.locked_country_code
}

fn fresh_verified_probe(line: &FixedLineConfig, report: &ProbeReport) -> bool {
    let age = Utc::now() - report.sentinel_checked_at.unwrap_or(report.probed_at);
    report.ok
        && (0..300).contains(&age.num_seconds())
        && probe::can_release_verifying_gate(
            line,
            report.exit_ip.as_deref(),
            report.country_code.as_deref(),
            report.rotation_detected,
            report.lock_triggered,
            false,
        )
}

pub(crate) fn unpause_line_respecting_lock(
    state: &Arc<AppState>,
    line: &FixedLineConfig,
    verify_msg: &str,
) {
    let needs_preflight = matches!(
        line.protection_mode,
        ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
    ) && {
        let probes = state.probes.read();
        probes.get(&line.id).is_none_or(|p| !fresh_verified_probe(line, p))
    };
    if needs_preflight {
        state
            .gateway
            .transition_manual_pause_to_verifying(&line.id, verify_msg.to_owned());
        let bg = Arc::clone(state);
        let lid = line.id.clone();
        tauri::async_runtime::spawn(async move {
            let _ = probe_single_line_internal(&bg, &lid).await;
        });
    } else if state.listener_matches(line) {
        state.gateway.resume_line(&line.id);
    }
}

fn should_restore_lock_pause(
    line: &FixedLineConfig,
    last_probe: Option<&ProbeReport>,
) -> Option<(LineGateState, String)> {
    if line.standby {
        return None;
    }
    // Drift-lock Kill-Switch strictly outranks manual/quota pause so resuming manual pause can never bypass drift protection.
    if let Some(reason) = has_unconfirmed_drift_lock(line, last_probe) {
        return Some((LineGateState::PausedByLock, reason));
    }
    if line.manual_paused {
        return Some((
            LineGateState::PausedManual,
            "已手动暂停该专线转发".to_owned(),
        ));
    }
    if line.quota_paused {
        return Some((
            LineGateState::PausedManual,
            "流量已达配额上限，已自动暂停该专线转发".to_owned(),
        ));
    }
    None
}

impl AppState {
    fn new() -> anyhow::Result<Self> {
        let mut config = storage::load_config()?;
        if config.roi_baseline_at.is_none() {
            config.roi_baseline_at = Some(Utc::now());
            let _ = storage::save_config(&config);
        }
        let mut initial_telemetry = telemetry::load_telemetry_store();
        // The usage ledger can reach disk before the corresponding config flag.
        // Never clear a persisted pause based on a missing or unreadable ledger.
        let now = Utc::now();
        for line in &mut config.lines {
            if !line.standby && active_quota_pause_violation(line, &initial_telemetry, now).is_some() {
                line.quota_paused = true;
            }
        }
        let probes = storage::load_probes();
        let health = health::load_health_store();
        let events = storage::load_events();
        let gateway = Arc::new(GatewayManager::new());
        let ssh_jump = Arc::new(ssh_jump::SshJumpSupervisor::new());
        let reserved = reserved_local_ports(&config);
        let (_, effective_up) =
            upstream::resolve_effective_upstream_with_exclusions(&config.upstream, &reserved);
        gateway.set_upstream(effective_up.clone());
        ssh_jump.set_upstream(effective_up);
        gateway.set_domain_guard(build_domain_guard_policies(&config));

        // Pre-seed persisted pause states & zero-vacuum Verifying preflight gates BEFORE any TCP listener binds
        // so drifted, paused, or cold-boot locked lines never leak stale traffic from microsecond zero.
        for line in &config.lines {
            if line.standby {
                continue;
            }
            if let Some((gate_state, reason)) =
                should_restore_lock_pause(line, probes.get(&line.id))
            {
                gateway.pause_line(&line.id, gate_state, reason);
            } else if line.enabled
                && matches!(
                    line.protection_mode,
                    ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
                )
            {
                gateway.begin_verifying_line(
                    &line.id,
                    "启动复核中：正在实测固定出口与锁定基准一致…".to_owned(),
                );
            }
        }

        let initial_app_router =
            app_router::sync_app_router_config(&config.app_routes, &config.lines).ok();

        // Reset in-process gateway byte cursors to 0 on fresh process boot while keeping
        // today's accumulated daily bytes intact, so early bursts after restart are never undercounted.
        let mut reset_dirty = false;
        for entry in initial_telemetry.daily_traffic_by_line.values_mut() {
            if entry.last_gateway_bytes != 0 {
                entry.last_gateway_bytes = 0;
                reset_dirty = true;
            }
        }
        if reset_dirty {
            telemetry::save_telemetry_store(&initial_telemetry);
        }

        let extension_pairing = Arc::new(extension_pairing::ExtensionPairingState::new());
        extension_pairing.seed_ever_connected(config.extension_ever_connected);

        Ok(Self {
            tray_session: Default::default(),
            dashboard_delta: Default::default(),
            app_handle: RwLock::new(None),
            config: RwLock::new(config),
            gateway,
            ssh_jump,
            agent_leases: Arc::new(agent_lease::AgentLeaseManager::new()),
            sticky_rolls: Arc::new(sticky::StickyRollCoordinator::new()),
            auto_failover: Arc::new(auto_failover::AutoFailoverCoordinator::new()),
            asn_radar: Arc::new(asn_radar::AsnRadarCache::new()),
            remote_panel: Arc::new(remote_panel::RemotePanelManager::new()),
            hotkey: Arc::new(hotkey::GlobalHotkeyManager::new()),
            lease_alloc_lock: tokio::sync::Mutex::new(()),
            wake_grace_until: RwLock::new(None),
            workspace_fs_locks: RwLock::new(HashMap::new()),
            temp_routes: RwLock::new(Vec::new()),
            upstream_health: RwLock::new(None),
            probes: RwLock::new(probes),
            site_probes: RwLock::new(HashMap::new()),
            health: RwLock::new(health),
            events: RwLock::new(events),
            quitting: AtomicBool::new(false),
            verification_epoch: AtomicU64::new(0),
            last_upstream_down_alert: RwLock::new(None),
            expiry_alerts_sent: RwLock::new(HashMap::new()),
            cached_runtime_paths: resolve_runtime_paths(),
            cached_app_router: RwLock::new(initial_app_router),
            cached_browsers: RwLock::new(None),
            cached_lan_ip: RwLock::new(None),
            cached_profile_footprints: RwLock::new(HashMap::new()),
            tracked_workspaces: RwLock::new(HashMap::new()),
            cached_bypass_audits: RwLock::new(None),
            cached_running_app_radar: RwLock::new(None),
            cached_ai_apps: RwLock::new(None),
            extension_pairing,
            catalog: RwLock::new(providers::load_initial_state()),
            catalog_refresh_lock: tokio::sync::Mutex::new(()),
            telemetry: RwLock::new(initial_telemetry),
            traffic_ledger: RwLock::new(traffic_ledger::TrafficLedgerState::load()),
            telemetry_flushing: AtomicBool::new(false),
            telemetry_retry_pending: AtomicBool::new(false),
            last_telemetry_attempt: RwLock::new(None),
            digest_sending: AtomicBool::new(false),
            last_digest_attempt: RwLock::new(None),
            sync_push_lock: parking_lot::Mutex::new(()),
            update_installing: AtomicBool::new(false),
            vps_deploying: AtomicBool::new(false),
            last_tray_fingerprint: AtomicU64::new(0),
        })
    }

    pub(crate) fn sync_domain_guard_to_gateway(&self, cfg: &StudioConfig) {
        self.gateway
            .set_domain_guard(build_domain_guard_policies(cfg));
    }

    pub(crate) fn harvest_traffic_ledger(&self) {
        let all = self
            .gateway
            .recent_connections(anchor_gateway::manager::MAX_RECENT_CONNECTIONS);
        self.traffic_ledger.write().harvest(&all);
    }

    pub(crate) fn harvest_and_flush_traffic_ledger(&self) {
        probe_scheduler::flush_on_exit(self);
        let all = self
            .gateway
            .recent_connections(anchor_gateway::manager::MAX_RECENT_CONNECTIONS);
        let mut ledger = self.traffic_ledger.write();
        ledger.harvest(&all);
        ledger.flush_if_dirty();
    }

    pub(crate) fn focus_main_window(&self) {
        if let Some(app) = self.app_handle.read().clone() {
            tray_idle::show(&app);
        }
    }

    pub(crate) fn persist_extension_connected(&self, browser_label: Option<&str>) {
        let mut guard = self.config.write();
        let mut dirty = false;
        if !guard.extension_ever_connected {
            guard.extension_ever_connected = true;
            dirty = true;
        }
        if let Some(label) = browser_label.map(str::trim).filter(|s| !s.is_empty())
            && !guard.paired_extension_browsers.iter().any(|b| b.eq_ignore_ascii_case(label))
        {
            guard.paired_extension_browsers.push(label.to_owned());
            dirty = true;
        }
        if dirty {
            let _ = storage::save_config(&guard);
        }
    }

    fn refresh_app_router_cache(&self, cfg: &StudioConfig) -> Option<AppRouterStatus> {
        let status = app_router::sync_app_router_config(&cfg.app_routes, &cfg.lines).ok();
        *self.cached_app_router.write() = status.clone();
        status
    }

    fn record_probe_health(&self, report: &ProbeReport) {
        let mut guard = self.health.write();
        health::record_sample(
            &mut guard,
            &report.line_id,
            HealthSample {
                ts: report.probed_at,
                ok: report.ok,
                latency_ms: report.latency_ms,
                exit_ip: report.exit_ip.clone(),
                drifted: report.lock_triggered || report.lock_message.is_some(),
            },
        );
        let _ = health::save_health_store(&guard);
    }

    fn maybe_dispatch_alert(&self, ev: &GuardEvent) {
        let alerts_cfg = self.config.read().alerts.clone();
        if !alerts_cfg.enabled {
            return;
        }
        let should_send = match ev.kind.as_str() {
            "lock_paused" => alerts_cfg.on_lock_pause,
            "traffic_budget_exceeded"
            | "traffic_budget_warn"
            | "agent_handoff"
            | "agent_budget_exceeded"
            | "auto_failover_promoted" => true,
            "upstream_down" => alerts_cfg.on_upstream_down,
            "upstream_drift" => alerts_cfg.on_upstream_drift,
            "line_expiry" => alerts_cfg.on_expiry_soon,
            _ => false,
        };
        if !should_send {
            return;
        }
        if alerts::should_suppress_for_quiet_hours(
            &alerts_cfg,
            &ev.kind,
            alerts::current_local_hour(),
        ) {
            return;
        }
        let upstream_fallbacks = alerts::collect_upstream_fallbacks(&self.gateway.upstream());
        let title = format!("{} ({})", ev.line_name, ev.kind);
        let msg = ev.message.clone();
        let sev = ev.severity.clone();
        tokio::spawn(async move {
            let _ = alerts::send_alert(
                &alerts_cfg,
                &title,
                &msg,
                &sev,
                false,
                &upstream_fallbacks,
            )
            .await;
        });
    }

    pub(crate) fn workspace_fs_lock(&self, ws_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.workspace_fs_locks.write();
        Arc::clone(
            guard
                .entry(ws_id.to_owned())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    pub(crate) fn is_workspace_running(&self, ws_id: &str) -> bool {
        self.tracked_workspaces
            .read()
            .get(ws_id)
            .is_some_and(|(pid, ..)| is_pid_alive(*pid))
    }

    pub(crate) fn active_temp_routes(&self) -> Vec<anchor_gateway::SmartRouteRule> {
        let now = Utc::now();
        self.temp_routes
            .read()
            .iter()
            .filter(|r| r.expires_at.is_none_or(|exp| exp > now))
            .cloned()
            .collect()
    }

    pub(crate) fn prune_expired_temp_routes(&self) -> bool {
        let now = Utc::now();
        let mut guard = self.temp_routes.write();
        let before = guard.len();
        guard.retain(|r| r.expires_at.is_none_or(|exp| exp > now));
        guard.len() != before
    }

    pub(crate) fn resolve_effective_line(&self, line: &FixedLineConfig) -> FixedLineConfig {
        let mut out = line.clone();
        if out.chain_mode == ChainMode::JumpChain
            && let Some(ssh) = &out.ssh_jump
        {
            out.jump = self.ssh_jump.resolve_matching_jump_endpoint(&out.id, ssh);
        }
        out
    }

    /// Resolves `line` for isolated probing/benchmarking/promotion, spinning up a scoped temporary
    /// loopback SSH bridge whenever `line` is a Standby Pool or disabled SSH-Jump line that has no
    /// persistent bridge in `self.ssh_jump` yet.
    pub(crate) async fn resolve_effective_line_with_ephemeral_ssh(
        &self,
        line: &FixedLineConfig,
    ) -> Result<(FixedLineConfig, Option<ssh_jump::SshJumpSupervisor>), String> {
        let mut eff = self.resolve_effective_line(line);
        if eff.chain_mode == ChainMode::JumpChain
            && eff.jump.is_none()
            && let Some(ref ssh_cfg) = eff.ssh_jump
            && !ssh_cfg.host.trim().is_empty()
        {
            let (sup, ep) = ssh_jump::SshJumpSupervisor::start_ephemeral_single_bridge(
                ssh_cfg.clone(),
                self.gateway.upstream(),
            )
            .await
            .map_err(|e| format!("初始化临时 SSH 跳板桥接失败: {e}"))?;
            eff.jump = Some(ep);
            return Ok((eff, Some(sup)));
        }
        Ok((eff, None))
    }

    pub(crate) fn build_smart_router_policy(
        &self,
        cfg: &StudioConfig,
    ) -> anchor_gateway::SmartRouterPolicy {
        let now = Utc::now();
        let active_temp: Vec<anchor_gateway::SmartRouteRule> = self
            .temp_routes
            .read()
            .iter()
            .filter(|r| r.expires_at.is_none_or(|exp| exp > now))
            .cloned()
            .collect();
        let routes: Vec<anchor_gateway::SmartRouteRule> = cfg
            .pac_rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| anchor_gateway::SmartRouteRule {
                pattern: r.domain.clone(),
                line_id: r.line_id.clone(),
                is_temp_override: false,
                expires_at: None,
            })
            .collect();
        anchor_gateway::SmartRouterPolicy {
            enabled: cfg.smart_router.enabled,
            listen_port: if cfg.smart_router.listen_port == 0 {
                anchor_gateway::DEFAULT_SMART_ROUTER_PORT
            } else {
                cfg.smart_router.listen_port
            },
            fallback_mode: cfg.smart_router.fallback_mode,
            allow_wsl_docker_bridge: cfg.smart_router.allow_wsl_docker_bridge,
            lan_share: cfg.smart_router.lan_share,
            lan_username: cfg.smart_router.lan_username.clone(),
            lan_password: cfg.smart_router.lan_password.clone(),
            bypass_heavy_domains: cfg.bypass_heavy_domains,
            bypass_domains: cfg.bypass_domains.clone(),
            bypass_domestic_direct: cfg.smart_router.bypass_domestic_direct,
            direct_domains: cfg.smart_router.direct_domains.clone(),
            routes,
            temp_overrides: active_temp,
            reserved_local_ports: reserved_local_ports(cfg),
        }
    }

    pub(crate) fn sync_smart_router_rules_in_place(&self) {
        let cfg = self.config.read().clone();
        let policy = self.build_smart_router_policy(&cfg);
        self.gateway.update_smart_router_rules_in_place(
            policy.routes,
            policy.temp_overrides,
            policy.bypass_heavy_domains,
            policy.bypass_domains,
            policy.bypass_domestic_direct,
            policy.direct_domains,
            policy.reserved_local_ports,
        );
    }

    pub(crate) async fn sync_smart_router(&self) -> anyhow::Result<()> {
        let cfg = self.config.read().clone();
        let policy = self.build_smart_router_policy(&cfg);
        self.gateway.sync_smart_router(policy).await
    }

    pub(crate) async fn sync_gateway_and_bridges(&self) -> anyhow::Result<()> {
        let lines = self.config.read().lines.clone();
        self.ssh_jump.set_upstream(self.gateway.upstream());
        self.ssh_jump.sync_lines(&lines).await?;
        let sync_result = self.gateway.sync_lines(self.line_specs()).await;
        // A later sync can bind a previously occupied port. Check each listener even
        // when another port failed. Verified swaps have their own evidence check.
        {
            let live = self.config.read();
            for line in &live.lines {
                if line.protection_mode == ProtectionMode::AlertOnly
                    && !line.manual_paused
                    && !line.quota_paused
                    && self.gateway.gate_state_of(&line.id) == Some(LineGateState::Verifying)
                    && !self.probes.read().contains_key(&line.id)
                    && self.listener_matches(line)
                {
                    self.gateway.complete_verifying_line(&line.id);
                }
            }
        }
        sync_result?;
        if let Err(err) = self.sync_smart_router().await {
            self.push_event(GuardEvent {
                id: Uuid::new_v4().to_string(),
                ts: Utc::now(),
                line_id: None,
                line_name: "智能分流总口".to_owned(),
                kind: "smart_router_bind_failed".to_owned(),
                severity: "warn".to_owned(),
                message: err.to_string(),
                detail: None,
            });
        }
        Ok(())
    }

    fn line_spec(&self, line: &FixedLineConfig) -> LineSpec {
        let effective = self.resolve_effective_line(line);
        LineSpec {
            id: effective.id,
            name: effective.name,
            local_port: effective.local_port,
            enabled: effective.enabled,
            chain_mode: effective.chain_mode,
            jump: effective.jump,
            exit: effective.exit,
            lan_share: effective.lan_share,
            lan_username: effective.lan_username,
            lan_password: effective.lan_password,
        }
    }

    fn listener_matches(&self, line: &FixedLineConfig) -> bool {
        let spec = self.line_spec(line);
        line.enabled
            && !line.standby
            && !(line.chain_mode == ChainMode::JumpChain
                && line.ssh_jump.is_some()
                && spec.jump.is_none())
            && self.gateway.listener_matches(&spec)
    }

    fn line_specs(&self) -> Vec<LineSpec> {
        self.config
            .read()
            .lines
            .iter()
            .filter(|l| !l.standby && l.local_port > 0)
            .map(|l| self.line_spec(l))
            .collect()
    }

    fn push_event(&self, ev: GuardEvent) {
        if ev.kind == "lock_paused" {
            let mut tele = self.telemetry.write();
            tele.total_drift_blocks = tele.total_drift_blocks.saturating_add(1);
            telemetry::save_telemetry_store(&tele);
        }
        let mut guard = self.events.write();
        guard.insert(0, ev);
        guard.truncate(300);
        let _ = storage::save_events(&guard);
    }

    async fn enrich_probe_report(&self, report: &mut ProbeReport) {
        if !report.ok {
            return;
        }
        let (pc_key, iq_key) = {
            let cfg = self.config.read();
            (cfg.proxycheck_api_key.clone(), cfg.ipqs_api_key.clone())
        };
        probe::enrich_report_with_secondary_intel(report, pc_key.as_deref(), iq_key.as_deref())
            .await;
    }

    // Network work runs without locks. Only the current route may change its gate or cached proof.
    fn commit_probe(
        &self,
        source: &FixedLineConfig,
        report: &mut ProbeReport,
        epoch: u64,
    ) -> Result<(), String> {
        let mut cfg = self.config.write();
        if self.verification_epoch.load(Ordering::SeqCst) != epoch {
            return Err("网络环境或暂停状态已变化，请重新体检".into());
        }
        let line = cfg
            .lines
            .iter_mut()
            .find(|l| same_probe_target(l, source))
            .ok_or_else(|| "专线或锁定设置已变化，已丢弃旧体检结果".to_owned())?;
        let mut probes = self.probes.write();
        let previous = probes.get(&line.id);
        if let Some(newer) = previous.filter(|p| p.probed_at > report.probed_at) {
            if !report.lock_triggered {
                return Err("已收到更新的体检结果".to_owned());
            }
            // A late drift is still evidence, but it must not roll back newer health data.
            let reason = report.lock_message.take();
            report.clone_from(newer);
            report.lock_triggered = true;
            report.lock_message = reason;
        }
        let gate = self.gateway.gate_state_of(&line.id);
        if gate == Some(LineGateState::PausedByLock) || report.lock_triggered {
            // A failed recheck must not erase a latched drift lock from the restart snapshot.
            report.lock_triggered = true;
            let reason = report.lock_message.get_or_insert_with(|| {
                previous
                    .and_then(|p| p.lock_message.clone())
                    .unwrap_or_else(|| "专线已熔断，请复测并人工确认恢复".to_owned())
            });
            if gate != Some(LineGateState::PausedByLock) {
                self.gateway
                    .pause_line(&line.id, LineGateState::PausedByLock, reason.clone());
            }
        }
        let region_unverified = report.ok
            && line.protection_mode == ProtectionMode::RegionLock
            && report
                .country_code
                .as_deref()
                .is_none_or(|cc| cc.trim().is_empty())
            && previous.is_none_or(|p| !p.ok || p.exit_ip != report.exit_ip);
        let release = report.ok
            && self.listener_matches(line)
            && !line.manual_paused
            && !line.quota_paused
            && probe::can_release_verifying_gate(
                line,
                report.exit_ip.as_deref(),
                report.country_code.as_deref(),
                report.rotation_detected,
                report.lock_triggered,
                report.dual_source_match,
            );
        let old_ip = line.locked_ip.clone();
        let old_country = line.locked_country_code.clone();
        let locked = apply_auto_lock_baseline(line, report);
        if locked.is_some()
            && let Err(e) = storage::save_config(&cfg)
        {
            let line = cfg.lines.iter_mut().find(|l| l.id == source.id).unwrap();
            line.locked_ip = old_ip;
            line.locked_country_code = old_country;
            return Err(format!("无法保存锁定基准：{e}"));
        }
        probes.insert(source.id.clone(), report.clone());
        if report.lock_triggered {
            storage::save_probes(&probes).map_err(|e| e.to_string())?;
        } else if region_unverified {
            self.gateway
                .begin_verifying_line(&source.id, "出口已变，正在重新核验地区".into());
        } else if release {
            self.gateway.complete_verifying_line(&source.id);
        } else if gate == Some(LineGateState::Verifying) {
            self.gateway
                .begin_verifying_line(&source.id, "出口证据不足，保持拦截等待复测".into());
        }
        drop(probes);
        drop(cfg);
        if let Some(message) = locked {
            self.push_event(GuardEvent {
                id: Uuid::new_v4().to_string(),
                ts: Utc::now(),
                line_id: Some(source.id.clone()),
                line_name: source.name.clone(),
                kind: "baseline_locked".to_owned(),
                severity: "ok".to_owned(),
                message,
                detail: report.exit_ip.clone(),
            });
        }
        Ok(())
    }

    async fn finish_probe(&self, report: &mut ProbeReport) -> bool {
        self.enrich_probe_report(report).await;
        let mut probes = self.probes.write();
        if let Some(current) = probes.get_mut(&report.line_id)
            && current.probed_at == report.probed_at
            && current.ok == report.ok
            && current.exit_ip == report.exit_ip
        {
            current.fraud_score = report.fraud_score;
            current
                .secondary_intel_source
                .clone_from(&report.secondary_intel_source);
            report.clone_from(current);
            return true;
        }
        false
    }
}

fn can_initialize_baseline(report: &ProbeReport) -> bool {
    report.ok
        && report.dual_source_match
        && !report.rotation_detected
        && !report.lock_triggered
        && report
            .exit_ip
            .as_deref()
            .is_some_and(|ip| !ip.trim().is_empty())
}

pub(crate) fn apply_auto_lock_baseline(
    line: &mut FixedLineConfig,
    report: &ProbeReport,
) -> Option<String> {
    if !can_initialize_baseline(report) {
        return None;
    }
    match line.protection_mode {
        ProtectionMode::ExactIpLock => {
            if line.locked_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none()
                && let Some(ip) = report.exit_ip.as_deref().filter(|s| !s.is_empty())
            {
                line.locked_ip = Some(ip.to_owned());
                if line.locked_country_code.is_none() && report.country_code.is_some() {
                    line.locked_country_code = report.country_code.clone();
                }
                return Some(format!(
                    "首次体检通过，已自动锁定当前固定出口 {}（后续若发生 IP 变动将自动断网保护）",
                    ip
                ));
            }
            None
        }
        ProtectionMode::RegionLock => {
            if line
                .locked_country_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
                && let Some(cc) = report.country_code.as_deref().filter(|s| !s.is_empty())
            {
                line.locked_country_code = Some(cc.to_owned());
                if line.locked_ip.is_none() && report.exit_ip.is_some() {
                    line.locked_ip = report.exit_ip.clone();
                }
                return Some(format!(
                    "首次体检通过，已自动锁定归属地区 {}（后续若跨区跳变将自动断网保护）",
                    cc
                ));
            }
            None
        }
        ProtectionMode::AlertOnly => None,
    }
}

/// Detects OS sleep/hibernate wake-up by checking whether wall-clock time jumped significantly
/// ahead of either the expected short tick duration or the monotonic clock elapsed time.
pub(crate) fn detect_wake_jump(
    wall_elapsed_secs: i64,
    mono_elapsed_secs: u64,
    expected_tick_secs: i64,
    threshold_secs: i64,
) -> bool {
    let vs_tick = wall_elapsed_secs - expected_tick_secs;
    let vs_mono = wall_elapsed_secs - (mono_elapsed_secs as i64);
    vs_tick >= threshold_secs || vs_mono >= threshold_secs
}

/// Evaluates whether an enabled fixed line is expired or within 7 days of expiry.
pub(crate) fn evaluate_expiry_alert(
    line: &FixedLineConfig,
    now: DateTime<Utc>,
) -> Option<(i64, &'static str, String)> {
    let raw = line.expires_at.as_deref()?.trim();
    if raw.is_empty() {
        return None;
    }
    let exp_date = NaiveDate::parse_from_str(raw, "%Y-%m-%d").ok()?;
    let days_left = (exp_date - now.date_naive()).num_days();
    if days_left > 7 {
        return None;
    }
    let (severity, msg) = if days_left < 0 {
        (
            "error",
            format!(
                "固定专线「{}」(:{}) 已于 {} 过期（超期 {} 天），请续费或使用「保端口换 IP」平滑替换",
                line.name,
                line.local_port,
                raw,
                -days_left
            ),
        )
    } else if days_left == 0 {
        (
            "error",
            format!(
                "固定专线「{}」(:{}) 将于今日 ({}) 到期，请及时续费或准备新住宅 IP",
                line.name, line.local_port, raw
            ),
        )
    } else if days_left <= 3 {
        (
            "error",
            format!(
                "固定专线「{}」(:{}) 仅剩 {} 天到期（{}），请尽快续费以防业务中断",
                line.name, line.local_port, days_left, raw
            ),
        )
    } else {
        (
            "warn",
            format!(
                "固定专线「{}」(:{}) 将在 {} 天后到期（{}），建议提前核对续费计划",
                line.name, line.local_port, days_left, raw
            ),
        )
    };
    Some((days_left, severity, msg))
}

pub(crate) async fn run_upstream_check(
    state: &Arc<AppState>,
    force_event: bool,
) -> UpstreamHealth {
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let (settings, excluded_ports) = {
        let cfg = state.config.read();
        (cfg.upstream.clone(), reserved_local_ports(&cfg))
    };
    let (prev_reachable, prev_cc, prev_country, prev_ip) = {
        let prev = state.upstream_health.read();
        (
            prev.as_ref().map(|h| h.reachable),
            prev.as_ref().and_then(|h| h.country_code.clone()),
            prev.as_ref().and_then(|h| h.country.clone()),
            prev.as_ref().and_then(|h| h.exit_ip.clone()),
        )
    };

    // Probe first so read-only loopback proxy discovery in TUN mode populates the effective upstream
    // before we synchronize `GatewayManager`'s upstream endpoints.
    let mut health =
        upstream::probe_upstream_with_exclusions(&settings, prev_cc.clone(), &excluded_ports).await;

    // Preserve known country metadata when a geo-less fallback witness (`ip-echo` / `ipify`) answered
    // with the exact same public IP as the previous check.
    if health.reachable
        && health.country_code.is_none()
        && health.exit_ip.is_some()
        && health.exit_ip == prev_ip
    {
        health.country_code = prev_cc;
        if health.country.is_none() {
            health.country = prev_country;
        }
    }

    let (_, effective) =
        upstream::resolve_effective_upstream_with_exclusions(&settings, &excluded_ports);
    let has_chained = {
        // Serialize the gate transition with all probe commits and manual resumes.
        let cfg = state.config.write();
        if state.verification_epoch.load(Ordering::SeqCst) != epoch {
            return health;
        }
        if state.gateway.upstream() != effective {
            begin_verifying_locked_lines(
                state,
                &cfg,
                RecheckCause::UpstreamChanged,
                "本地上游网关变动，正在复核固定出口一致性…",
            );
            state.gateway.set_upstream(effective.clone());
            state.ssh_jump.set_upstream(effective);
        }
        cfg.lines.iter().any(|l| l.enabled && !l.standby && l.chain_mode != ChainMode::Direct)
    };

    if !health.reachable && has_chained {
        let now = Utc::now();
        let transitioned_down = prev_reachable != Some(false);
        let cooldown_expired = state
            .last_upstream_down_alert
            .read()
            .is_none_or(|ts| (now - ts).num_seconds() >= UPSTREAM_ALERT_COOLDOWN_SECS);
        if force_event || transitioned_down || cooldown_expired {
            let ev = GuardEvent {
                id: Uuid::new_v4().to_string(),
                ts: now,
                line_id: None,
                line_name: "本地上游代理".to_owned(),
                kind: "upstream_down".to_owned(),
                severity: "error".to_owned(),
                message: health
                    .error
                    .clone()
                    .unwrap_or_else(|| "上游本地代理不可达".to_owned()),
                detail: None,
            };
            if transitioned_down || cooldown_expired {
                *state.last_upstream_down_alert.write() = Some(now);
                state.maybe_dispatch_alert(&ev);
            }
            state.push_event(ev);
        }
    } else if health.reachable {
        *state.last_upstream_down_alert.write() = None;
        if health.region_drifted && settings.alert_on_region_change {
            let ev = GuardEvent {
                id: Uuid::new_v4().to_string(),
                ts: Utc::now(),
                line_id: None,
                line_name: "本地上游代理".to_owned(),
                kind: "upstream_drift".to_owned(),
                severity: "warn".to_owned(),
                message: format!(
                    "上游出口地区已切换为 {}（{}ms），你的固定住宅 IP 出口保持锁定不变",
                    health.country.as_deref().unwrap_or("未知"),
                    health.latency_ms.unwrap_or(0)
                ),
                detail: health.exit_ip.clone(),
            };
            state.maybe_dispatch_alert(&ev);
            state.push_event(ev);
        }
    }

    *state.upstream_health.write() = Some(health.clone());
    health
}

fn check_expiring_lines(state: &Arc<AppState>) {
    let now = Utc::now();
    let today_key = now.format("%Y-%m-%d").to_string();
    let lines: Vec<FixedLineConfig> = state
        .config
        .read()
        .lines
        .iter()
        .filter(|l| l.enabled)
        .cloned()
        .collect();

    for line in lines {
        let Some((_days, severity, message)) = evaluate_expiry_alert(&line, now) else {
            continue;
        };
        let already_sent = state
            .expiry_alerts_sent
            .read()
            .get(&line.id)
            .is_some_and(|d| d == &today_key);
        if already_sent {
            continue;
        }
        state
            .expiry_alerts_sent
            .write()
            .insert(line.id.clone(), today_key.clone());
        let ev = GuardEvent {
            id: Uuid::new_v4().to_string(),
            ts: now,
            line_id: Some(line.id.clone()),
            line_name: line.name.clone(),
            kind: "line_expiry".to_owned(),
            severity: severity.to_owned(),
            message,
            detail: line.expires_at.clone(),
        };
        state.maybe_dispatch_alert(&ev);
        state.push_event(ev);
    }
}

pub(crate) async fn probe_all_enabled_lines(
    state: &Arc<AppState>,
) -> HashMap<String, ProbeReport> {
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let lines: Vec<FixedLineConfig> = state
        .config
        .read()
        .lines
        .iter()
        .filter(|l| l.enabled && !l.standby)
        .cloned()
        .collect();

    probe_scheduler::probe_all(state, epoch, lines).await;
    if state.verification_epoch.load(Ordering::SeqCst) == epoch {
        maybe_run_auto_failover_after_probe(state).await;
    }
    state.probes.read().clone()
}

// Revalidate after asynchronous preflight, profile locking or process setup.
// The caller holds config.read() through the synchronous launch and lease registration.
fn validate_workspace_launch(
    state: &AppState,
    cfg: &StudioConfig,
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    epoch: u64,
    preflight: bool,
) -> Result<(), String> {
    let Some(live) = cfg.lines.iter().find(|l| same_line_route(l, line)) else {
        return Err("专线已变更，请刷新后重新启动".into());
    };
    if !cfg.workspaces.contains(ws) || live.protection_mode != line.protection_mode {
        return Err("工作空间或锁定策略已变更，请重新启动".into());
    }
    if state.verification_epoch.load(Ordering::SeqCst) != epoch
        || live.manual_paused
        || live.quota_paused
        || state.gateway.gate_state_of(&live.id) != Some(LineGateState::Active)
        || !state.listener_matches(live)
    {
        return Err("专线已暂停、正在复核或监听配置已变化，已取消启动".into());
    }
    if preflight && !has_fresh_preflight(state, live) {
        return Err("启动前核验已失效，请刷新体检后再试".into());
    }
    Ok(())
}

fn has_fresh_preflight(state: &AppState, line: &FixedLineConfig) -> bool {
    state.probes.read().get(&line.id).is_some_and(|p| {
        fresh_verified_probe(line, p)
            && (Utc::now() - p.sentinel_checked_at.unwrap_or(p.probed_at)).num_seconds() < 120
    })
}

/// Shared Fail-Closed workspace launcher used by both the desktop UI and the authenticated
/// local API (`/api/v1/workspaces/launch`) invoked by Desktop Shortcuts.
pub(crate) async fn launch_workspace_internal(
    state: &Arc<AppState>,
    workspace_id: &str,
) -> Result<String, String> {
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let (ws, line) = {
        let guard = state.config.read();
        let ws = guard
            .workspaces
            .iter()
            .find(|w| w.id == workspace_id)
            .cloned()
            .ok_or_else(|| "未找到该工作空间".to_owned())?;
        let line = guard
            .lines
            .iter()
            .find(|l| l.id == ws.line_id)
            .cloned()
            .ok_or_else(|| "该工作空间绑定的固定专线不存在".to_owned())?;
        (ws, line)
    };

    if line.standby || line.local_port == 0 {
        return Err("所绑定的条目位于热备池（未分配本地端口），请先激活或顶替至正式专线".to_owned());
    }
    if !line.enabled {
        return Err("绑定的固定专线未启用，请先启用".to_owned());
    }

    // Prevent Chromium `ProcessSingleton` from silently handing a new tab to an already-running
    // browser instance that was launched with an older `--proxy-server` port or different line!
    if ws.kind == model::WorkspaceKind::Browser
        && let Some((prev_pid, _, prev_line_id, _, prev_port, _, _)) =
            state.tracked_workspaces.read().get(&ws.id).cloned()
        && is_pid_alive(prev_pid)
        && (prev_line_id != line.id || prev_port != line.local_port)
    {
        return Err(format!(
            "该隔离浏览器窗口仍在运行并绑定旧端口 :{}，请先关闭该浏览器窗口后再以新专线 (:{}) 启动，以防沿用旧出口 IP",
            prev_port, line.local_port
        ));
    }

    let mut is_verifying = false;
    match state
        .gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == line.id)
    {
        Some(snap) if !snap.listening => {
            return Err(format!(
                "专线「{}」本地监听端口 (:{} ) 未就绪（可能存在端口冲突），已阻止启动以防流量跑偏",
                line.name, line.local_port
            ));
        }
        Some(snap) => {
            if snap.gate_state == LineGateState::Verifying {
                is_verifying = true;
            } else if snap.gate_state != LineGateState::Active {
                return Err(format!(
                    "专线「{}」当前处于熔断/暂停状态（{}），已阻止启动以防暴露真实 IP",
                    line.name,
                    snap.pause_reason
                        .unwrap_or_else(|| "请先核验并恢复".to_owned())
                ));
            }
        }
        None => {
            return Err(format!(
                "专线「{}」本地转发通道 (:{} ) 未启动或端口绑定失败，已阻止启动以防暴露真实 IP",
                line.name, line.local_port
            ));
        }
    }

    let fresh = !is_verifying && has_fresh_preflight(state, &line);
    if is_verifying || (ws.preflight_check && !fresh) {
        let report = probe_single_line_internal(state, &line.id).await?;
        if !report.ok {
            return Err(format!(
                "启动前出口核验失败，已取消启动：{}",
                report.error.unwrap_or_else(|| "出口不可达".to_owned())
            ));
        }
        if report.lock_triggered {
            return Err(report
                .lock_message
                .unwrap_or_else(|| "出口 IP 漂移，已触发熔断并阻止启动".to_owned()));
        }
        if state.gateway.gate_state_of(&line.id) != Some(LineGateState::Active) {
            return Err("启动前零真空复核未通过，已阻止启动以防暴露真实 IP".to_owned());
        }
    }

    state.cached_profile_footprints.write().remove(&ws.id);
    let fs_lock = state.workspace_fs_lock(&ws.id);
    let fs_guard = fs_lock.lock().await;
    let (spawned_pid, msg, latest_probe) = {
        let live = state.config.read();
        validate_workspace_launch(state, &live, &ws, &line, epoch, is_verifying || ws.preflight_check)?;
        if state.agent_leases.has_active_lease_for_workspace(&ws.id).is_some() {
            return Err("该工作空间正在租借，请先结束租借再手动启动".into());
        }
        let latest = state.probes.read().get(&line.id).cloned();
        let (pid, msg) = launcher::launch_workspace(&ws, &line, latest.as_ref())
            .map_err(|e| e.to_string())?;
        (pid, msg, latest)
    };
    if let Some(pid) = spawned_pid {
        let mut effective_pid = pid;
        let prev_tracked = state.tracked_workspaces.read().get(&ws.id).cloned();
        if ws.kind == model::WorkspaceKind::Browser
            && let Some((prev_pid, _, prev_lid, _, prev_port, _, _)) = prev_tracked
            && prev_lid == line.id
            && prev_port == line.local_port
            && is_pid_alive(prev_pid)
        {
            tokio::time::sleep(Duration::from_millis(220)).await;
            if !is_pid_alive(pid) && is_pid_alive(prev_pid) {
                effective_pid = prev_pid;
            }
        }
        let cdp_port = ws
            .cdp_enabled
            .then(|| ws.cdp_port.filter(|&p| p >= 1024).unwrap_or(19222));
        state.tracked_workspaces.write().insert(
            ws.id.clone(),
            (
                effective_pid,
                ws.name.clone(),
                line.id.clone(),
                line.name.clone(),
                line.local_port,
                cdp_port,
                Utc::now(),
            ),
        );
        *state.cached_bypass_audits.write() = None;
    }
    drop(fs_guard);
    if ws.kind == model::WorkspaceKind::Browser {
        let exit_ip = latest_probe
            .as_ref()
            .and_then(|p| p.exit_ip.as_deref())
            .or(line.locked_ip.as_deref())
            .or_else(|| {
                line.exit
                    .host
                    .trim()
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .map(|_| line.exit.host.trim())
            })
            .unwrap_or("");
        let mut tele = state.telemetry.write();
        telemetry::record_workspace_launch_footprint(
            &mut tele,
            &ws.id,
            &ws.name,
            &line.id,
            exit_ip,
            Utc::now(),
        );
        telemetry::save_telemetry_store(&tele);
    }
    Ok(msg)
}

const EMBEDDED_MCP_PKG_JSON: &str =
    include_str!("../../packages/anchorip-studio-mcp/package.json");
const EMBEDDED_MCP_BIN_MJS: &str =
    include_str!("../../packages/anchorip-studio-mcp/bin/mcp-server.mjs");
const EMBEDDED_MCP_LIB_MJS: &str =
    include_str!("../../packages/anchorip-studio-mcp/lib/server.mjs");

pub(crate) fn materialize_embedded_mcp_server_in(base_dir: &std::path::Path) -> Option<String> {
    let mcp_root = base_dir.join("mcp");
    let bin_dir = mcp_root.join("bin");
    let lib_dir = mcp_root.join("lib");
    std::fs::create_dir_all(&bin_dir).ok()?;
    std::fs::create_dir_all(&lib_dir).ok()?;
    let pkg_path = mcp_root.join("package.json");
    let bin_path = bin_dir.join("mcp-server.mjs");
    let lib_path = lib_dir.join("server.mjs");
    let write_if_changed = |path: &std::path::Path, content: &str| -> Option<()> {
        let same = std::fs::read_to_string(path)
            .ok()
            .is_some_and(|cur| cur == content);
        if !same {
            std::fs::write(path, content.as_bytes()).ok()?;
        }
        Some(())
    };
    write_if_changed(&pkg_path, EMBEDDED_MCP_PKG_JSON)?;
    write_if_changed(&bin_path, EMBEDDED_MCP_BIN_MJS)?;
    write_if_changed(&lib_path, EMBEDDED_MCP_LIB_MJS)?;
    Some(bin_path.display().to_string().replace('\\', "/"))
}

fn materialize_embedded_mcp_server() -> Option<String> {
    let base = storage::data_dir().ok()?;
    materialize_embedded_mcp_server_in(&base)
}

fn resolve_runtime_paths() -> RuntimePaths {
    let mut search_roots = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        search_roots.push(cwd.clone());
        if let Some(p) = cwd.parent() {
            search_roots.push(p.to_path_buf());
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            // macOS `.app/Contents/MacOS/<bin>` -> `.app/Contents/Resources`
            search_roots.push(exe_dir.join("../Resources"));
        }
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                search_roots.push(dir.to_path_buf());
                cur = dir.parent();
            } else {
                break;
            }
        }
    }

    let find_rel = |rel: &str| -> Option<String> {
        for root in &search_roots {
            let candidate = root.join(rel);
            if candidate.is_file() {
                return Some(candidate.display().to_string().replace('\\', "/"));
            }
        }
        None
    };

    let mcp_server_path = find_rel("packages/anchorip-studio-mcp/bin/mcp-server.mjs")
        .or_else(|| find_rel("resources/mcp/bin/mcp-server.mjs"))
        .or_else(|| find_rel("Resources/resources/mcp/bin/mcp-server.mjs"))
        .or_else(|| find_rel("../Resources/resources/mcp/bin/mcp-server.mjs"))
        .or_else(|| find_rel("mcp/bin/mcp-server.mjs"))
        .or_else(materialize_embedded_mcp_server);
    let cli_bin_path = find_rel("packages/anchorip-cli/bin/anchor.mjs")
        .or_else(|| find_rel("resources/cli/bin/anchor.mjs"))
        .or_else(|| find_rel("Resources/resources/cli/bin/anchor.mjs"))
        .or_else(|| find_rel("../Resources/resources/cli/bin/anchor.mjs"))
        .or_else(|| find_rel("cli/bin/anchor.mjs"));

    RuntimePaths {
        mcp_server_path,
        cli_bin_path,
        secret_storage_mode: secrets::secret_storage_mode().to_owned(),
    }
}

fn generate_lan_password() -> String {
    use rand::Rng;
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    (0..12)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DashboardState {
    app_version: String,
    config: StudioConfig,
    snapshots: Vec<LineRuntimeSnapshot>,
    upstream_health: Option<UpstreamHealth>,
    probes: HashMap<String, ProbeReport>,
    site_probes: HashMap<String, Vec<SiteCheckResult>>,
    health_summaries: HashMap<String, LineHealthSummary>,
    workspace_runtime: HashMap<String, WorkspaceRuntimeInfo>,
    app_router_status: Option<AppRouterStatus>,
    lan_ip: Option<String>,
    runtime_paths: RuntimePaths,
    events: Vec<GuardEvent>,
    connections: Vec<ConnectionRecord>,
    browsers: Vec<InstalledBrowser>,
    star_prompt: telemetry::StarPromptStatus,
    daily_traffic_bytes: HashMap<String, u64>,
    cycle_traffic_by_line: HashMap<String, telemetry::CycleTrafficSummary>,
    traffic_ledger: traffic_ledger::TrafficLedgerSnapshot,
    bypass_audits: Vec<ProcessBypassAudit>,
    smart_router_status: anchor_gateway::SmartRouterSnapshot,
    ssh_jump_statuses: Vec<ssh_jump::SshJumpStatus>,
    agent_leases: Vec<agent_lease::AgentLeaseRecord>,
    roi_summary: roi_audit::PortfolioRoiSummary,
    sticky_countdowns: Vec<sticky::StickyCountdownInfo>,
    remote_panel_listening: bool,
    temp_routes: Vec<anchor_gateway::SmartRouteRule>,
    running_app_radar: Vec<RunningAppRadarItem>,
    installed_ai_apps: Vec<InstalledAiApp>,
    extension_status: ExtensionStatusSummary,
    pending_pairings: Vec<PendingExtensionPairingPrompt>,
}

fn has_verifying_lines(state: &Arc<AppState>) -> bool {
    state
        .gateway
        .snapshots()
        .iter()
        .any(|s| s.listening && s.gate_state == LineGateState::Verifying)
}

enum RecheckCause {
    UpstreamChanged,
    Wake,
}

// Caller holds config.write(). Invalidate cached proof even on manually paused lines.
fn begin_verifying_locked_lines(
    state: &AppState,
    cfg: &StudioConfig,
    cause: RecheckCause,
    reason: &str,
) {
    state.verification_epoch.fetch_add(1, Ordering::SeqCst);
    let mut probes = state.probes.write();
    for line in &cfg.lines {
        if !line.standby
            && let Some(report) = probes.get_mut(&line.id)
            && !report.lock_triggered
            && state.gateway.gate_state_of(&line.id) != Some(LineGateState::PausedByLock)
        {
            if matches!(cause, RecheckCause::UpstreamChanged)
                && line.chain_mode == ChainMode::Direct
                && (line.manual_paused || line.quota_paused)
                && (report.city.is_some()
                    || report.country_code.is_some()
                    || report.country.is_some())
            {
                // Paused lines skip the sentinel. Keep only the map label, never reusable proof.
                if report.ok {
                    let mut history =
                        probe::pending_report(line, report.probed_at, "上次定位，待复核");
                    history.lock_message = has_unconfirmed_drift_lock(line, Some(report));
                    history.lock_triggered = history.lock_message.is_some();
                    history.city = report.city.take();
                    history.country = report.country.take();
                    history.country_code = report.country_code.take();
                    *report = history;
                }
            } else {
                probes.remove(&line.id);
            }
        }
        if line.enabled
            && !line.standby
            && !line.manual_paused
            && !line.quota_paused
            && matches!(
                line.protection_mode,
                ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
            )
        {
            state
                .gateway
                .begin_verifying_line(&line.id, reason.to_owned());
        }
    }
    let _ = storage::save_probes(&probes);
}

async fn probe_single_line_internal(
    state: &Arc<AppState>,
    line_id: &str,
) -> Result<ProbeReport, String> {
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let line = state
        .config
        .read()
        .lines
        .iter()
        .find(|l| l.id == line_id)
        .cloned()
        .ok_or_else(|| "未找到指定专线".to_owned())?;
    let (eff_line, _ephem_ssh) = state
        .resolve_effective_line_with_ephemeral_ssh(&line)
        .await?;

    let (mut report, ev) = probe::probe_line_and_enforce(&eff_line, &state.gateway, false).await;
    state.commit_probe(&line, &mut report, epoch)?;
    let current = state.finish_probe(&mut report).await;
    if !current && !report.lock_triggered {
        return Err("体检结果已被更新，请刷新专线状态".into());
    }
    state.record_probe_health(&report);
    maybe_submit_asn_radar_pulse(state, line_id, &report);
    let _ = storage::save_probes(&state.probes.read());
    if let Some(e) = ev {
        state.maybe_dispatch_alert(&e);
        state.push_event(e);
    }
    Ok(report)
}

/// Runs lightweight 30s sentinel checks across all enabled lines to shrink
/// IP drift detection latency from 5 minutes down to 30 seconds and keep freshness live.
// A one-source check cannot transfer location, risk or multi-witness evidence to another exit.
fn commit_sentinel(
    state: &AppState,
    source: &FixedLineConfig,
    outcome: &probe::SentinelOutcome,
    epoch: u64,
    was_verifying: bool,
) -> Option<bool> {
    let cfg = state.config.read();
    let current = cfg.lines.iter().find(|l| same_probe_target(l, source))?;
    if state.verification_epoch.load(Ordering::SeqCst) != epoch {
        return None;
    }
    if !outcome.ok {
        return Some(false);
    }
    let mut probes = state.probes.write();
    let saved = probes.get(&source.id);
    let stale =
        saved.is_some_and(|p| p.sentinel_checked_at.unwrap_or(p.probed_at) > outcome.checked_at);
    if stale && !outcome.lock_triggered {
        return None;
    }
    let changed = saved.is_none_or(|p| {
        p.exit_ip != outcome.exit_ip
            || outcome.country_code.as_ref().is_some_and(|cc| {
                p.country_code
                    .as_ref()
                    .is_none_or(|old| !cc.eq_ignore_ascii_case(old))
            })
    });
    let latched = saved.is_some_and(|p| p.lock_triggered)
        || state.gateway.gate_state_of(&source.id) == Some(LineGateState::PausedByLock);
    let region_unknown = current.protection_mode == ProtectionMode::RegionLock
        && outcome
            .country_code
            .as_deref()
            .is_none_or(|cc| cc.trim().is_empty());
    let recheck = changed || saved.is_none_or(|p| !p.ok) || (region_unknown && was_verifying);
    if outcome.lock_triggered {
        state.gateway.pause_line(
            &source.id,
            LineGateState::PausedByLock,
            outcome
                .lock_message
                .clone()
                .unwrap_or_else(|| "出口漂移".to_owned()),
        );
    } else if !latched && !current.manual_paused && !current.quota_paused {
        if changed && region_unknown {
            state
                .gateway
                .begin_verifying_line(&source.id, "出口已变，正在重新核验地区".into());
        } else if was_verifying
            && state.listener_matches(current)
            && probe::can_release_verifying_gate(
                current,
                outcome.exit_ip.as_deref(),
                outcome.country_code.as_deref(),
                false,
                false,
                false,
            )
        {
            state.gateway.complete_verifying_line(&source.id);
        }
    }
    if !stale && changed {
        let mut sample =
            probe::pending_report(current, outcome.checked_at, "出口变化，等待完整体检");
        sample.ok = true;
        sample.exit_ip.clone_from(&outcome.exit_ip);
        sample.country_code.clone_from(&outcome.country_code);
        sample.witness_count = 1;
        sample.witness_ips.extend(outcome.exit_ip.clone());
        sample.lock_triggered = latched;
        sample.lock_message = saved.and_then(|p| p.lock_message.clone());
        probes.insert(source.id.clone(), sample);
    }
    let existing = probes.get_mut(&source.id)?;
    if !stale {
        if !region_unknown {
            existing.sentinel_checked_at = Some(outcome.checked_at);
        }
        if outcome.latency_ms.is_some() {
            existing.latency_ms = outcome.latency_ms;
        }
    }
    if outcome.lock_triggered {
        existing.lock_triggered = true;
        existing.lock_message.clone_from(&outcome.lock_message);
        let _ = storage::save_probes(&probes);
    }
    Some(recheck && !outcome.lock_triggered && !latched)
}

async fn run_sentinel_checks(state: &Arc<AppState>) {
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let verifying_ids: std::collections::HashSet<String> = state
        .gateway
        .snapshots()
        .into_iter()
        .filter(|s| s.listening && s.gate_state == LineGateState::Verifying)
        .map(|s| s.line_id)
        .collect();
    let candidates: Vec<(FixedLineConfig, Option<String>, bool, bool)> = {
        let cfg = state.config.read();
        let probes = state.probes.read();
        cfg.lines
            .iter()
            .filter(|l| l.enabled && !l.standby && !l.manual_paused && !l.quota_paused)
            .map(|l| {
                let prev = probes.get(&l.id);
                let prev_ip = prev.and_then(|p| p.exit_ip.clone());
                let is_verifying = verifying_ids.contains(&l.id);
                let missing_lock_baseline = match l.protection_mode {
                    ProtectionMode::ExactIpLock => l
                        .locked_ip
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .is_none(),
                    ProtectionMode::RegionLock => l
                        .locked_country_code
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .is_none(),
                    ProtectionMode::AlertOnly => false,
                };
                let needs_full_probe =
                    prev.is_none_or(|p| !p.ok) || (is_verifying && missing_lock_baseline);
                (l.clone(), prev_ip, needs_full_probe, is_verifying)
            })
            .collect()
    };
    if candidates.is_empty() {
        return;
    }

    probe_scheduler::sentinel(state, epoch, candidates).await;
}

fn collect_audit_targets(state: &Arc<AppState>, cfg: &StudioConfig) -> Vec<AuditTarget> {
    let mut targets = Vec::new();
    let mut stale_ws = Vec::new();

    let mut base_proxy_ports: Vec<u16> = cfg
        .lines
        .iter()
        .filter(|l| !l.standby && l.local_port > 0)
        .map(|l| l.local_port)
        .collect();
    if let Some(ep) = &cfg.upstream.primary
        && ep.port > 0
    {
        base_proxy_ports.push(ep.port);
    }
    if let Some(ep) = &cfg.upstream.backup
        && ep.port > 0
    {
        base_proxy_ports.push(ep.port);
    }
    let sr_port = if cfg.smart_router.listen_port == 0 {
        anchor_gateway::DEFAULT_SMART_ROUTER_PORT
    } else {
        cfg.smart_router.listen_port
    };
    base_proxy_ports.push(sr_port);
    if let Some(os_port) = state
        .upstream_health
        .read()
        .as_ref()
        .and_then(|h| h.detected_os_proxy.endpoint.as_ref())
        .map(|ep| ep.port)
        .filter(|&p| p > 0)
    {
        base_proxy_ports.push(os_port);
    }
    base_proxy_ports.sort_unstable();
    base_proxy_ports.dedup();

    let build_disallowed = |expected_port: u16, extra_stale_port: Option<u16>| -> Vec<u16> {
        let mut list: Vec<u16> = base_proxy_ports
            .iter()
            .copied()
            .filter(|&p| p != expected_port)
            .collect();
        if let Some(sp) = extra_stale_port.filter(|&p| p > 0 && p != expected_port && !list.contains(&p)) {
            list.push(sp);
        }
        list
    };

    let sr_listening = cfg.smart_router.enabled && state.gateway.smart_router_snapshot().listening;
    {
        let tracked = state.tracked_workspaces.read();
        for (ws_id, (pid, ws_name, line_id, line_name, launched_port, cdp_port, _)) in tracked.iter() {
            if is_pid_alive(*pid) {
                let current_line = cfg
                    .lines
                    .iter()
                    .find(|l| l.id == *line_id && l.enabled && !l.standby && l.local_port > 0);
                // Active AI Agent leases route through their dedicated ephemeral loopback proxy port;
                // Smart Router launches legitimately route through :18100 when listening.
                let active_lease_port = state.agent_leases.active_lease_port_for_workspace(ws_id);
                let current_expected_port = if let Some(lp) = active_lease_port.filter(|&p| p == *launched_port) {
                    if current_line.is_some() { lp } else { 0 }
                } else if sr_listening && *launched_port == sr_port && current_line.is_some() {
                    sr_port
                } else {
                    current_line
                        .map(|l| l.local_port)
                        .filter(|&p| p == *launched_port)
                        .unwrap_or(0)
                };
                let disallowed = build_disallowed(current_expected_port, Some(*launched_port));
                targets.push(AuditTarget {
                    target_id: Some(ws_id.clone()),
                    label: ws_name.clone(),
                    source: "workspace".to_owned(),
                    pid: Some(*pid),
                    process_name: None,
                    line_id: line_id.clone(),
                    line_name: current_line
                        .map(|l| l.name.clone())
                        .unwrap_or_else(|| line_name.clone()),
                    expected_port: current_expected_port,
                    cdp_port: *cdp_port,
                    disallowed_local_ports: disallowed,
                    // Isolated workspaces and proxied AI clients route through loopback (even for domestic CN),
                    // so ANY direct public socket from the client PID is a real bypass leak.
                    exempt_domestic_direct: false,
                });
            } else {
                stale_ws.push(ws_id.clone());
            }
        }
    }
    if !stale_ws.is_empty() {
        let mut tracked = state.tracked_workspaces.write();
        for id in stale_ws {
            tracked.remove(&id);
        }
    }

    for binding in cfg.app_routes.iter().filter(|b| b.enabled) {
        if let Some(line) = cfg
            .lines
            .iter()
            .find(|l| l.id == binding.line_id && l.enabled && !l.standby && l.local_port > 0)
        {
            let disallowed = build_disallowed(line.local_port, None);
            targets.push(AuditTarget {
                target_id: Some(binding.id.clone()),
                label: binding.app_name.clone(),
                source: "app_route".to_owned(),
                pid: None,
                process_name: Some(binding.executable_name.clone()),
                line_id: line.id.clone(),
                line_name: line.name.clone(),
                expected_port: line.local_port,
                cdp_port: None,
                disallowed_local_ports: disallowed,
                exempt_domestic_direct: false,
            });
        }
    }

    targets
}

async fn run_bypass_audit_cached(
    state: &Arc<AppState>,
    cfg: &StudioConfig,
    force_refresh: bool,
) -> Vec<ProcessBypassAudit> {
    if !force_refresh
        && let Some(cached) = state
            .cached_bypass_audits
            .read()
            .as_ref()
            .filter(|(ts, _)| ts.elapsed() < BYPASS_AUDIT_CACHE_TTL)
            .map(|(_, list)| list.clone())
    {
        return cached;
    }

    let targets = collect_audit_targets(state, cfg);
    let local_api_port = if cfg.local_api_port == 0 {
        18199
    } else {
        cfg.local_api_port
    };
    let audits = if targets.is_empty() {
        Vec::new()
    } else {
        tokio::task::spawn_blocking(move || audit_processes_for_bypasses(&targets, local_api_port))
            .await
            .unwrap_or_default()
    };
    *state.cached_bypass_audits.write() = Some((Instant::now(), audits.clone()));
    audits
}

#[tauri::command]
async fn get_dashboard_state(state: State<'_, Arc<AppState>>) -> Result<DashboardState, String> {
    let cfg = state.config.read().clone();
    let probes = state.probes.read().clone();

    // Refresh browser discovery cache at most once per 60s off the UI thread
    let browsers = {
        let cached = state
            .cached_browsers
            .read()
            .as_ref()
            .filter(|(ts, _)| ts.elapsed() < BROWSER_CACHE_TTL)
            .map(|(_, list)| list.clone());
        match cached {
            Some(list) => list,
            None => {
                let discovered = tokio::task::spawn_blocking(launcher::discover_browsers)
                    .await
                    .unwrap_or_default();
                *state.cached_browsers.write() = Some((Instant::now(), discovered.clone()));
                discovered
            }
        }
    };

    // Refresh LAN IPv4 cache at most once per 30s off the UI thread
    let lan_ip = {
        let cached = state
            .cached_lan_ip
            .read()
            .as_ref()
            .filter(|(ts, _)| ts.elapsed() < LAN_IP_CACHE_TTL)
            .map(|(_, ip)| ip.clone());
        match cached {
            Some(ip) => ip,
            None => {
                let detected = tokio::task::spawn_blocking(anchor_gateway::detect_lan_ipv4)
                    .await
                    .unwrap_or(None);
                *state.cached_lan_ip.write() = Some((Instant::now(), detected.clone()));
                detected
            }
        }
    };

    // Compute uncached browser profile sizes in a single background blocking batch (60s TTL)
    let stale_ws_ids: Vec<String> = {
        let cache = state.cached_profile_footprints.read();
        cfg.workspaces
            .iter()
            .filter(|w| w.kind == model::WorkspaceKind::Browser)
            .filter(|w| {
                cache
                    .get(&w.id)
                    .is_none_or(|(ts, _, _, _)| ts.elapsed() >= PROFILE_SIZE_CACHE_TTL)
            })
            .map(|w| w.id.clone())
            .collect()
    };
    if !stale_ws_ids.is_empty()
        && let Ok(fresh) = tokio::task::spawn_blocking(move || {
            stale_ws_ids
                .into_iter()
                .map(|id| {
                    let (exists, size, dir) = launcher::compute_profile_footprint(&id);
                    (id, exists, size, dir)
                })
                .collect::<Vec<_>>()
        })
        .await
    {
        let now = Instant::now();
        let mut cache = state.cached_profile_footprints.write();
        for (id, exists, size, dir) in fresh {
            cache.insert(id, (now, exists, size, dir));
        }
    }

    let bypass_audits = run_bypass_audit_cached(&state, &cfg, false).await;
    let is_window_visible = state
        .app_handle
        .read()
        .as_ref()
        .and_then(|app| app.get_webview_window("main"))
        .and_then(|win| win.is_visible().ok())
        .unwrap_or(true);
    let running_app_radar = {
        let cached_opt = state
            .cached_running_app_radar
            .read()
            .as_ref()
            .map(|(ts, list)| (ts.elapsed(), list.clone()));
        match cached_opt {
            Some((age, list)) if !is_window_visible || age < RUNNING_APP_RADAR_CACHE_TTL => list,
            _ if !is_window_visible => Vec::new(),
            _ => {
                let mut anchor_ports: Vec<u16> = cfg
                    .lines
                    .iter()
                    .filter(|l| !l.standby && l.local_port > 0)
                    .map(|l| l.local_port)
                    .collect();
                let sr_snap = state.gateway.smart_router_snapshot();
                if sr_snap.listening && sr_snap.listen_port > 0 {
                    anchor_ports.push(sr_snap.listen_port);
                }
                for lease in state.agent_leases.list(&state.gateway) {
                    if lease.lease_proxy_port > 0 {
                        anchor_ports.push(lease.lease_proxy_port);
                    }
                }
                let extra_specs = build_dynamic_radar_specs(&cfg);
                let disallowed_ports = build_disallowed_upstream_ports(&state, &cfg, &anchor_ports);
                let recent_pids = collect_recent_controlled_pids(&state);
                let exempt_cn = state.extension_pairing.summary().online;
                let api_port = cfg.local_api_port;
                let fresh = tokio::task::spawn_blocking(move || {
                    scan_running_apps_extended(
                        &extra_specs,
                        &anchor_ports,
                        &disallowed_ports,
                        api_port,
                        &recent_pids,
                        exempt_cn,
                    )
                })
                .await
                .unwrap_or_default();
                *state.cached_running_app_radar.write() = Some((Instant::now(), fresh.clone()));
                fresh
            }
        }
    };
    let installed_ai_apps = {
        let cached = state
            .cached_ai_apps
            .read()
            .as_ref()
            .map(|(ts, list)| (ts.elapsed(), list.clone()));
        match cached {
            Some((age, list)) if !is_window_visible || age < AI_APPS_CACHE_TTL => list,
            _ if !is_window_visible => Vec::new(),
            _ => {
                let cfg_for_ai = cfg.clone();
                let discovered = tokio::task::spawn_blocking(move || {
                    launcher::discover_installed_ai_apps_with_config(&cfg_for_ai)
                })
                .await
                .unwrap_or_default();
                *state.cached_ai_apps.write() = Some((Instant::now(), discovered.clone()));
                discovered
            }
        }
    };
    let extension_status = state.extension_pairing.summary();
    let pending_pairings = state.extension_pairing.pending_prompts();
    let all_conns = state
        .gateway
        .recent_connections(anchor_gateway::manager::MAX_RECENT_CONNECTIONS);
    let traffic_ledger = {
        let mut ledger = state.traffic_ledger.write();
        ledger.harvest(&all_conns);
        ledger.snapshot()
    };
    let recent_conns: Vec<ConnectionRecord> = {
        const UI_CONN_LIMIT: usize = 400;
        let total_active = all_conns.iter().filter(|c| c.active).count();
        let mut closed_budget = UI_CONN_LIMIT.saturating_sub(total_active);
        let mut slice = Vec::with_capacity(UI_CONN_LIMIT.min(all_conns.len()));
        for c in all_conns {
            if c.active {
                if slice.len() < UI_CONN_LIMIT {
                    slice.push(c);
                }
            } else if closed_budget > 0 && slice.len() < UI_CONN_LIMIT {
                closed_budget -= 1;
                slice.push(c);
            }
        }
        slice
    };

    let mut workspace_runtime = HashMap::new();
    {
        let cache = state.cached_profile_footprints.read();
        let tracked = state.tracked_workspaces.read();
        for ws in &cfg.workspaces {
            let line = cfg.lines.iter().find(|l| l.id == ws.line_id);
            let probe = line.and_then(|l| probes.get(&l.id));
            let footprint = cache
                .get(&ws.id)
                .map(|(_, exists, size, dir)| (*exists, *size, dir.clone()));
            let mut info = launcher::build_workspace_runtime_info(ws, line, probe, footprint);
            if let Some((pid, _, _, _, _, _, launched_at)) = tracked.get(&ws.id) {
                info.active_pid = Some(*pid);
                let audit = bypass_audits.iter().find(|a| {
                    a.target_id.as_deref() == Some(ws.id.as_str())
                        || (a.source == "workspace"
                            && (a.pid == *pid || a.matched_pids.contains(pid)))
                });
                let gw_hits = recent_conns
                    .iter()
                    .filter(|c| {
                        c.line_id == ws.line_id
                            && c.started_at >= *launched_at
                            && c.client_pid.is_some_and(|cp| {
                                cp == *pid
                                    || audit.is_some_and(|a| a.matched_pids.contains(&cp))
                            })
                    })
                    .count()
                    .max(audit.map_or(0, |a| a.via_gateway_count));
                let leaks = audit.map_or(0, |a| a.direct_bypass_count);
                info.gateway_hits = gw_hits;
                info.bypass_leaks = leaks;
                info.receipt_state = if leaks > 0 {
                    "bypass_alert".to_owned()
                } else if gw_hits > 0 {
                    "verified_traffic".to_owned()
                } else {
                    "waiting_traffic".to_owned()
                };
            }
            workspace_runtime.insert(ws.id.clone(), info);
        }
    }

    let app_router_status = state.cached_app_router.read().clone();
    let star_cfg = state.catalog.read().catalog.star_prompt.clone();
    let today_utc = Utc::now().format("%Y-%m-%d").to_string();
    let now_utc = Utc::now();
    let (star_prompt, daily_traffic_bytes, cycle_traffic_by_line) = {
        let tele = state.telemetry.read();
        let sp = telemetry::evaluate_star_prompt(&tele, &star_cfg, now_utc);
        let map: HashMap<String, u64> = tele
            .daily_traffic_by_line
            .iter()
            .filter(|(_, d)| d.day == today_utc)
            .map(|(k, d)| (k.clone(), d.accumulated_bytes))
            .collect();
        let mut cycle_map: HashMap<String, telemetry::CycleTrafficSummary> = HashMap::new();
        for line in &cfg.lines {
            let reset_day = line.billing_cycle_reset_day.unwrap_or(1).clamp(1, 31);
            let cycle_start = telemetry::compute_billing_cycle_start(now_utc, reset_day);
            let cycle_key = cycle_start.format("%Y-%m-%d").to_string();
            let days_elapsed = ((now_utc.date_naive() - cycle_start).num_days().max(0) + 1) as u32;
            let accumulated_bytes = tele
                .cycle_traffic_by_line
                .get(&line.id)
                .filter(|c| c.cycle_key == cycle_key)
                .map(|c| c.accumulated_bytes)
                .unwrap_or(0);
            let limit_bytes = line
                .billing_cycle_limit_gb
                .filter(|g| g.is_finite() && *g > 0.0)
                .map(|g| (g * 1024.0 * 1024.0 * 1024.0) as u64);
            let estimated_days_remaining = limit_bytes.and_then(|lim| {
                telemetry::estimate_cycle_days_remaining(accumulated_bytes, lim, days_elapsed)
            });
            cycle_map.insert(
                line.id.clone(),
                telemetry::CycleTrafficSummary {
                    cycle_key,
                    cycle_start_date: cycle_start.format("%Y-%m-%d").to_string(),
                    accumulated_bytes,
                    limit_bytes,
                    days_elapsed,
                    estimated_days_remaining,
                },
            );
        }
        (sp, map, cycle_map)
    };

    let health_summaries = health::summarize_all(&state.health.read(), Utc::now());
    let now_utc = Utc::now();
    let roi_summary = roi_audit::compute_portfolio_roi(
        &cfg.lines,
        &traffic_ledger,
        &health_summaries,
        cfg.roi_baseline_at,
        now_utc,
    );
    let sticky_countdowns: Vec<sticky::StickyCountdownInfo> = cfg
        .lines
        .iter()
        .filter_map(|l| {
            l.sticky_session
                .as_ref()
                .filter(|s| s.enabled)
                .map(|s| sticky::compute_sticky_countdown(&l.id, s, now_utc))
        })
        .collect();
    let remote_panel_listening = state.remote_panel.is_listening();
    let temp_routes = state.active_temp_routes();

    Ok(DashboardState {
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        config: cfg,
        snapshots: state.gateway.snapshots(),
        upstream_health: state.upstream_health.read().clone(),
        probes,
        site_probes: state.site_probes.read().clone(),
        health_summaries,
        workspace_runtime,
        app_router_status,
        lan_ip,
        runtime_paths: state.cached_runtime_paths.clone(),
        events: state.events.read().iter().take(80).cloned().collect(),
        connections: recent_conns,
        browsers,
        star_prompt,
        daily_traffic_bytes,
        cycle_traffic_by_line,
        traffic_ledger,
        bypass_audits,
        smart_router_status: state.gateway.smart_router_snapshot(),
        ssh_jump_statuses: state.ssh_jump.statuses(),
        agent_leases: state.agent_leases.list(&state.gateway),
        roi_summary,
        sticky_countdowns,
        remote_panel_listening,
        temp_routes,
        running_app_radar,
        installed_ai_apps,
        extension_status,
        pending_pairings,
    })
}

#[tauri::command]
fn create_browser_pairing_url(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let port = {
        let p = state.config.read().local_api_port;
        if p == 0 { 18199 } else { p }
    };
    let ticket = state.extension_pairing.create_ticket();
    Ok(format!("http://127.0.0.1:{port}/pair#ticket={ticket}"))
}

/// Opens the official browser extension store (Edge / Firefox / Chrome) alongside a 5-minute
/// zero-code auto-pairing tab so returning after install pairs immediately without copying tokens.
/// When `via_fixed_line` is true for Chrome (Mainland China reachability helper), launches the
/// user's main Chrome profile through an active verified fixed line if Chrome is not already open.
#[tauri::command]
async fn open_browser_extension_store(
    state: State<'_, Arc<AppState>>,
    browser_kind: String,
    via_fixed_line: bool,
) -> Result<String, String> {
    let kind = browser_kind.trim().to_ascii_lowercase();
    let (store_url, label, target_kind) = match kind.as_str() {
        "edge" => (
            "https://microsoftedge.microsoft.com/addons/detail/lhnegbihpbapcfdmopedepihpfmchapl",
            "Microsoft Edge",
            model::BrowserKind::Edge,
        ),
        "firefox" => (
            "https://addons.mozilla.org/firefox/addon/anchorip-container-router/",
            "Mozilla Firefox",
            model::BrowserKind::Firefox,
        ),
        "chrome" => (
            "https://chromewebstore.google.com/detail/kdpogkpgcchbcicaajdnbofbdhndmjph",
            "Google Chrome",
            model::BrowserKind::Chrome,
        ),
        _ => return Err("不支持的浏览器商店类型 / Unsupported browser store".to_owned()),
    };

    let (api_port, is_en, active_line_port) = {
        let cfg = state.config.read();
        let port = if cfg.local_api_port == 0 {
            18199
        } else {
            cfg.local_api_port
        };
        let snaps = state.gateway.snapshots();
        let active_port = cfg
            .lines
            .iter()
            .filter(|l| l.enabled && !l.standby && !l.manual_paused && !l.quota_paused && l.local_port > 0)
            .find(|l| {
                snaps
                    .iter()
                    .any(|s| s.line_id == l.id && s.listening && s.gate_state == LineGateState::Active)
            })
            .map(|l| l.local_port);
        (port, cfg.language == "en", active_port)
    };

    let ticket = state
        .extension_pairing
        .create_ticket_with_ttl(Duration::from_secs(300));
    let pair_url = format!("http://127.0.0.1:{api_port}/pair?mode=install&browser={kind}#ticket={ticket}");
    let browsers = tokio::task::spawn_blocking(launcher::discover_browsers)
        .await
        .map_err(|e| e.to_string())?;
    let matched_browser = browsers.into_iter().find(|b| b.kind == target_kind);

    if via_fixed_line && target_kind == model::BrowserKind::Chrome {
        let Some(line_port) = active_line_port else {
            return Err(if is_en {
                "No active fixed line is currently online. Enable & verify a fixed line first, then click again."
                    .to_owned()
            } else {
                "当前没有在线就绪的固定专线，请先在「固定 IP 池」启用并通过体检后再试。".to_owned()
            });
        };
        let Some(chrome) = matched_browser else {
            return Err(if is_en {
                "Google Chrome was not detected on this computer.".to_owned()
            } else {
                "本机未检测到 Google Chrome 安装路径。".to_owned()
            });
        };
        let running = tokio::task::spawn_blocking(anchor_gateway::list_running_processes_basic)
            .await
            .map_err(|e| e.to_string())?;
        let chrome_running = running.iter().any(|(_, name)| {
            let low = name.trim().to_ascii_lowercase();
            low == "chrome.exe" || low == "chrome" || low == "google chrome"
        });
        if chrome_running {
            return Err(if is_en {
                "Chrome is currently running (its single-instance lock ignores proxy flags). Quit Chrome completely first, then click again to open the Web Store via your fixed IP in your main profile."
                    .to_owned()
            } else {
                "检测到 Chrome 正在运行（单实例锁会忽略代理启动参数）。请先彻底退出所有 Chrome 窗口（macOS 按 ⌘Q / Windows 关闭 Chrome），再点击此按钮即可借用固定专线打开官方商店并装入你的主浏览器！".to_owned()
            });
        }
        let exe = chrome.executable.clone();
        let pair_arg = pair_url.clone();
        let store_arg = store_url.to_owned();
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(&exe)
                .args([
                    &format!("--proxy-server=http://127.0.0.1:{line_port}"),
                    "--proxy-bypass-list=127.0.0.1;localhost;[::1];<local>",
                    &pair_arg,
                    &store_arg,
                ])
                .spawn()
                .map_err(|e| format!("启动 Chrome 失败: {e}"))
        })
        .await
        .map_err(|e| e.to_string())??;
        return Ok(if is_en {
            format!("Opened Chrome Web Store via fixed line :{line_port}. Click Add to Chrome, then switch back to the pairing tab.")
        } else {
            format!("已借用固定专线 :{line_port} 打开主 Chrome 商店与自动配对页，点「添加至 Chrome」后切回配对页即自动连接！")
        });
    }

    if let Some(browser) = matched_browser {
        let exe = browser.executable;
        let pair_arg = pair_url.clone();
        let store_arg = store_url.to_owned();
        let launch_res = tokio::task::spawn_blocking(move || {
            #[cfg(target_os = "macos")]
            {
                let app_target = if let Some(idx) = exe.find(".app/") {
                    exe[..idx + 4].to_owned()
                } else {
                    exe.clone()
                };
                std::process::Command::new("open")
                    .args(["-a", &app_target, &pair_arg, &store_arg])
                    .spawn()
                    .map_err(|e| e.to_string())
            }
            #[cfg(not(target_os = "macos"))]
            {
                std::process::Command::new(&exe)
                    .args([&pair_arg, &store_arg])
                    .spawn()
                    .map_err(|e| e.to_string())
            }
        })
        .await
        .map_err(|e| e.to_string())?;
        if launch_res.is_ok() {
            return Ok(if is_en {
                format!("Opened {label} official store + auto-pairing tab. After installing, return to the pairing tab to connect automatically.")
            } else {
                format!("已在 {label} 打开官方商店与自动配对页，点「获取 / 添加」后切回配对页即自动完成连接！")
            });
        }
    }

    let _ = open_external_url(store_url);
    Ok(if is_en {
        format!("Opened {label} official store in your default browser.")
    } else {
        format!("已在默认浏览器打开 {label} 官方扩展商店，安装后点击「一键免码配对」即可连接。")
    })
}

fn open_external_url(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[tauri::command]
fn approve_extension_pairing(
    state: State<'_, Arc<AppState>>,
    request_id: String,
) -> Result<(), String> {
    if state.extension_pairing.approve_request(&request_id) {
        Ok(())
    } else {
        Err("配对请求已过期或已处理 / Pairing request expired".to_owned())
    }
}

#[tauri::command]
fn reject_extension_pairing(
    state: State<'_, Arc<AppState>>,
    request_id: String,
) -> Result<(), String> {
    let _ = state.extension_pairing.reject_request(&request_id);
    Ok(())
}

fn canonical_ai_client_domains(app_id: &str) -> &'static [&'static str] {
    match app_id {
        "antigravity" => &[
            "antigravity.google",
            "antigravity-unleash.goog",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.sandbox.googleapis.com",
            "generativelanguage.googleapis.com",
            "alkalimakersuite-pa.clients6.googleapis.com",
            "aistudio.google.com",
            "deepmind.google",
        ],
        "cursor" => &["cursor.sh", "cursor.com", "cursor-cdn.com", "cursorapi.com"],
        "claude-desktop" => &[
            "claude.ai",
            "claude.com",
            "anthropic.com",
            "claudeusercontent.com",
            "160.79.104.0/23",
            "153.61.224.0/22",
        ],
        "windsurf" => &["windsurf.com", "codeium.com", "codeiumdata.com", "exafunction.com"],
        "vscode" => &[
            "github.com",
            "githubcopilot.com",
            "githubusercontent.com",
            "githubassets.com",
            "github.dev",
        ],
        _ => &[],
    }
}

fn validate_loopback_proxy_url(raw: &str, disallowed_ports: &[u16]) -> Result<(), String> {
    let lower = raw.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| lower.strip_prefix("socks5://127.0.0.1:"))
        .or_else(|| lower.strip_prefix("socks5h://127.0.0.1:"))
        .ok_or_else(|| {
            "仅允许写入本机 127.0.0.1 回环代理端口 / Only local 127.0.0.1 proxy URLs are allowed"
                .to_owned()
        })?;
    let port: u16 = rest.parse().map_err(|_| {
        "仅允许写入合法的本机端口号 (1-65535) / Invalid loopback proxy port".to_owned()
    })?;
    if port == 0 {
        return Err("代理端口号不能为 0 / Proxy port must be 1-65535".to_owned());
    }
    if disallowed_ports.contains(&port) {
        return Err(format!(
            "安全拦截：禁止将 IDE 代理指向 AnchorIP 本地控制或远程面板端口 (:{port})"
        ));
    }
    Ok(())
}

pub(crate) async fn enable_smart_router_for_local_client(state: &Arc<AppState>) -> Result<u16, String> {
    let (port, toggled_on) = {
        let mut cfg = state.config.write();
        let port = if cfg.smart_router.listen_port == 0 {
            anchor_gateway::DEFAULT_SMART_ROUTER_PORT
        } else {
            cfg.smart_router.listen_port
        };
        let was_enabled = cfg.smart_router.enabled;
        if !was_enabled {
            let mut next = cfg.clone();
            next.smart_router.enabled = true;
            next.smart_router.listen_port = port;
            storage::save_config(&next).map_err(|e| format!("保存智能总口配置失败：{e}"))?;
            *cfg = next;
        }
        (port, !was_enabled)
    };
    let rollback_enabled = || {
        if toggled_on {
            let mut cfg = state.config.write();
            let mut next = cfg.clone();
            next.smart_router.enabled = false;
            if storage::save_config(&next).is_ok() {
                *cfg = next;
            }
        }
    };
    if let Err(e) = state.sync_smart_router().await {
        rollback_enabled();
        return Err(format!("启用智能总口 :{port} 失败：{e}"));
    }
    let snap = state.gateway.smart_router_snapshot();
    if !snap.listening || snap.listen_port == 0 {
        rollback_enabled();
        let _ = state.sync_smart_router().await;
        return Err(format!(
            "智能总口 :{port} 未能成功监听（可能端口被占用），已取消启动以防流量跑偏"
        ));
    }
    Ok(snap.listen_port)
}

fn build_dynamic_radar_specs(cfg: &StudioConfig) -> Vec<DynamicAppRadarSpec> {
    let mut specs = Vec::new();
    for c in cfg.custom_ai_clients.iter().filter(|c| c.enabled) {
        let mut stems: Vec<String> = c
            .process_names
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if stems.is_empty()
            && let Some(stem) = std::path::Path::new(&c.executable_path)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        {
            stems.push(stem);
        }
        if stems.is_empty() {
            continue;
        }
        let category = match c.category {
            model::AiClientCategory::Ide => "ide",
            model::AiClientCategory::DesktopApp => "ai_client",
            model::AiClientCategory::CliAgent => "cli_agent",
            model::AiClientCategory::FinanceApp => "finance",
        }
        .to_owned();
        specs.push(DynamicAppRadarSpec {
            app_id: c.id.clone(),
            display_name: c.name.clone(),
            category,
            match_stems: stems,
            is_custom: true,
            can_launch_fixed_ip: true,
        });
    }
    for (app_id, override_path) in &cfg.ai_client_paths {
        if let Some(stem) = std::path::Path::new(override_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            let display_name = launcher::find_builtin_ai_spec(app_id)
                .map(|s| s.name.to_owned())
                .unwrap_or_else(|| app_id.clone());
            specs.push(DynamicAppRadarSpec {
                app_id: app_id.clone(),
                display_name,
                category: "ai_client".to_owned(),
                match_stems: vec![stem],
                is_custom: false,
                can_launch_fixed_ip: true,
            });
        }
    }
    specs
}

fn build_disallowed_upstream_ports(
    state: &Arc<AppState>,
    cfg: &StudioConfig,
    anchor_ports: &[u16],
) -> Vec<u16> {
    let mut out = Vec::new();
    let mut push = |p: u16| {
        if p > 0 && !anchor_ports.contains(&p) && !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(ep) = &cfg.upstream.primary {
        push(ep.port);
    }
    if let Some(ep) = &cfg.upstream.backup {
        push(ep.port);
    }
    if let Some(os_port) = state
        .upstream_health
        .read()
        .as_ref()
        .and_then(|h| h.detected_os_proxy.endpoint.as_ref())
        .map(|ep| ep.port)
    {
        push(os_port);
    }
    out
}

fn collect_recent_controlled_pids(state: &Arc<AppState>) -> std::collections::HashSet<u32> {
    let now = Utc::now();
    state
        .gateway
        .recent_connections(250)
        .into_iter()
        .filter(|c| {
            c.line_id != SMART_FALLBACK_LINE_ID
                && c.line_id != SMART_DIRECT_DOMESTIC_LINE_ID
                && (c.active
                    || c.closed_at
                        .is_some_and(|t| (now - t).num_seconds() <= 60)
                    || (now - c.started_at).num_seconds() <= 60)
        })
        .filter_map(|c| c.client_pid)
        .collect()
}

fn slugify_custom_client_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if (ch == '-' || ch == '_' || ch == ' ') && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}

#[tauri::command]
async fn pick_ai_client_executable() -> Result<Option<InspectedExecutableInfo>, String> {
    tokio::task::spawn_blocking(launcher::pick_ai_client_executable)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn inspect_ai_client_executable(path: String) -> Result<InspectedExecutableInfo, String> {
    let trimmed = path.trim().to_owned();
    if trimmed.is_empty() {
        return Err("请先选择或填写可执行文件路径".to_owned());
    }
    tokio::task::spawn_blocking(move || launcher::inspect_executable_path(&trimmed))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_running_process_candidates() -> Result<Vec<RunningProcessCandidate>, String> {
    let rows = tokio::task::spawn_blocking(list_running_processes_basic)
        .await
        .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|(pid, process_name)| RunningProcessCandidate { pid, process_name })
        .collect())
}

#[tauri::command]
async fn save_custom_ai_client(
    state: State<'_, Arc<AppState>>,
    mut client: CustomAiClientConfig,
) -> Result<CustomAiClientConfig, String> {
    let name = client.name.trim().to_owned();
    if name.is_empty() {
        return Err("请填写客户端名称".to_owned());
    }
    let exe_path = client.executable_path.trim().to_owned();
    if exe_path.is_empty() {
        return Err("请选择或填写可执行文件/CLI 命令路径".to_owned());
    }
    client.name = name;
    client.executable_path = exe_path;
    client.working_dir = client
        .working_dir
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    client.process_names = client
        .process_names
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    client.extra_args = client
        .extra_args
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    client.associated_domains = client
        .associated_domains
        .into_iter()
        .map(|s| anchor_gateway::domain_guard::normalize_rule_pattern(&s))
        .filter(|s| !s.is_empty() && !anchor_gateway::domain_guard::is_loopback_host(s))
        .collect();
    launcher::validate_ide_proxy_kind(&client.ide_proxy_kind).map_err(|e| e.to_string())?;

    let requested_id = slugify_custom_client_id(&client.id);
    {
        let mut cfg = state.config.write();
        let final_id = if requested_id.is_empty() {
            let short = Uuid::new_v4().simple().to_string();
            format!("custom-{}", &short[..8])
        } else if launcher::find_builtin_ai_spec(&requested_id).is_some()
            && !cfg.custom_ai_clients.iter().any(|c| c.id == requested_id)
        {
            return Err(format!("ID「{requested_id}」与内置预置客户端冲突，请更换名称"));
        } else {
            requested_id
        };
        client.id = final_id.clone();
        if let Some(pos) = cfg.custom_ai_clients.iter().position(|c| c.id == final_id) {
            cfg.custom_ai_clients[pos] = client.clone();
        } else {
            cfg.custom_ai_clients.push(client.clone());
        }
        storage::save_config(&cfg).map_err(|e| e.to_string())?;
    }
    *state.cached_ai_apps.write() = None;
    *state.cached_running_app_radar.write() = None;
    Ok(client)
}

#[tauri::command]
async fn delete_custom_ai_client(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<(), String> {
    let clean = id.trim().to_ascii_lowercase();
    {
        let mut cfg = state.config.write();
        let before = cfg.custom_ai_clients.len();
        cfg.custom_ai_clients.retain(|c| c.id != clean);
        if cfg.custom_ai_clients.len() != before {
            storage::save_config(&cfg).map_err(|e| e.to_string())?;
        }
    }
    *state.cached_ai_apps.write() = None;
    *state.cached_running_app_radar.write() = None;
    Ok(())
}

#[tauri::command]
async fn set_builtin_ai_client_path(
    state: State<'_, Arc<AppState>>,
    app_id: String,
    path: Option<String>,
) -> Result<(), String> {
    let clean_id = app_id.trim().to_ascii_lowercase();
    if launcher::find_builtin_ai_spec(&clean_id).is_none() {
        return Err(format!("未找到内置客户端: {clean_id}"));
    }
    let clean_path = path
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(ref p) = clean_path {
        let info = launcher::inspect_executable_path(p).map_err(|e| e.to_string())?;
        if !info.exists {
            return Err(format!("指定路径不存在: {p}"));
        }
    }
    {
        let mut cfg = state.config.write();
        match clean_path {
            Some(p) => {
                cfg.ai_client_paths.insert(clean_id, p);
            }
            None => {
                cfg.ai_client_paths.remove(&clean_id);
            }
        }
        storage::save_config(&cfg).map_err(|e| e.to_string())?;
    }
    *state.cached_ai_apps.write() = None;
    *state.cached_running_app_radar.write() = None;
    Ok(())
}

#[tauri::command]
async fn add_direct_domains(
    state: State<'_, Arc<AppState>>,
    domains: Vec<String>,
) -> Result<model::SmartRouterSettings, String> {
    let cleaned: Vec<String> = domains
        .into_iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Err("请至少输入一个域名、IP 或网段".to_owned());
    }
    let need_start_sr = {
        let mut cfg = state.config.write();
        let mut next = cfg.clone();
        let mut changed = false;
        for raw in cleaned {
            let norm = anchor_gateway::domain_guard::normalize_rule_pattern(&raw);
            if norm.is_empty() || anchor_gateway::domain_guard::is_loopback_host(&norm) {
                continue;
            }
            if !next
                .smart_router
                .direct_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&norm))
            {
                next.smart_router.direct_domains.push(norm);
                changed = true;
            }
        }
        if changed {
            storage::save_config(&next).map_err(|e| e.to_string())?;
            *cfg = next;
        }
        cfg.smart_router.tun_bypass_direct && !state.gateway.smart_router_snapshot().listening
    };
    if need_start_sr {
        let _ = enable_smart_router_for_local_client(&state).await?;
    } else {
        state.sync_smart_router_rules_in_place();
    }
    Ok(state.config.read().smart_router.clone())
}

#[tauri::command]
async fn remove_direct_domain(
    state: State<'_, Arc<AppState>>,
    domain: String,
) -> Result<model::SmartRouterSettings, String> {
    let norm = anchor_gateway::domain_guard::normalize_rule_pattern(&domain);
    {
        let mut cfg = state.config.write();
        let mut next = cfg.clone();
        next.smart_router
            .direct_domains
            .retain(|d| !d.eq_ignore_ascii_case(&norm) && !d.eq_ignore_ascii_case(domain.trim()));
        if next.smart_router.direct_domains.len() != cfg.smart_router.direct_domains.len() {
            storage::save_config(&next).map_err(|e| e.to_string())?;
            *cfg = next;
        }
    }
    state.sync_smart_router_rules_in_place();
    Ok(state.config.read().smart_router.clone())
}

#[tauri::command]
async fn clear_direct_domains(
    state: State<'_, Arc<AppState>>,
) -> Result<model::SmartRouterSettings, String> {
    {
        let mut cfg = state.config.write();
        if !cfg.smart_router.direct_domains.is_empty() {
            let mut next = cfg.clone();
            next.smart_router.direct_domains.clear();
            storage::save_config(&next).map_err(|e| e.to_string())?;
            *cfg = next;
        }
    }
    state.sync_smart_router_rules_in_place();
    Ok(state.config.read().smart_router.clone())
}

#[tauri::command]
async fn launch_ai_client_fixed_ip(
    state: State<'_, Arc<AppState>>,
    app_id: String,
    line_id: Option<String>,
    use_smart_router: Option<bool>,
) -> Result<String, String> {
    let clean_id = app_id.trim().to_ascii_lowercase();
    let cfg_snap = state.config.read().clone();
    let cfg_for_ai = cfg_snap.clone();
    let apps = tokio::task::spawn_blocking(move || {
        launcher::discover_installed_ai_apps_with_config(&cfg_for_ai)
    })
    .await
    .map_err(|e| e.to_string())?;
    let Some(app) = apps.into_iter().find(|a| a.app_id == clean_id) else {
        return Err("未找到该客户端配置，请点击「+ 添加自定义客户端」添加".to_owned());
    };
    if !app.detected {
        return Err(format!(
            "尚未在本机检测到「{}」，请点击该项旁的「指定路径…」选择可执行文件后再启动",
            app.name
        ));
    }
    let use_sr = use_smart_router.unwrap_or(false);
    let custom_single_instance = cfg_snap
        .custom_ai_clients
        .iter()
        .find(|c| c.id == clean_id)
        .map(|c| c.single_instance_check)
        .unwrap_or(true);
    let (chosen_line, is_en, anchor_ports, api_port) = {
        let cfg = state.config.read();
        let line = if let Some(ref want_id) = line_id
            && !want_id.trim().is_empty()
        {
            match cfg.lines.iter().find(|l| l.id == want_id.trim()) {
                Some(l) if l.enabled && !l.standby && l.local_port > 0 => Some(l.clone()),
                Some(l) => {
                    return Err(format!(
                        "目标专线「{}」未启用或位于热备池，请先启用后再启动客户端",
                        l.name
                    ));
                }
                None => None,
            }
        } else {
            cfg.lines
                .iter()
                .find(|l| l.enabled && !l.standby && l.local_port > 0)
                .cloned()
        };
        let mut ports: Vec<u16> = cfg
            .lines
            .iter()
            .filter(|l| !l.standby && l.local_port > 0)
            .map(|l| l.local_port)
            .collect();
        let sr_snap = state.gateway.smart_router_snapshot();
        if sr_snap.listening && sr_snap.listen_port > 0 {
            ports.push(sr_snap.listen_port);
        }
        for lease in state.agent_leases.list(&state.gateway) {
            if lease.lease_proxy_port > 0 {
                ports.push(lease.lease_proxy_port);
            }
        }
        (line, cfg.language == "en", ports, cfg.local_api_port)
    };
    let chosen_line = chosen_line
        .ok_or_else(|| "请先在「固定 IP 池」添加并启用至少一条固定住宅 IP 专线".to_owned())?;

    // Strict Fail-Closed gate check on target fixed line in BOTH Smart Router and direct-port modes.
    match state
        .gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == chosen_line.id)
    {
        Some(snap) if !snap.listening => {
            return Err(format!(
                "专线「{}」本地监听端口 (:{}) 未就绪，已阻止启动以防流量跑偏",
                chosen_line.name, chosen_line.local_port
            ));
        }
        Some(snap) if snap.gate_state == LineGateState::Verifying && chosen_line.protection_mode != ProtectionMode::AlertOnly => {
            return Err(if is_en {
                format!(
                    "Line \"{}\" is still verifying its exit IP. Please wait 1–2 seconds and try launching again.",
                    chosen_line.name
                )
            } else {
                format!(
                    "专线「{}」正在核验出口 IP 一致性，请等待 1–2 秒变为绿色「已放行」后再点击启动。",
                    chosen_line.name
                )
            });
        }
        Some(snap) if snap.gate_state != LineGateState::Active && chosen_line.protection_mode != ProtectionMode::AlertOnly => {
            return Err(format!(
                "专线「{}」当前处于熔断/暂停状态，已拒绝启动以防暴露真实 IP",
                chosen_line.name
            ));
        }
        Some(snap) if !matches!(snap.gate_state, LineGateState::Active | LineGateState::Verifying) => {
            return Err(format!(
                "专线「{}」当前处于熔断/暂停状态，已拒绝启动以防暴露真实 IP",
                chosen_line.name
            ));
        }
        None => {
            return Err(format!(
                "专线「{}」本地转发通道 (:{}) 未启动，已拒绝启动以防暴露真实 IP",
                chosen_line.name, chosen_line.local_port
            ));
        }
        _ => {}
    }

    let ws_id = format!("ai_client_{}", clean_id.replace('-', "_"));
    let desired_port = if use_sr {
        if cfg_snap.smart_router.listen_port == 0 {
            anchor_gateway::DEFAULT_SMART_ROUTER_PORT
        } else {
            cfg_snap.smart_router.listen_port
        }
    } else {
        chosen_line.local_port
    };

    // Pre-validate executable & working dir BEFORE mutating Smart Router or PAC rules.
    if app.launch_strategy != AiLaunchStrategy::TerminalCli {
        let raw_exe = if !app.executable.trim().is_empty() {
            app.executable.trim()
        } else {
            app.display_path.trim()
        };
        let _ = launcher::resolve_app_executable_path(raw_exe).map_err(|e| e.to_string())?;
    }
    if let Some(dir) = app
        .working_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !std::path::Path::new(dir).is_dir()
    {
        return Err(format!("工作目录不存在: {dir}"));
    }

    let tracked_mismatch = state
        .tracked_workspaces
        .read()
        .get(&ws_id)
        .and_then(|(pid, _, _, _, launched_port, _, _)| {
            (is_pid_alive(*pid) && *launched_port != desired_port).then_some(*launched_port)
        });
    if app.launch_strategy != AiLaunchStrategy::TerminalCli && custom_single_instance {
        if let Some(old_port) = tracked_mismatch {
            return Err(if is_en {
                format!(
                    "{} is already running on :{} (target is :{}). Quit it completely before relaunching so it switches to the new fixed exit.",
                    app.name, old_port, desired_port
                )
            } else {
                format!(
                    "检测到「{}」已在运行并绑定端口 :{}（本次目标为 :{}）。请先彻底退出该客户端，再重新点击「固定 IP 启动」以切换到新出口。",
                    app.name, old_port, desired_port
                )
            });
        }
        // Always scan running single-instance processes (even when tracked) to catch port mismatch or bypasses.
        let app_id_check = clean_id.clone();
        let app_name_err = app.name.clone();
        let extra_specs = build_dynamic_radar_specs(&cfg_snap);
        let disallowed_ports = build_disallowed_upstream_ports(&state, &cfg_snap, &anchor_ports);
        let recent_pids = collect_recent_controlled_pids(&state);
        let exempt_cn = state.extension_pairing.summary().online;
        let existing = tokio::task::spawn_blocking(move || {
            scan_running_apps_extended(
                &extra_specs,
                &anchor_ports,
                &disallowed_ports,
                api_port,
                &recent_pids,
                exempt_cn,
            )
        })
        .await
        .map_err(|e| e.to_string())?;
        if let Some(hit) = existing.iter().find(|i| {
            i.app_id == app_id_check
                && (i.via_anchor_count == 0
                    || i.bypass_count > 0
                    || (!i.anchor_ports.is_empty() && !i.anchor_ports.contains(&desired_port)))
        }) {
            return Err(if is_en {
                if !hit.anchor_ports.is_empty() && !hit.anchor_ports.contains(&desired_port) {
                    format!(
                        "{app_name_err} is already running on {:?} (target is :{desired_port}). Quit it completely before relaunching to switch exits.",
                        hit.anchor_ports
                    )
                } else {
                    format!(
                        "{app_name_err} is already running without AnchorIP proxy (or has direct bypass connections). Quit it completely (Cmd+Q on macOS / exit from tray on Windows) before launching so child processes inherit the fixed IP."
                    )
                }
            } else if !hit.anchor_ports.is_empty() && !hit.anchor_ports.contains(&desired_port) {
                format!(
                    "检测到「{app_name_err}」已在运行并走端口 {:?}（本次目标为 :{desired_port}）。单实例锁会保留旧出口，请先彻底退出该客户端后再重启切换。",
                    hit.anchor_ports
                )
            } else {
                format!(
                    "检测到「{app_name_err}」已在运行且未走 AnchorIP 专线或存在直连绕过（单实例锁会忽略新代理参数）。请先彻底退出该客户端（macOS 按 ⌘Q / Windows 完全关闭进程），再点击「用固定 IP 一键启动」。"
                )
            });
        }
    }

    let mut seeded_rule_ids: Vec<String> = Vec::new();
    let proxy_port = if use_sr {
        // Start/verify Smart Router FIRST, then seed missing domains without re-enabling user-disabled rules
        // or overriding direct/bypass entries.
        let sr_port = enable_smart_router_for_local_client(&state).await?;
        let seed_domains: Vec<String> = if !app.associated_domains.is_empty() {
            app.associated_domains.clone()
        } else {
            canonical_ai_client_domains(&clean_id)
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        };
        if !seed_domains.is_empty() {
            let mut cfg = state.config.write();
            let mut next = cfg.clone();
            for dom in seed_domains {
                let norm = anchor_gateway::domain_guard::normalize_rule_pattern(&dom);
                if norm.is_empty() || anchor_gateway::domain_guard::is_loopback_host(&norm) {
                    continue;
                }
                let exists_in_pac = next
                    .pac_rules
                    .iter()
                    .any(|r| local_api::normalize_domain(&r.domain).eq_ignore_ascii_case(&norm));
                let exists_in_direct = next
                    .smart_router
                    .direct_domains
                    .iter()
                    .any(|d| local_api::normalize_domain(d).eq_ignore_ascii_case(&norm));
                let exists_in_bypass = next
                    .bypass_domains
                    .iter()
                    .any(|d| local_api::normalize_domain(d).eq_ignore_ascii_case(&norm));
                if exists_in_pac || exists_in_direct || exists_in_bypass {
                    continue;
                }
                let id = format!("pac_{}", uuid::Uuid::new_v4().simple());
                seeded_rule_ids.push(id.clone());
                next.pac_rules.push(PacRule {
                    id,
                    domain: norm,
                    line_id: chosen_line.id.clone(),
                    enabled: true,
                    note: app.name.clone(),
                    preset_id: None,
                });
            }
            if !seeded_rule_ids.is_empty() {
                storage::save_config(&next).map_err(|e| e.to_string())?;
                *cfg = next;
                drop(cfg);
                state.sync_smart_router_rules_in_place();
            }
        }
        sr_port
    } else {
        chosen_line.local_port
    };

    let exe_name = app.name.clone();
    let line_name_clone = chosen_line.name.clone();
    let app_for_launch = app.clone();
    let launch_res = tokio::task::spawn_blocking(move || {
        launcher::launch_ai_client_with_strategy(&app_for_launch, &line_name_clone, proxy_port)
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r.map_err(|e| e.to_string()));
    let (pid_opt, msg) = match launch_res {
        Ok(ok) => ok,
        Err(err) => {
            if !seeded_rule_ids.is_empty() {
                let mut cfg = state.config.write();
                let mut next = cfg.clone();
                next.pac_rules.retain(|r| !seeded_rule_ids.contains(&r.id));
                if storage::save_config(&next).is_ok() {
                    *cfg = next;
                    drop(cfg);
                    state.sync_smart_router_rules_in_place();
                }
            }
            return Err(err);
        }
    };

    if let Some(pid) = pid_opt {
        state.tracked_workspaces.write().insert(
            ws_id,
            (
                pid,
                exe_name,
                chosen_line.id.clone(),
                chosen_line.name.clone(),
                proxy_port,
                None,
                Utc::now(),
            ),
        );
    }
    *state.cached_running_app_radar.write() = None;
    Ok(msg)
}

#[tauri::command]
async fn configure_ide_proxy_settings(
    state: State<'_, Arc<AppState>>,
    app_id: String,
    proxy_url: Option<String>,
) -> Result<String, String> {
    let clean_id = app_id.trim().to_ascii_lowercase();
    let cleaned_url = proxy_url
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(ref url) = cleaned_url {
        let disallowed = {
            let cfg = state.config.read();
            let api_p = if cfg.local_api_port == 0 { 18199 } else { cfg.local_api_port };
            let panel_p = if cfg.remote_panel.listen_port == 0 { 18198 } else { cfg.remote_panel.listen_port };
            vec![api_p, panel_p]
        };
        validate_loopback_proxy_url(url, &disallowed)?;
        let lower = url.to_ascii_lowercase();
        let sr_port = state.config.read().smart_router.listen_port;
        if lower.contains(":18100") || (sr_port > 0 && lower.contains(&format!(":{sr_port}"))) {
            let _ = enable_smart_router_for_local_client(&state).await?;
        }
    }
    let id_clone = clean_id.clone();
    let url_clone = cleaned_url.clone();
    let custom_clients = state.config.read().custom_ai_clients.clone();
    let (path, json_key) = tokio::task::spawn_blocking(move || {
        launcher::configure_ide_proxy_for_app(&id_clone, &custom_clients, url_clone.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    *state.cached_ai_apps.write() = None;
    if let Some(url) = cleaned_url {
        Ok(format!("已将代理 {url} 写入 {} ({json_key})", path.display()))
    } else {
        Ok(format!("已清除 {} 中的 {json_key}（恢复默认）", path.display()))
    }
}

#[tauri::command]
async fn refresh_running_app_radar(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<RunningAppRadarItem>, String> {
    *state.cached_running_app_radar.write() = None;
    *state.cached_ai_apps.write() = None;
    let cfg = state.config.read().clone();
    let mut anchor_ports: Vec<u16> = cfg
        .lines
        .iter()
        .filter(|l| !l.standby && l.local_port > 0)
        .map(|l| l.local_port)
        .collect();
    let sr_snap = state.gateway.smart_router_snapshot();
    if sr_snap.listening && sr_snap.listen_port > 0 {
        anchor_ports.push(sr_snap.listen_port);
    }
    for lease in state.agent_leases.list(&state.gateway) {
        if lease.lease_proxy_port > 0 {
            anchor_ports.push(lease.lease_proxy_port);
        }
    }
    let extra_specs = build_dynamic_radar_specs(&cfg);
    let disallowed_ports = build_disallowed_upstream_ports(&state, &cfg, &anchor_ports);
    let recent_pids = collect_recent_controlled_pids(&state);
    let exempt_cn = state.extension_pairing.summary().online;
    let api_port = cfg.local_api_port;
    let fresh = tokio::task::spawn_blocking(move || {
        scan_running_apps_extended(
            &extra_specs,
            &anchor_ports,
            &disallowed_ports,
            api_port,
            &recent_pids,
            exempt_cn,
        )
    })
    .await
    .map_err(|e| e.to_string())?;
    *state.cached_running_app_radar.write() = Some((Instant::now(), fresh.clone()));
    Ok(fresh)
}

#[tauri::command]
async fn audit_process_bypasses(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<ProcessBypassAudit>, String> {
    let cfg = state.config.read().clone();
    Ok(run_bypass_audit_cached(&state, &cfg, true).await)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn save_studio_settings(
    state: State<'_, Arc<AppState>>,
    language: Option<String>,
    theme: Option<String>,
    guard_enabled: Option<bool>,
    guard_interval_secs: Option<u64>,
    sentinel_interval_secs: Option<u64>,
    minimize_to_tray: Option<bool>,
    launch_at_login: Option<bool>,
    start_minimized: Option<bool>,
    reprobe_on_wake: Option<bool>,
    telemetry_enabled: Option<bool>,
    bypass_heavy_domains: Option<bool>,
    bypass_domains: Option<Vec<String>>,
    domain_guard_enabled: Option<bool>,
    rule_suggestions_enabled: Option<bool>,
    proxycheck_api_key: Option<String>,
    ipqs_api_key: Option<String>,
    upstream: Option<UpstreamSettings>,
    alerts: Option<AlertSettings>,
) -> Result<StudioConfig, String> {
    let upstream_patched = upstream.is_some();
    let (cfg, autostart_sync, upstream_changed) = {
        let mut live = state.config.write();
        let mut guard = live.clone();
        let prev_login = guard.launch_at_login;
        let prev_min = guard.start_minimized;

        if let Some(l) = language {
            guard.language = l;
        }
        if let Some(t) = theme {
            guard.theme = t;
        }
        if let Some(g) = guard_enabled {
            guard.guard_enabled = g;
        }
        if let Some(i) = guard_interval_secs {
            guard.guard_interval_secs = i.clamp(30, 3600);
        }
        if let Some(si) = sentinel_interval_secs {
            guard.sentinel_interval_secs = if si == 0 { 0 } else { si.clamp(15, 300) };
        }
        if let Some(m) = minimize_to_tray {
            guard.minimize_to_tray = m;
        }
        if let Some(l) = launch_at_login {
            guard.launch_at_login = l;
        }
        if let Some(sm) = start_minimized {
            guard.start_minimized = sm;
        }
        if let Some(rw) = reprobe_on_wake {
            guard.reprobe_on_wake = rw;
        }
        if let Some(te) = telemetry_enabled {
            guard.telemetry_enabled = te;
        }
        if let Some(bh) = bypass_heavy_domains {
            guard.bypass_heavy_domains = bh;
        }
        if let Some(bd) = bypass_domains {
            guard.bypass_domains = bd
                .into_iter()
                .map(|d| local_api::normalize_domain(&d))
                .filter(|d| !d.is_empty())
                .collect();
        }
        if let Some(dge) = domain_guard_enabled {
            guard.domain_guard_enabled = dge;
        }
        if let Some(rse) = rule_suggestions_enabled {
            guard.rule_suggestions_enabled = rse;
        }
        if let Some(pc) = proxycheck_api_key {
            let clean = pc.trim().to_owned();
            guard.proxycheck_api_key = (!clean.is_empty()).then_some(clean);
        }
        if let Some(iq) = ipqs_api_key {
            let clean = iq.trim().to_owned();
            guard.ipqs_api_key = (!clean.is_empty()).then_some(clean);
        }
        if let Some(u) = upstream {
            guard.upstream = u;
        }
        if let Some(a) = alerts {
            guard.alerts = a;
        }
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        let mut upstream_changed = false;
        if upstream_patched {
            upstream::clear_cached_loopback_proxy();
            let excluded = reserved_local_ports(&guard);
            let prev_effective = state.gateway.upstream();
            let (_, effective) =
                upstream::resolve_effective_upstream_with_exclusions(&guard.upstream, &excluded);
            if prev_effective != effective {
                begin_verifying_locked_lines(
                    &state,
                    &guard,
                    RecheckCause::UpstreamChanged,
                    "本地上游网关配置已更新，正在复核固定出口一致性…",
                );
                state.gateway.set_upstream(effective.clone());
                state.ssh_jump.set_upstream(effective);
                upstream_changed = true;
            }
        }
        let need_autostart_sync =
            guard.launch_at_login != prev_login || (guard.launch_at_login && guard.start_minimized != prev_min);
        let sync_tuple = if need_autostart_sync {
            Some((guard.launch_at_login, guard.start_minimized))
        } else {
            None
        };

        *live = guard;
        (live.clone(), sync_tuple, upstream_changed)
    };

    // Hot-update Domain Guard & Smart Router rules without restarting listeners or dropping tunnels
    state.sync_domain_guard_to_gateway(&cfg);
    state.sync_smart_router_rules_in_place();
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);

    if let Some((enabled, minimized)) = autostart_sync {
        autostart::apply_launch_at_login(enabled, minimized).map_err(|e| e.to_string())?;
    }

    if upstream_changed {
        let bg = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            let _ = run_upstream_check(&bg, false).await;
            run_sentinel_checks(&bg).await;
        });
    } else if upstream_patched {
        let bg = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            let _ = run_upstream_check(&bg, false).await;
            if has_verifying_lines(&bg) {
                run_sentinel_checks(&bg).await;
            }
        });
    }

    Ok(cfg)
}

#[tauri::command]
async fn check_upstream_health(state: State<'_, Arc<AppState>>) -> Result<UpstreamHealth, String> {
    let health = run_upstream_check(&state, true).await;
    if has_verifying_lines(&state) {
        let bg = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            run_sentinel_checks(&bg).await;
        });
    }
    Ok(health)
}

#[tauri::command]
async fn upsert_line(
    state: State<'_, Arc<AppState>>,
    line: FixedLineConfig,
    expected: Option<FixedLineConfig>,
) -> Result<StudioConfig, String> {
    upsert_line_inner(&state, line, expected.as_ref()).await
}

// A changed route must inherit the latch, never the old exit's observations.
fn locked_route_placeholder(line: &FixedLineConfig, old: Option<&ProbeReport>) -> ProbeReport {
    let mut pending = probe::pending_report(line, Utc::now(), "专线已锁定，待复核");
    pending.lock_triggered = true;
    pending.lock_message = old.and_then(|p| p.lock_message.clone());
    pending
}

async fn upsert_line_inner(
    state: &Arc<AppState>,
    mut line: FixedLineConfig,
    expected: Option<&FixedLineConfig>,
) -> Result<StudioConfig, String> {
    let (cfg, saved_id, saved_standby, saved_limit_mb, saved_cycle_limit_gb, spawn_edit_probe) = {
        let mut guard = state.config.write();
        if let Some(before) = expected
            && (line.id != before.id
                || !guard.lines.iter().any(|l| {
                    same_line_route(l, before)
                        && l.domain_guard == before.domain_guard
                        && l.lan_share == before.lan_share
                        && l.lan_username == before.lan_username
                        && l.lan_password == before.lan_password
                        && l.sticky_session == before.sticky_session
                }))
        {
            return Err("专线已被修改或移除，请刷新并重新编辑".into());
        }
        if line.id.trim().is_empty() {
            line.id = format!("line_{}", &Uuid::new_v4().simple().to_string()[..10]);
        }
        if line.domain_guard.mode == DomainGuardMode::StrictWhitelist {
            let has_valid_rule = line
                .domain_guard
                .rules
                .iter()
                .any(|r| !anchor_gateway::domain_guard::normalize_rule_pattern(r).is_empty());
            if !has_valid_rule {
                return Err(
                    "严格白名单模式请至少填写 1 条允许访问的域名或 IP 段，避免误封整条专线"
                        .to_owned(),
                );
            }
        }
        // Normalize tags (dedup + trim, max 6 tags per line)
        let mut norm_tags: Vec<String> = Vec::new();
        for t in &line.tags {
            let clean = t.trim();
            if !clean.is_empty()
                && !norm_tags.iter().any(|x| x.eq_ignore_ascii_case(clean))
                && norm_tags.len() < 6
            {
                norm_tags.push(clean.chars().take(24).collect());
            }
        }
        line.tags = norm_tags;
        if let Some(day) = line.billing_cycle_reset_day {
            line.billing_cycle_reset_day = Some(day.clamp(1, 31));
        }
        if line.standby {
            // Standby pool lines do not bind live business ports until promoted to active.
            line.local_port = 0;
            line.quota_paused = false;
        } else {
            let sr_port = if guard.smart_router.listen_port == 0 {
                anchor_gateway::DEFAULT_SMART_ROUTER_PORT
            } else {
                guard.smart_router.listen_port
            };
            let api_port = if guard.local_api_port == 0 {
                18199
            } else {
                guard.local_api_port
            };
            let panel_port = if guard.remote_panel.listen_port == 0 {
                18198
            } else {
                guard.remote_panel.listen_port
            };
            let reserved = [sr_port, api_port, panel_port];
            if line.local_port == 0 {
                line.local_port = storage::next_free_port_excluding(&guard.lines, &reserved);
            }
            if reserved.contains(&line.local_port) {
                return Err(format!(
                    "本地端口 :{} 为系统保留端口（智能总口/控制接口），请换用其他端口",
                    line.local_port
                ));
            }
            if guard.lines.iter().any(|existing| {
                existing.id != line.id
                    && !existing.standby
                    && existing.local_port == line.local_port
            }) {
                return Err(format!("本地端口 :{} 已被其他专线占用", line.local_port));
            }
        }
        if line.chain_mode == ChainMode::JumpChain
            && line.jump.is_none()
            && line
                .ssh_jump
                .as_ref()
                .is_none_or(|s| s.host.trim().is_empty())
        {
            return Err(
                "三跳白名单模式必须填写跳板代理（Jump VPS）地址或 OpenSSH 跳板配置".to_owned(),
            );
        }
        let previous = guard.lines.iter().find(|l| l.id == line.id);
        if let Some(prev) = previous {
            // The editor owns configuration, never the pause latch or lock baseline.
            line.manual_paused = prev.manual_paused;
            line.protection_mode = prev.protection_mode;
            line.locked_ip.clone_from(&prev.locked_ip);
            line.locked_country_code
                .clone_from(&prev.locked_country_code);
        }
        let quota_reason = (!line.standby)
            .then(|| active_quota_pause_violation(&line, &state.telemetry.read(), Utc::now()))
            .flatten();
        line.quota_paused = quota_reason.is_some();
        let changed = previous.is_none_or(|prev| !same_line_route(prev, &line));
        let verify = line.enabled
            && !line.standby
            && !line.manual_paused
            && !line.quota_paused
            && line.protection_mode != ProtectionMode::AlertOnly
            && changed;
        let spawn_probe = verify && previous.is_some();
        let mut next = guard.clone();
        if let Some(slot) = next.lines.iter_mut().find(|l| l.id == line.id) {
            line.created_at = slot.created_at.or(line.created_at);
            *slot = line.clone();
        } else {
            line.created_at.get_or_insert_with(Utc::now);
            next.lines.push(line.clone());
        }
        let locked = state.gateway.gate_state_of(&line.id) == Some(LineGateState::PausedByLock);
        if changed {
            let mut proofs = state.probes.write();
            let mut updated = proofs.clone();
            if locked {
                let pending = locked_route_placeholder(&line, proofs.get(&line.id));
                updated.insert(line.id.clone(), pending);
            } else {
                updated.remove(&line.id);
            }
            persist_config_and_probes(&guard, &next, &updated)?;
            *proofs = updated;
            state.site_probes.write().remove(&line.id);
        } else {
            storage::save_config(&next).map_err(|e| e.to_string())?;
        }
        *guard = next;
        if !locked {
            if line.standby || !line.enabled {
                if state.gateway.gate_state_of(&line.id).is_some() {
                    state.gateway.pause_line(
                        &line.id,
                        LineGateState::PausedManual,
                        "正在停用专线".into(),
                    );
                }
            } else if line.manual_paused || line.quota_paused {
                state.gateway.pause_line(
                    &line.id,
                    LineGateState::PausedManual,
                    quota_reason.unwrap_or_else(|| "已手动暂停该专线转发".to_owned()),
                );
            } else if changed {
                // A replaced or re-enabled listener must not inherit the previous route or pause.
                let reason = "专线配置已更新，正在重新绑定并核验出口";
                state
                    .gateway
                    .transition_manual_pause_to_verifying(&line.id, reason.into());
                state.gateway.begin_verifying_line(&line.id, reason.into());
            } else if state.gateway.gate_state_of(&line.id) == Some(LineGateState::PausedManual) {
                unpause_line_respecting_lock(state, &line, "配额恢复前正在实测复核固定出口一致性…");
            }
        }
        (
            guard.clone(),
            line.id,
            line.standby,
            line.daily_traffic_limit_mb,
            line.billing_cycle_limit_gb,
            spawn_probe,
        )
    };

    // Re-arm daily & billing-cycle traffic budget flags if the user raised or cleared limits
    {
        let mut tele = state.telemetry.write();
        let mut tele_dirty = false;
        if let Some(entry) = tele.daily_traffic_by_line.get_mut(&saved_id) {
            match saved_limit_mb.filter(|&m| m > 0) {
                Some(limit_mb) => {
                    let limit_bytes = limit_mb.saturating_mul(1024 * 1024);
                    let warn_bytes = limit_bytes.saturating_mul(80) / 100;
                    if entry.accumulated_bytes < limit_bytes && entry.paused_100 {
                        entry.paused_100 = false;
                        tele_dirty = true;
                    }
                    if entry.accumulated_bytes < warn_bytes && entry.warned_80 {
                        entry.warned_80 = false;
                        tele_dirty = true;
                    }
                }
                None if entry.paused_100 || entry.warned_80 => {
                    entry.paused_100 = false;
                    entry.warned_80 = false;
                    tele_dirty = true;
                }
                _ => {}
            }
        }
        if let Some(c_entry) = tele.cycle_traffic_by_line.get_mut(&saved_id) {
            match saved_cycle_limit_gb.filter(|g| g.is_finite() && *g > 0.0) {
                Some(limit_gb) => {
                    let limit_bytes = (limit_gb * 1024.0 * 1024.0 * 1024.0) as u64;
                    let warn_bytes = limit_bytes.saturating_mul(80) / 100;
                    if c_entry.accumulated_bytes < limit_bytes && c_entry.paused_100 {
                        c_entry.paused_100 = false;
                        tele_dirty = true;
                    }
                    if c_entry.accumulated_bytes < warn_bytes && c_entry.warned_80 {
                        c_entry.warned_80 = false;
                        tele_dirty = true;
                    }
                }
                None if c_entry.paused_100 || c_entry.warned_80 => {
                    c_entry.paused_100 = false;
                    c_entry.warned_80 = false;
                    tele_dirty = true;
                }
                _ => {}
            }
        }
        if tele_dirty {
            telemetry::save_telemetry_store(&tele);
        }
    }

    // Hot-update Domain Guard & Smart Router rules without restarting listeners or dropping tunnels
    state.sync_domain_guard_to_gateway(&cfg);
    state.sync_smart_router_rules_in_place();

    let saved_enabled = cfg
        .lines
        .iter()
        .find(|l| l.id == saved_id)
        .is_some_and(|l| l.enabled);
    if saved_standby || !saved_enabled {
        state.sticky_rolls.cancel_line(&saved_id);
        for lease_rec in state
            .agent_leases
            .release_for_line(&saved_id, &state.gateway)
        {
            state
                .tracked_workspaces
                .write()
                .remove(&lease_rec.workspace_id);
        }
    }
    state.refresh_app_router_cache(&cfg);
    state
        .sync_gateway_and_bridges()
        .await
        .map_err(|e| e.to_string())?;
    {
        let live = state.config.read();
        if let Some(line) = live.lines.iter().find(|l| l.id == saved_id)
            && line.protection_mode == ProtectionMode::AlertOnly
            && !line.manual_paused
            && !line.quota_paused
            && state.listener_matches(line)
            && cfg.lines.iter().any(|saved| same_probe_target(saved, line))
        {
            state.gateway.complete_verifying_line(&saved_id);
        }
    }
    if spawn_edit_probe {
        let bg = Arc::clone(state);
        tauri::async_runtime::spawn(async move {
            let _ = probe_single_line_internal(&bg, &saved_id).await;
        });
    }
    tray::refresh_tray_if_changed(state);
    maybe_auto_push_sync_dir(state);
    Ok(cfg)
}

// Do not let an isolated verification overwrite a drift observed while it was in flight.
fn newer_drift(state: &AppState, report: &ProbeReport) -> bool {
    state.probes.read().get(&report.line_id).is_some_and(|p| {
        p.lock_triggered && p.sentinel_checked_at.unwrap_or(p.probed_at) > report.probed_at
    })
}

// Each file is replaced atomically. If the second write fails, restore the previous
// config while its write lock is still held and before publishing the new route.
fn persist_config_and_probes(
    current: &StudioConfig,
    next: &StudioConfig,
    probes: &HashMap<String, ProbeReport>,
) -> Result<(), String> {
    storage::save_config(next).map_err(|e| e.to_string())?;
    if let Err(err) = storage::save_probes(probes) {
        storage::save_config(current)
            .map_err(|_| "体检记录写入失败，配置回滚失败，请检查磁盘空间和文件权限".to_owned())?;
        return Err(format!("体检记录写入失败，已保留原配置：{err}"));
    }
    Ok(())
}

fn commit_verified_exit(
    state: &AppState,
    original: &FixedLineConfig,
    report: &ProbeReport,
    epoch: u64,
    allow_unlock: bool,
    update: impl FnOnce(&mut FixedLineConfig),
) -> Result<StudioConfig, String> {
    let mut guard = state.config.write();
    let mut next = guard.clone();
    let target = next
        .lines
        .iter_mut()
        .find(|l| same_probe_target(l, original))
        .ok_or_else(|| "专线或锁定设置已变化，请重新复测".to_owned())?;
    if state.verification_epoch.load(Ordering::SeqCst) != epoch
        || target.manual_paused != original.manual_paused
        || newer_drift(state, report)
        || (!allow_unlock
            && state.gateway.gate_state_of(&target.id) == Some(LineGateState::PausedByLock))
    {
        return Err("专线暂停或网络状态已变化，已取消本次切换".into());
    }
    if !report.ok
        || report.rotation_detected
        || report.lock_triggered
        || report
            .exit_ip
            .as_deref()
            .is_none_or(|ip| ip.trim().is_empty())
        || (target.protection_mode != ProtectionMode::AlertOnly && !report.dual_source_match)
        || (target.protection_mode == ProtectionMode::RegionLock
            && report
                .country_code
                .as_deref()
                .is_none_or(|cc| cc.trim().is_empty()))
    {
        return Err("新出口证据不足，已保留原专线和锁定状态".into());
    }
    update(target);
    if target.protection_mode != ProtectionMode::AlertOnly || target.locked_ip.is_some() {
        target.locked_ip.clone_from(&report.exit_ip);
    }
    if report.country_code.is_some() {
        target.locked_country_code.clone_from(&report.country_code);
    }
    let paused = target.manual_paused || target.quota_paused;
    let changed = !same_line_route(target, original);
    let mut proofs = state.probes.write();
    let mut updated = proofs.clone();
    updated.insert(original.id.clone(), report.clone());
    if let Err(err) = persist_config_and_probes(&guard, &next, &updated) {
        state.gateway.pause_line(
            &original.id,
            LineGateState::PausedByLock,
            "无法保存新出口配置或体检结果，已停止转发".into(),
        );
        return Err(err);
    }
    if paused {
        state.gateway.pause_line(
            &original.id,
            LineGateState::PausedManual,
            "专线处于手动或流量配额暂停状态".into(),
        );
    } else if changed {
        state
            .gateway
            .begin_verifying_line(&original.id, "切换出口，正在更新本地监听".into());
    }
    *guard = next;
    *proofs = updated;
    Ok(guard.clone())
}

/// Atomic Zero-Disruption Smooth IP Swap (Keep Local Port & All Bindings):
/// Pre-verifies the new residential proxy on an ephemeral loopback port FIRST; only after
/// verification passes does it atomically swap `line.exit`, refresh locked baseline, and
/// restart that single line on the EXACT SAME `local_port`.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn replace_line_exit(
    state: State<'_, Arc<AppState>>,
    line_id: String,
    raw_proxy: Option<String>,
    exit: Option<ProxyEndpoint>,
    chain_mode: Option<ChainMode>,
    jump: Option<ProxyEndpoint>,
    provider_name: Option<String>,
    expires_at: Option<String>,
    monthly_cost_usd: Option<f64>,
) -> Result<(StudioConfig, ProbeReport), String> {
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let allow_unlock = state.gateway.gate_state_of(&line_id) == Some(LineGateState::PausedByLock);
    let existing = state
        .config
        .read()
        .lines
        .iter()
        .find(|l| l.id == line_id)
        .cloned()
        .ok_or_else(|| "未找到指定固定专线".to_owned())?;

    let new_exit = if let Some(ep) = exit {
        ep
    } else if let Some(raw) = raw_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
        storage::parse_single_proxy(raw)
            .map(|(ep, _)| ep)
            .ok_or_else(|| {
                "无法解析新代理地址，支持 socks5://user:pass@ip:port 或 ip:port:user:pass".to_owned()
            })?
    } else {
        return Err("请填写或粘贴新的住宅代理地址".to_owned());
    };

    let target_chain = chain_mode.unwrap_or(existing.chain_mode);
    // Keep `persisted_jump` strictly separate from any runtime loopback SSH bridge (`127.0.0.1:<port>`)
    // so `replace_line_exit` NEVER corrupts `config.json` with ephemeral bridge credentials!
    let persisted_jump = jump.clone().or_else(|| existing.jump.clone());
    let has_ssh_jump = existing
        .ssh_jump
        .as_ref()
        .is_some_and(|s| !s.host.trim().is_empty());
    if target_chain == ChainMode::JumpChain && persisted_jump.is_none() && !has_ssh_jump {
        return Err("三跳白名单模式缺少跳板代理配置".to_owned());
    }

    // Step 1: Isolate-probe the candidate exit on an ephemeral port before touching live line
    let temp_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| e.to_string())?;
    let temp_port = temp_listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(temp_listener);

    let temp_gw = GatewayManager::new();
    temp_gw.set_upstream(state.gateway.upstream());

    let (eff_existing, _ephem_ssh) = if target_chain == ChainMode::JumpChain
        && jump.is_none()
        && has_ssh_jump
    {
        let mut ssh_probe_src = existing.clone();
        ssh_probe_src.chain_mode = ChainMode::JumpChain;
        state
            .resolve_effective_line_with_ephemeral_ssh(&ssh_probe_src)
            .await?
    } else {
        (existing.clone(), None)
    };
    let switching_to_proxy_jump = jump.is_some();
    let probe_jump = jump.or_else(|| eff_existing.jump.clone());
    if target_chain == ChainMode::JumpChain && probe_jump.is_none() {
        return Err("三跳白名单模式缺少跳板代理配置".to_owned());
    }

    let mut temp_line = existing.clone();
    temp_line.local_port = temp_port;
    temp_line.chain_mode = target_chain;
    temp_line.jump = probe_jump.clone();
    temp_line.exit = new_exit.clone();

    temp_gw
        .sync_lines(vec![LineSpec {
            id: temp_line.id.clone(),
            name: temp_line.name.clone(),
            local_port: temp_port,
            enabled: true,
            chain_mode: target_chain,
            jump: probe_jump,
            exit: new_exit.clone(),
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .map_err(|e| e.to_string())?;

    let (mut report, _) = probe::probe_line_and_enforce(&temp_line, &temp_gw, true).await;
    temp_gw.shutdown_all();
    state.enrich_probe_report(&mut report).await;

    if !report.ok || report.exit_ip.is_none() {
        return Err(format!(
            "新住宅代理预检失败，已保持原专线（:{}）不受影响：{}",
            existing.local_port,
            report.error.unwrap_or_else(|| "出口不可达".to_owned())
        ));
    }
    if report.rotation_detected {
        return Err(format!(
            "新代理实测检出多源/双建连出口跳变（{}），疑似动态轮换代理而非固定静态 IP，已放弃替换并保持原专线不变",
            report.witness_ips.join(" / ")
        ));
    }
    if existing.protection_mode != ProtectionMode::AlertOnly && !report.dual_source_match {
        return Err(
            "新住宅代理双源出口 IP 不一致（未通过严格锁定核验），已放弃替换并保持原专线不变"
                .to_owned(),
        );
    }
    if existing.protection_mode == ProtectionMode::RegionLock
        && report
            .country_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        return Err(
            "新住宅代理预检未返回归属国家代码，无法完成地区锁定基准核验，已保持原专线不变"
                .to_owned(),
        );
    }

    let new_ip = report.exit_ip.clone().unwrap();
    let old_ip = existing.locked_ip.clone();
    report.line_id = line_id.clone();

    // Cancel any concurrent sticky roll on this line before committing the new exit
    state.sticky_rolls.cancel_line(&line_id);

    // Step 2: Atomically commit new exit on the exact same line_id & local_port
    let cfg = commit_verified_exit(&state, &existing, &report, epoch, allow_unlock, |target| {
        let next_sticky = match new_exit
            .username
            .as_deref()
            .and_then(sticky::detect_sticky_template)
        {
            Some(det) => {
                let mut base = target.sticky_session.clone().unwrap_or(model::StickySessionConfig {
                    enabled: false,
                    template_username: det.template_username.clone(),
                    ttl_mins: 30,
                    target_min_grade: "A".to_owned(),
                    max_roll_attempts: 6,
                    current_session_id: None,
                    started_at: None,
                });
                base.template_username = det.template_username;
                base.current_session_id = det.current_session_id;
                base.started_at = Some(Utc::now());
                Some(base)
            }
            None => None,
        };
        target.exit = new_exit;
        target.chain_mode = target_chain;
        target.jump = persisted_jump;
        if switching_to_proxy_jump || target_chain != ChainMode::JumpChain {
            target.ssh_jump = None;
        }
        target.sticky_session = next_sticky;
        if let Some(p) = provider_name.filter(|s| !s.trim().is_empty()) {
            target.provider_name = Some(p);
        }
        if let Some(exp) = expires_at.filter(|s| !s.trim().is_empty()) {
            target.expires_at = Some(exp);
        }
        if let Some(cost) = monthly_cost_usd {
            target.monthly_cost_usd = Some(cost);
        }
    })?;

    state
        .sync_gateway_and_bridges()
        .await
        .map_err(|e| e.to_string())?;
    if let Some(saved) = cfg.lines.iter().find(|l| l.id == line_id) {
        resume_verified_swap(&state, saved, epoch, allow_unlock);
    }
    state.record_probe_health(&report);
    state.site_probes.write().remove(&line_id);

    state.push_event(GuardEvent {
        id: Uuid::new_v4().to_string(),
        ts: Utc::now(),
        line_id: Some(line_id),
        line_name: existing.name,
        kind: "exit_replaced".to_owned(),
        severity: "ok".to_owned(),
        message: format!(
            "已保端口 (:{} ) 平滑更换固定出口至 {} ({} · {}分)，绑定的工作空间与 PAC 规则无需修改",
            existing.local_port, new_ip, report.grade, report.score
        ),
        detail: old_ip.map(|o| format!("{o} -> {new_ip}")),
    });
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);

    Ok((cfg, report))
}

#[tauri::command]
async fn batch_import_lines(
    state: State<'_, Arc<AppState>>,
    raw_text: String,
    chain_mode: ChainMode,
    standby: Option<bool>,
    preverified: Option<Vec<PreverifiedBatchImportItem>>,
) -> Result<(usize, StudioConfig), String> {
    let import_as_standby = standby.unwrap_or(false);
    let pv_list = preverified.unwrap_or_default();

    let (added, verify_ids, seeded_probes, cfg) = {
        let mut guard = state.config.write();
        let raw_parsed = storage::parse_batch_proxy_lines(
            &raw_text,
            &guard.lines,
            chain_mode,
            import_as_standby,
        );
        let mut parsed = Vec::with_capacity(raw_parsed.len());
        let mut verify_ids = Vec::new();
        let mut seeded_probes: Vec<(String, ProbeReport)> = Vec::new();

        for (trimmed, mut line) in raw_parsed {
            let matched_pv = pv_list
                .iter()
                .find(|pv| pv.raw_proxy.trim() == trimmed)
                .or_else(|| {
                    pv_list.iter().find(|pv| {
                        storage::parse_single_proxy(pv.raw_proxy.trim())
                            .is_some_and(|(ep, _)| ep == line.exit)
                    })
                });

            let mut freshly_verified = false;
            if let Some(pv) = matched_pv {
                let mut rep = pv.report.clone();
                rep.line_id = line.id.clone();
                if line.region_tag.trim().is_empty()
                    && let Some(cc) = rep
                        .country_code
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    line.region_tag = cc.to_ascii_uppercase();
                }
                if can_initialize_baseline(&rep) {
                    line.protection_mode = ProtectionMode::ExactIpLock;
                    line.locked_ip = rep.exit_ip.clone();
                    line.locked_country_code = rep.country_code.clone();
                    freshly_verified = fresh_verified_probe(&line, &rep);
                }
                seeded_probes.push((line.id.clone(), rep));
            }

            if !line.standby
                && line.enabled
                && !line.manual_paused
                && matches!(
                    line.protection_mode,
                    ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
                )
                && !freshly_verified
            {
                verify_ids.push(line.id.clone());
            }

            parsed.push(line);
        }

        let count = parsed.len();
        let mut next = guard.clone();
        next.lines.extend(parsed);
        storage::save_config(&next).map_err(|e| e.to_string())?;
        *guard = next;
        for id in &verify_ids {
            state.gateway.begin_verifying_line(id, "新导入专线正在执行首次出口核验…".into());
        }
        if !seeded_probes.is_empty() {
            let mut cache = state.probes.write();
            cache.extend(seeded_probes.iter().cloned());
            let _ = storage::save_probes(&cache);
        }
        (count, verify_ids, seeded_probes, guard.clone())
    };
    for (_, rep) in &seeded_probes {
        state.record_probe_health(rep);
    }
    state
        .sync_gateway_and_bridges()
        .await
        .map_err(|e| e.to_string())?;
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    if !verify_ids.is_empty() {
        let bg = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            for id in verify_ids {
                let _ = probe_single_line_internal(&bg, &id).await;
            }
        });
    }
    Ok((added, cfg))
}

fn cleanup_removed_line_runtime(state: &Arc<AppState>, line_id: &str) {
    state.sticky_rolls.cancel_line(line_id);
    let released = state.agent_leases.release_for_line(line_id, &state.gateway);
    if !released.is_empty() {
        let mut tracked = state.tracked_workspaces.write();
        for rec in released {
            tracked.remove(&rec.workspace_id);
        }
        *state.cached_bypass_audits.write() = None;
    }
    state.temp_routes.write().retain(|r| r.line_id != line_id);
    // The old listener is still running until sync_lines removes it.
    if state.gateway.gate_state_of(line_id) != Some(LineGateState::PausedByLock) {
        state.gateway.pause_line(line_id, LineGateState::PausedManual, "正在停用专线".into());
    }
}

#[tauri::command]
async fn delete_line(
    state: State<'_, Arc<AppState>>,
    line_id: String,
) -> Result<StudioConfig, String> {
    let cfg = {
        let mut guard = state.config.write();
        let mut next = guard.clone();
        next.lines.retain(|l| l.id != line_id);
        next.pac_rules.retain(|r| r.line_id != line_id);
        next.app_routes.retain(|r| r.line_id != line_id);
        storage::save_config(&next).map_err(|e| e.to_string())?;
        cleanup_removed_line_runtime(&state, &line_id);
        *guard = next;
        guard.clone()
    };
    state.probes.write().remove(&line_id);
    let _ = storage::save_probes(&state.probes.read());
    state.site_probes.write().remove(&line_id);
    {
        let mut health_guard = state.health.write();
        if health_guard.remove(&line_id).is_some() {
            let _ = health::save_health_store(&health_guard);
        }
    }
    state.sync_domain_guard_to_gateway(&cfg);
    state.refresh_app_router_cache(&cfg);
    state
        .sync_gateway_and_bridges()
        .await
        .map_err(|e| e.to_string())?;
    forget_removed_gates(&state, &[line_id]);
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

#[tauri::command]
async fn probe_line(
    state: State<'_, Arc<AppState>>,
    line_id: String,
) -> Result<ProbeReport, String> {
    probe_single_line_internal(&state, &line_id).await
}

#[tauri::command]
async fn probe_all_lines(
    state: State<'_, Arc<AppState>>,
) -> Result<HashMap<String, ProbeReport>, String> {
    // Refresh upstream health before probing so auto-failover Gate 2 never evaluates stale upstream status
    let _ = run_upstream_check(&state, false).await;
    Ok(probe_all_enabled_lines(&state).await)
}

#[tauri::command]
async fn toggle_line_lan_share(
    state: State<'_, Arc<AppState>>,
    line_id: String,
    enabled: bool,
    regenerate_password: Option<bool>,
) -> Result<StudioConfig, String> {
    let cfg = {
        let mut guard = state.config.write();
        let line = guard
            .lines
            .iter_mut()
            .find(|l| l.id == line_id)
            .ok_or_else(|| "未找到指定固定专线".to_owned())?;
        line.lan_share = enabled;
        if enabled {
            if line
                .lan_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                line.lan_username = Some("anchor".to_owned());
            }
            if regenerate_password == Some(true)
                || line
                    .lan_password
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
            {
                line.lan_password = Some(generate_lan_password());
            }
        }
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    state
        .sync_gateway_and_bridges()
        .await
        .map_err(|e| e.to_string())?;
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

#[tauri::command]
fn batch_set_lines_lock(
    state: State<'_, Arc<AppState>>,
    protection_mode: ProtectionMode,
) -> Result<(usize, StudioConfig), String> {
    let mut guard = state.config.write();
    let mut next = guard.clone();
    let probes = state.probes.read().clone();
    let mut to_resume = Vec::new();
    let mut to_lock: Vec<(String, String)> = Vec::new();
    let mut to_verify: Vec<String> = Vec::new();
    let mut updated = 0usize;
    for line in next.lines.iter_mut().filter(|l| l.enabled && !l.standby) {
        line.protection_mode = protection_mode;
        let last_p = probes.get(&line.id);
        if let Some(p) = last_p
            && can_initialize_baseline(p)
        {
            if line.locked_ip.is_none() && p.exit_ip.is_some() {
                line.locked_ip = p.exit_ip.clone();
            }
            if line.locked_country_code.is_none() && p.country_code.is_some() {
                line.locked_country_code = p.country_code.clone();
            }
        }
        if protection_mode == ProtectionMode::AlertOnly {
            if !line.manual_paused && !line.quota_paused {
                to_resume.push(line.id.clone());
            }
        } else if let Some(reason) = has_unconfirmed_drift_lock(line, last_p) {
            to_lock.push((line.id.clone(), reason));
        } else if !line.manual_paused && !line.quota_paused {
            let fresh = last_p.is_some_and(|p| fresh_verified_probe(line, p));
            if !fresh {
                to_verify.push(line.id.clone());
            }
        }
        updated += 1;
    }
    storage::save_config(&next).map_err(|e| e.to_string())?;
    *guard = next;
    let cfg = guard.clone();

    if !to_resume.is_empty() {
        let mut p_guard = state.probes.write();
        let mut p_dirty = false;
        for id in &to_resume {
            if let Some(rep) = p_guard.get_mut(id)
                && rep.lock_triggered
            {
                rep.lock_triggered = false;
                rep.lock_message = None;
                p_dirty = true;
            }
            if guard.lines.iter().any(|l| l.id == *id && state.listener_matches(l)) {
                state.gateway.resume_line(id);
            }
        }
        if p_dirty {
            let _ = storage::save_probes(&p_guard);
        }
    }
    for (id, reason) in to_lock {
        state
            .gateway
            .pause_line(&id, LineGateState::PausedByLock, reason);
    }
    if !to_verify.is_empty() {
        for id in &to_verify {
            state.gateway.begin_verifying_line(
                id,
                "已开启防漂移锁定，正在实测复核出口一致性…".to_owned(),
            );
        }
        let bg = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            run_sentinel_checks(&bg).await;
        });
    }
    drop(guard);
    maybe_auto_push_sync_dir(&state);
    Ok((updated, cfg))
}

#[tauri::command]
async fn probe_line_sites(
    state: State<'_, Arc<AppState>>,
    line_id: String,
    suite: String,
    custom_urls: Option<Vec<String>>,
) -> Result<Vec<SiteCheckResult>, String> {
    let line = state
        .config
        .read()
        .lines
        .iter()
        .find(|l| l.id == line_id)
        .cloned()
        .ok_or_else(|| "未找到指定固定专线".to_owned())?;
    if line.standby || line.local_port == 0 {
        return Err("所选条目位于热备池（未分配本地端口），请先激活或顶替至正式专线后再拨测目标网站".to_owned());
    }
    if !line.enabled {
        return Err("该专线当前未启用，请先启用".to_owned());
    }
    if let Some(snap) = state
        .gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == line.id)
        && snap.gate_state != LineGateState::Active
    {
        return Err(format!(
            "专线「{}」处于熔断/暂停状态，无法发起目标站直通拨测",
            line.name
        ));
    }
    let extra = custom_urls.unwrap_or_default();
    let mut results = site_probe::probe_targets_via_local_port(line.local_port, &suite, &extra).await;
    if results.is_empty() {
        return Err("未找到匹配的目标拨测站点".to_owned());
    }
    if state.gateway.has_active_domain_guard(&line.id) {
        for r in &mut results {
            let blocked_direct =
                state
                    .gateway
                    .domain_guard_blocks(&line.id, &local_api::normalize_domain(&r.url));
            let blocked_on_redirect = r.detail.contains("403")
                && (r.detail.to_ascii_lowercase().contains("tunnel")
                    || r.detail.to_ascii_lowercase().contains("proxy"));
            if r.status == "unreachable" && (blocked_direct || blocked_on_redirect) {
                r.status = "blocked".to_owned();
                r.http_status = Some(403);
                r.unlock_tier = Some("blocked".to_owned());
                r.detail = "HTTP 403 · 本机专线域名防火墙已拦截".to_owned();
            }
        }
    }
    let line_still_exists = state.config.read().lines.iter().any(|l| l.id == line_id);
    if !line_still_exists {
        return Ok(results);
    }
    let is_single = suite.trim().to_ascii_lowercase().starts_with("single:");
    if is_single {
        let merged = {
            let mut guard = state.site_probes.write();
            let entry = guard.entry(line_id.clone()).or_default();
            for item in results {
                if let Some(existing) = entry.iter_mut().find(|e| e.id == item.id) {
                    *existing = item;
                } else {
                    entry.push(item);
                }
            }
            entry.clone()
        };
        maybe_submit_asn_radar_sites_pulse(&state, &line_id);
        return Ok(merged);
    }
    state
        .site_probes
        .write()
        .insert(line_id.clone(), results.clone());
    maybe_submit_asn_radar_sites_pulse(&state, &line_id);
    Ok(results)
}

#[tauri::command]
async fn probe_adhoc_sites(
    state: State<'_, Arc<AppState>>,
    raw_proxy: String,
    chain_mode: ChainMode,
    suite: String,
    custom_urls: Option<Vec<String>>,
) -> Result<Vec<SiteCheckResult>, String> {
    let (endpoint, label) = storage::parse_single_proxy(&raw_proxy).ok_or_else(|| {
        "无法解析代理地址，支持 socks5://user:pass@ip:port 或 ip:port:user:pass".to_owned()
    })?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| e.to_string())?;
    let temp_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);

    let temp_gw = GatewayManager::new();
    let (up_settings, excluded_ports) = {
        let cfg_r = state.config.read();
        (cfg_r.upstream.clone(), reserved_local_ports(&cfg_r))
    };
    let (_, effective_up) =
        upstream::resolve_effective_upstream_with_exclusions(&up_settings, &excluded_ports);
    temp_gw.set_upstream(effective_up);

    temp_gw
        .sync_lines(vec![LineSpec {
            id: "adhoc_sites".to_owned(),
            name: label.unwrap_or_else(|| format!("{}:{}", endpoint.host, endpoint.port)),
            local_port: temp_port,
            enabled: true,
            chain_mode,
            jump: None,
            exit: endpoint,
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .map_err(|e| e.to_string())?;

    let extra = custom_urls.unwrap_or_default();
    let results = site_probe::probe_targets_via_local_port(temp_port, &suite, &extra).await;
    temp_gw.shutdown_all();
    Ok(results)
}

fn merge_pac_rules(
    rules: &mut Vec<PacRule>,
    domains: Vec<String>,
    line_id: String,
    note: Option<String>,
    only_missing: bool,
    preset_id: Option<String>,
) -> usize {
    let mut count = 0;
    let note = note.unwrap_or_default();
    let clean_preset = preset_id
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty());
    let is_custom_group = clean_preset
        .as_deref()
        .is_some_and(|p| p.starts_with("site-custom-"));
    for domain in domains {
        if let Some(rule) = rules
            .iter_mut()
            .find(|r| local_api::normalize_domain(&r.domain).eq_ignore_ascii_case(&domain))
        {
            if only_missing {
                continue;
            }
            rule.line_id.clone_from(&line_id);
            rule.enabled = true;
            if !note.is_empty() {
                rule.note.clone_from(&note);
            }
            if let Some(ref pid) = clean_preset {
                // Custom site groups must NEVER steal ownership of a pre-existing manual rule.
                if !is_custom_group || rule.preset_id.is_some() {
                    rule.preset_id = Some(pid.clone());
                }
            } else {
                rule.preset_id = None;
            }
        } else {
            rules.push(PacRule {
                id: format!("pac_{}", &Uuid::new_v4().simple().to_string()[..8]),
                domain,
                line_id: line_id.clone(),
                enabled: true,
                note: note.clone(),
                preset_id: clean_preset.clone(),
            });
        }
        count += 1;
    }
    count
}

#[tauri::command]
fn batch_upsert_pac_rules(
    state: State<'_, Arc<AppState>>,
    domains: Vec<String>,
    line_id: String,
    note: Option<String>,
    only_missing: Option<bool>,
    preset_id: Option<String>,
) -> Result<(usize, StudioConfig), String> {
    let cleaned: Vec<String> = domains
        .into_iter()
        .map(|d| local_api::normalize_domain(&d))
        .filter(|d| !d.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Err("请至少提供一个有效域名".to_owned());
    }
    let only_miss = only_missing.unwrap_or(false);
    let mut guard = state.config.write();
    if !guard.lines.iter().any(|l| l.id == line_id && !l.standby) {
        return Err("目标专线已不存在或为热备".to_owned());
    }
    let mut next = guard.clone();
    if !only_miss {
        let bound_set: std::collections::HashSet<String> =
            cleaned.iter().map(|d| d.to_ascii_lowercase()).collect();
        next.smart_router
            .direct_domains
            .retain(|d| !bound_set.contains(&local_api::normalize_domain(d).to_ascii_lowercase()));
        next.bypass_domains
            .retain(|d| !bound_set.contains(&local_api::normalize_domain(d).to_ascii_lowercase()));
    }
    let count = merge_pac_rules(&mut next.pac_rules, cleaned, line_id, note, only_miss, preset_id);
    storage::save_config(&next).map_err(|e| e.to_string())?;
    *guard = next;
    let next_cfg = guard.clone();
    drop(guard);
    state.sync_smart_router_rules_in_place();
    maybe_auto_push_sync_dir(&state);
    Ok((count, next_cfg))
}

#[tauri::command]
fn set_line_lock_baseline(
    state: State<'_, Arc<AppState>>,
    line_id: String,
    protection_mode: ProtectionMode,
    locked_ip: Option<String>,
    locked_country_code: Option<String>,
) -> Result<StudioConfig, String> {
    let mut guard = state.config.write();
    let mut next = guard.clone();
    let last_probe = state.probes.read().get(&line_id).cloned();
    let (cfg, should_resume, drift_lock_reason, should_verify) = {
        let line = next
            .lines
            .iter_mut()
            .find(|l| l.id == line_id)
            .ok_or_else(|| "未找到指定专线".to_owned())?;
        let baseline = last_probe.as_ref().filter(|p| can_initialize_baseline(p));
        if (locked_ip != line.locked_ip
            && (line.locked_ip.is_some() || locked_ip != baseline.and_then(|p| p.exit_ip.clone())))
            || (locked_country_code != line.locked_country_code
                && (line.locked_country_code.is_some()
                    || locked_country_code != baseline.and_then(|p| p.country_code.clone())))
        {
            return Err("体检结果已变化或未通过多源核验，请重新体检".into());
        }
        line.protection_mode = protection_mode;
        line.locked_ip = locked_ip;
        line.locked_country_code = locked_country_code;
        let resume = !line.standby
            && protection_mode == ProtectionMode::AlertOnly
            && !line.manual_paused
            && !line.quota_paused;
        let lock_reason = if !line.standby && protection_mode != ProtectionMode::AlertOnly {
            has_unconfirmed_drift_lock(line, last_probe.as_ref())
        } else {
            None
        };
        let fresh = last_probe.as_ref().is_some_and(|p| fresh_verified_probe(line, p));
        let verify = line.enabled
            && !line.standby
            && !line.manual_paused
            && !line.quota_paused
            && protection_mode != ProtectionMode::AlertOnly
            && lock_reason.is_none()
            && !fresh;
        storage::save_config(&next).map_err(|e| e.to_string())?;
        *guard = next;
        (guard.clone(), resume, lock_reason, verify)
    };
    if should_resume {
        {
            let mut p_guard = state.probes.write();
            if let Some(rep) = p_guard.get_mut(&line_id)
                && rep.lock_triggered
            {
                rep.lock_triggered = false;
                rep.lock_message = None;
                let _ = storage::save_probes(&p_guard);
            }
        }
        if guard.lines.iter().any(|l| l.id == line_id && state.listener_matches(l)) {
            state.gateway.resume_line(&line_id);
        }
    } else if let Some(reason) = drift_lock_reason {
        state
            .gateway
            .pause_line(&line_id, LineGateState::PausedByLock, reason);
    } else if should_verify {
        state.gateway.begin_verifying_line(
            &line_id,
            "已开启防漂移锁定，正在实测复核出口一致性…".to_owned(),
        );
        let bg = Arc::clone(&state);
        let verify_id = line_id.clone();
        tauri::async_runtime::spawn(async move {
            let _ = probe_single_line_internal(&bg, &verify_id).await;
        });
    }
    drop(guard);
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

/// Atomic Exit-Swap & Resume (Strict Zero-Leak Verification):
/// Keeps the live fixed port Fail-Closed (`PausedByLock`) throughout verification by probing on an
/// isolated ephemeral loopback port FIRST; lifts the live Kill-Switch ONLY after dual-source exit
/// verification succeeds and the new baseline is persisted to disk.
#[tauri::command]
async fn confirm_exit_swap_and_resume(
    state: State<'_, Arc<AppState>>,
    line_id: String,
) -> Result<ProbeReport, String> {
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let line = state
        .config
        .read()
        .lines
        .iter()
        .find(|l| l.id == line_id)
        .cloned()
        .ok_or_else(|| "未找到指定专线".to_owned())?;

    let temp_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| e.to_string())?;
    let temp_port = temp_listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(temp_listener);

    let temp_gw = GatewayManager::new();
    temp_gw.set_upstream(state.gateway.upstream());

    let (mut temp_line, _ephem_ssh) = state
        .resolve_effective_line_with_ephemeral_ssh(&line)
        .await?;
    temp_line.local_port = temp_port;

    temp_gw
        .sync_lines(vec![LineSpec {
            id: temp_line.id.clone(),
            name: temp_line.name.clone(),
            local_port: temp_port,
            enabled: true,
            chain_mode: temp_line.chain_mode,
            jump: temp_line.jump.clone(),
            exit: temp_line.exit.clone(),
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .map_err(|e| e.to_string())?;

    let (mut report, _) = probe::probe_line_and_enforce(&temp_line, &temp_gw, true).await;
    temp_gw.shutdown_all();
    state.enrich_probe_report(&mut report).await;
    report.line_id = line_id.clone();

    if !report.dual_source_match {
        return Err("复测未通过多源一致核验，已保持原锁定状态".into());
    }
    let cfg = commit_verified_exit(&state, &line, &report, epoch, true, |target| {
        target.locked_ip.clone_from(&report.exit_ip);
        target.manual_paused = false;
    })?;
    if let Some(saved) = cfg.lines.iter().find(|l| l.id == line_id) {
        if !state.listener_matches(saved) {
            state.sync_gateway_and_bridges().await.map_err(|e| e.to_string())?;
        }
        resume_verified_swap(&state, saved, epoch, true);
    }
    state.record_probe_health(&report);
    state.site_probes.write().remove(&line_id);
    state.push_event(GuardEvent {
        id: Uuid::new_v4().to_string(),
        ts: Utc::now(),
        line_id: Some(line_id),
        line_name: line.name,
        kind: "resumed".to_owned(),
        severity: "ok".to_owned(),
        message: "已在隔离端口核验新固定出口并保存锁定基准".into(),
        detail: None,
    });
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    Ok(report)
}

#[tauri::command]
fn toggle_line_pause(
    state: State<'_, Arc<AppState>>,
    line_id: String,
    paused: bool,
) -> Result<Vec<LineRuntimeSnapshot>, String> {
    toggle_line_pause_internal(&state, &line_id, paused)
}

pub(crate) fn toggle_line_pause_internal(
    state: &Arc<AppState>,
    line_id: &str,
    paused: bool,
) -> Result<Vec<LineRuntimeSnapshot>, String> {
    let mut guard = state.config.write();
    if state.gateway.gate_state_of(line_id) == Some(LineGateState::PausedByLock) {
        return Err(
            "该专线已触发防漂移熔断保护，请先点击「复测并确认更换出口」解除锁定，不可直接手动切换"
                .to_owned(),
        );
    }
    let last_probe = state.probes.read().get(line_id).cloned();

    let line = guard
        .lines
        .iter_mut()
        .find(|l| l.id == line_id)
        .ok_or_else(|| "未找到指定专线".to_owned())?;
    if line.standby {
        return Err("热备池条目未分配本地端口，无需手动暂停或恢复".to_owned());
    }
    if let Some(reason) = has_unconfirmed_drift_lock(line, last_probe.as_ref()) {
        state
            .gateway
            .pause_line(line_id, LineGateState::PausedByLock, reason);
        return Err(
            "该专线处于未解除的防漂移锁定状态，请先点击「复测并确认更换出口」后再恢复".to_owned(),
        );
    }
    let was_quota_paused = line.quota_paused;
    if !paused {
        if let Some(quota_err) =
            active_quota_pause_violation(line, &state.telemetry.read(), Utc::now())
        {
            return Err(quota_err);
        }
        line.quota_paused = false;
    }
    let was_paused = line.manual_paused;
    line.manual_paused = paused;
    let saved = line.clone();
    if paused {
        state.gateway.pause_line(
            line_id,
            LineGateState::PausedManual,
            "已手动暂停该专线转发".into(),
        );
    }
    if let Err(e) = storage::save_config(&guard) {
        if !paused && let Some(line) = guard.lines.iter_mut().find(|l| l.id == line_id) {
            line.manual_paused = was_paused;
            line.quota_paused = was_quota_paused;
        }
        return Err(e.to_string());
    }
    if !paused {
        unpause_line_respecting_lock(state, &saved, "恢复转发前正在复核固定出口一致性…");
    }
    drop(guard);
    tray::refresh_tray_if_changed(state);
    maybe_auto_push_sync_dir(state);
    Ok(state.gateway.snapshots())
}

#[tauri::command]
fn upsert_workspace(
    state: State<'_, Arc<AppState>>,
    mut ws: WorkspaceConfig,
) -> Result<StudioConfig, String> {
    let cfg = {
        let mut guard = state.config.write();
        if ws.id.trim().is_empty() {
            ws.id = format!("ws_{}", &Uuid::new_v4().simple().to_string()[..10]);
            ws.created_at = Utc::now();
        }
        if ws.cdp_enabled && ws.cdp_port.is_none_or(|p| p < 1024) {
            ws.cdp_port = Some(launcher::allocate_free_cdp_port(
                &guard.workspaces,
                Some(&ws.id),
            ));
        }
        if let Some(active) = state.agent_leases.has_active_lease_for_workspace(&ws.id)
            && (active.line_id != ws.line_id || ws.kind != model::WorkspaceKind::Browser)
        {
            return Err("请先结束工作空间租借，再更改专线或工作空间类型".into());
        }
        let mut next = guard.clone();
        if let Some(slot) = next.workspaces.iter_mut().find(|w| w.id == ws.id) {
            *slot = ws;
        } else {
            next.workspaces.push(ws);
        }
        storage::save_config(&next).map_err(|e| e.to_string())?;
        *guard = next;
        guard.clone()
    };
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

#[tauri::command]
async fn delete_workspace(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
) -> Result<StudioConfig, String> {
    let ws_lock = state.workspace_fs_lock(&workspace_id);
    let _ws_guard = ws_lock.lock().await;
    let profile_dir = storage::profiles_dir()
        .ok()
        .map(|d| d.join(&workspace_id));
    if state.is_workspace_running(&workspace_id)
        || profile_dir
            .as_ref()
            .is_some_and(|d| snapshots::has_browser_profile_lock(d))
    {
        return Err("请先关闭正在运行的隔离浏览器窗口，再删除该工作空间".to_owned());
    }
    if let Some(active_lease) = state
        .agent_leases
        .has_active_lease_for_workspace(&workspace_id)
    {
        let _ = state
            .agent_leases
            .release(&active_lease.lease_id, &state.gateway);
    }
    let cfg = {
        let mut guard = state.config.write();
        guard.workspaces.retain(|w| w.id != workspace_id);
        guard
            .mcp_control
            .allowed_workspace_ids
            .retain(|id| id != &workspace_id);
        for scene in &mut guard.scenes {
            scene.workspace_ids.retain(|id| id != &workspace_id);
        }
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    state.tracked_workspaces.write().remove(&workspace_id);
    state.cached_profile_footprints.write().remove(&workspace_id);
    drop(_ws_guard);
    state.workspace_fs_locks.write().remove(&workspace_id);

    let ws_id_clean = workspace_id.clone();
    if !ws_id_clean.is_empty()
        && !ws_id_clean.contains('/')
        && !ws_id_clean.contains('\\')
        && !ws_id_clean.contains("..")
    {
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(p_root) = storage::profiles_dir() {
                let p_dir = p_root.join(&ws_id_clean);
                if p_dir.exists() {
                    let _ = std::fs::remove_dir_all(&p_dir);
                }
                let cmd_file = p_root.join(format!("{ws_id_clean}.command"));
                if cmd_file.is_file() {
                    let _ = std::fs::remove_file(&cmd_file);
                }
            }
            if let Ok(s_dir) = storage::data_dir().map(|d| d.join("workspace-snapshots").join(&ws_id_clean))
                && s_dir.exists()
            {
                let _ = std::fs::remove_dir_all(&s_dir);
            }
        })
        .await;
    }

    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

#[tauri::command]
async fn launch_workspace(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
) -> Result<String, String> {
    launch_workspace_internal(&state, &workspace_id).await
}

#[tauri::command]
fn create_workspace_shortcut(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
) -> Result<String, String> {
    let guard = state.config.read();
    let ws = guard
        .workspaces
        .iter()
        .find(|w| w.id == workspace_id)
        .ok_or_else(|| "未找到该工作空间".to_owned())?;
    let line = guard
        .lines
        .iter()
        .find(|l| l.id == ws.line_id)
        .ok_or_else(|| "该工作空间绑定的固定专线不存在".to_owned())?;
    if line.standby || line.local_port == 0 {
        return Err("所绑定的条目位于热备池（未分配本地端口），请先激活或顶替至正式专线".to_owned());
    }
    let probe = state.probes.read().get(&line.id).cloned();
    launcher::create_desktop_shortcut(ws, line, probe.as_ref()).map_err(|e| e.to_string())
}

#[tauri::command]
async fn clear_workspace_cache(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
) -> Result<u64, String> {
    let fs_lock = state.workspace_fs_lock(&workspace_id);
    let _fs_guard = fs_lock.lock().await;
    let ws_id = workspace_id.clone();
    let freed = tokio::task::spawn_blocking(move || launcher::clear_workspace_cache(&ws_id))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    state.cached_profile_footprints.write().remove(&workspace_id);
    Ok(freed)
}

#[tauri::command]
fn open_workspace_profile_dir(workspace_id: String) -> Result<String, String> {
    launcher::open_workspace_profile_dir(&workspace_id).map_err(|e| e.to_string())
}

async fn refresh_provider_catalog_inner(
    state: &Arc<AppState>,
    force: bool,
) -> (ProviderCatalog, bool) {
    let _refresh_guard = if force {
        state.catalog_refresh_lock.lock().await
    } else {
        if !state.catalog.read().is_stale() {
            return (state.catalog.read().catalog.clone(), true);
        }
        match state.catalog_refresh_lock.try_lock() {
            Ok(g) => g,
            Err(_) => return (state.catalog.read().catalog.clone(), true),
        }
    };

    let (etag, last_modified) = {
        let guard = state.catalog.read();
        (guard.etag.clone(), guard.last_modified.clone())
    };
    let (_, upstream_pair) = upstream::resolve_effective_upstream(&state.config.read().upstream);
    let mut fallback_proxies = Vec::new();
    if let Some(p) = upstream_pair.primary {
        fallback_proxies.push(p);
    }
    if let Some(b) = upstream_pair.backup {
        fallback_proxies.push(b);
    }

    let outcome = providers::fetch_remote_conditional(
        if force { None } else { etag.as_deref() },
        if force { None } else { last_modified.as_deref() },
        &fallback_proxies,
    )
    .await;

    let (snapshot, changed, network_ok) = {
        let mut guard = state.catalog.write();
        guard.last_checked = Some(Instant::now());
        match outcome {
            providers::FetchOutcome::Updated {
                catalog,
                etag: next_etag,
                last_modified: next_lm,
            } => {
                let next_cat = *catalog;
                let changed = guard.catalog != next_cat;
                guard.catalog = next_cat;
                guard.etag = next_etag;
                guard.last_modified = next_lm;
                guard.fetched_at = Some(Utc::now().to_rfc3339());
                providers::persist_runtime_cache(&guard);
                (guard.catalog.clone(), changed, true)
            }
            providers::FetchOutcome::NotModified => (guard.catalog.clone(), false, true),
            providers::FetchOutcome::Failed => (guard.catalog.clone(), false, false),
        }
    };

    if changed && let Some(app) = state.app_handle.read().as_ref() {
        let _ = app.emit("catalog-updated", &snapshot);
    }

    (snapshot, network_ok)
}

#[tauri::command]
async fn get_provider_catalog(
    state: State<'_, Arc<AppState>>,
    force: Option<bool>,
) -> Result<ProviderCatalog, String> {
    let st = Arc::clone(&state);
    if force.unwrap_or(false) {
        let (cat, network_ok) = refresh_provider_catalog_inner(&st, true).await;
        if !network_ok {
            return Err("无法连接更新与目录服务器，请检查网络连接或本机上网通道后重试".to_owned());
        }
        return Ok(cat);
    }
    // Stale-while-revalidate: return cached catalog immediately (0ms),
    // and silently refresh in background if TTL has elapsed.
    let current = st.catalog.read().catalog.clone();
    if st.catalog.read().is_stale() {
        let bg = Arc::clone(&st);
        tauri::async_runtime::spawn(async move {
            let _ = refresh_provider_catalog_inner(&bg, false).await;
        });
    }
    Ok(current)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalRoutingPresetsResponse {
    path: String,
    exists: bool,
    presets: Option<providers::RemoteRoutingPresets>,
}

fn local_routing_presets_path() -> Result<std::path::PathBuf, String> {
    storage::data_dir()
        .map(|d| d.join("routing_presets.local.json"))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_local_routing_presets() -> Result<LocalRoutingPresetsResponse, String> {
    let path = local_routing_presets_path()?;
    if !path.is_file() {
        return Ok(LocalRoutingPresetsResponse {
            path: path.display().to_string(),
            exists: false,
            presets: None,
        });
    }
    let raw = std::fs::read_to_string(&path).map_err(|e| format!("读取本地规则库失败: {e}"))?;
    let parsed: providers::RemoteRoutingPresets =
        serde_json::from_str(&raw).map_err(|e| format!("本地规则库 JSON 格式有误: {e}"))?;
    Ok(LocalRoutingPresetsResponse {
        path: path.display().to_string(),
        exists: true,
        presets: Some(providers::sanitize_routing_presets(parsed)),
    })
}

#[tauri::command]
fn save_local_routing_presets(
    state: State<'_, Arc<AppState>>,
    presets: providers::RemoteRoutingPresets,
) -> Result<LocalRoutingPresetsResponse, String> {
    let path = local_routing_presets_path()?;
    let cleaned = providers::sanitize_routing_presets(presets);
    let body = serde_json::to_string_pretty(&cleaned).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &body).map_err(|e| e.to_string())?;
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;

    let resp = LocalRoutingPresetsResponse {
        path: path.display().to_string(),
        exists: true,
        presets: Some(cleaned),
    };
    if let Some(app) = state.app_handle.read().as_ref() {
        let _ = app.emit("routing-presets-updated", &resp);
    }
    Ok(resp)
}

#[tauri::command]
fn open_local_routing_presets_file() -> Result<String, String> {
    let path = local_routing_presets_path()?;
    if !path.is_file() {
        let starter = providers::RemoteRoutingPresets {
            version: Some(Utc::now().format("%Y-%m-%d.local").to_string()),
            updated_at: Some(Utc::now().to_rfc3339()),
            site_presets: vec![providers::SiteRoutingPresetPatch {
                id: "site-claude".to_owned(),
                category: Some("ai".to_owned()),
                name_zh: Some("Claude / Anthropic".to_owned()),
                name_en: Some("Claude / Anthropic".to_owned()),
                desc_zh: Some("网页、Console、Claude Code 与官方 IP 段全覆盖".to_owned()),
                desc_en: Some("Claude web, platform, CLI & official IPv4 CIDRs".to_owned()),
                icon_id: Some("claude-web".to_owned()),
                badge_bg: Some("#D97757".to_owned()),
                badge_fg: Some("#FFFFFF".to_owned()),
                short_code: Some("CL".to_owned()),
                domains: vec![
                    "claude.ai".to_owned(),
                    "claude.com".to_owned(),
                    "anthropic.com".to_owned(),
                    "claudeusercontent.com".to_owned(),
                    "160.79.104.0/23".to_owned(),
                    "153.61.224.0/22".to_owned(),
                ],
                hidden: false,
            }],
            app_presets: vec![],
            heavy_bypass_domains: vec![],
        };
        if let Ok(json) = serde_json::to_string_pretty(&starter) {
            let _ = std::fs::write(&path, json);
        }
    }

    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{}", path.display()))
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg("-R").arg(&path).spawn();
    }
    Ok(path.display().to_string())
}

#[tauri::command]
fn upsert_pac_rule(
    state: State<'_, Arc<AppState>>,
    domain: String,
    line_id: String,
    note: Option<String>,
) -> Result<StudioConfig, String> {
    let clean = local_api::normalize_domain(&domain);
    if clean.is_empty() {
        return Err("请输入有效域名、单个 IP 或 IPv4 网段（例如 chatgpt.com 或 203.0.113.0/24）".to_owned());
    }
    let mut guard = state.config.write();
    let mut next = guard.clone();
    next.smart_router
        .direct_domains
        .retain(|d| !local_api::normalize_domain(d).eq_ignore_ascii_case(&clean));
    next.bypass_domains
        .retain(|d| !local_api::normalize_domain(d).eq_ignore_ascii_case(&clean));
    if let Some(existing) = next
        .pac_rules
        .iter_mut()
        .find(|r| local_api::normalize_domain(&r.domain).eq_ignore_ascii_case(&clean))
    {
        existing.line_id = line_id;
        existing.enabled = true;
        existing.preset_id = None;
        if let Some(n) = note {
            existing.note = n;
        }
    } else {
        next.pac_rules.push(PacRule {
            id: format!("pac_{}", &Uuid::new_v4().simple().to_string()[..8]),
            domain: clean,
            line_id,
            enabled: true,
            note: note.unwrap_or_default(),
            preset_id: None,
        });
    }
    storage::save_config(&next).map_err(|e| e.to_string())?;
    *guard = next;
    let next_cfg = guard.clone();
    drop(guard);
    state.sync_smart_router_rules_in_place();
    maybe_auto_push_sync_dir(&state);
    Ok(next_cfg)
}

#[tauri::command]
fn batch_delete_pac_rules(
    state: State<'_, Arc<AppState>>,
    domains: Vec<String>,
    source_preset_id: Option<String>,
) -> Result<(usize, StudioConfig), String> {
    let targets: std::collections::HashSet<String> = domains
        .into_iter()
        .map(|d| local_api::normalize_domain(&d))
        .filter(|d| !d.is_empty())
        .collect();
    if targets.is_empty() {
        return Ok((0, state.config.read().clone()));
    }
    let clean_source = source_preset_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let custom_owner_only = clean_source
        .as_deref()
        .filter(|id| id.starts_with("site-custom-"));
    let mut guard = state.config.write();
    let mut next = guard.clone();
    let before = next.pac_rules.len();
    next.pac_rules.retain(|r| {
        if !targets.contains(&local_api::normalize_domain(&r.domain)) {
            return true;
        }
        if let Some(owner) = custom_owner_only {
            return r.preset_id.as_deref() != Some(owner);
        }
        false
    });
    let removed = before.saturating_sub(next.pac_rules.len());
    if removed > 0 {
        storage::save_config(&next).map_err(|e| e.to_string())?;
        *guard = next;
    }
    let next_cfg = guard.clone();
    drop(guard);
    if removed > 0 {
        state.sync_smart_router_rules_in_place();
        maybe_auto_push_sync_dir(&state);
    }
    Ok((removed, next_cfg))
}

#[tauri::command]
fn delete_pac_rule(
    state: State<'_, Arc<AppState>>,
    rule_id: String,
) -> Result<StudioConfig, String> {
    let mut guard = state.config.write();
    let mut next = guard.clone();
    let before = next.pac_rules.len();
    next.pac_rules.retain(|r| r.id != rule_id);
    if next.pac_rules.len() != before {
        storage::save_config(&next).map_err(|e| e.to_string())?;
        *guard = next;
    }
    let next_cfg = guard.clone();
    drop(guard);
    if next_cfg.pac_rules.len() != before {
        state.sync_smart_router_rules_in_place();
        maybe_auto_push_sync_dir(&state);
    }
    Ok(next_cfg)
}

#[tauri::command]
fn get_pac_script(state: State<'_, Arc<AppState>>) -> String {
    let cfg = state.config.read().clone();
    let active_temp = state.active_temp_routes();
    let sr_snap = state.gateway.smart_router_snapshot();
    let sr_port = sr_snap.listening.then_some(sr_snap.listen_port);
    local_api::render_pac_script_full(&cfg, &active_temp, sr_port)
}

#[tauri::command]
fn write_project_env(
    state: State<'_, Arc<AppState>>,
    project_dir: String,
    line_id: String,
) -> Result<String, String> {
    let guard = state.config.read();
    let line = guard
        .lines
        .iter()
        .find(|l| l.id == line_id)
        .ok_or_else(|| "未找到指定固定专线".to_owned())?;
    if line.standby || line.local_port == 0 {
        return Err("所选条目位于热备池（未分配本地端口），请先激活或选择正式固定专线".to_owned());
    }
    project::write_project_env_files(&project_dir, line).map_err(|e| e.to_string())
}

/// Ad-hoc Residential IP Acceptance Probe: verifies ANY pasted proxy string on a temporary
/// loopback port without adding it to the user's saved port pool.
#[tauri::command]
async fn probe_adhoc_proxy(
    state: State<'_, Arc<AppState>>,
    raw_proxy: String,
    chain_mode: ChainMode,
) -> Result<ProbeReport, String> {
    let (endpoint, label) = storage::parse_single_proxy(&raw_proxy).ok_or_else(|| {
        "无法解析代理地址，支持 socks5://user:pass@ip:port 或 ip:port:user:pass".to_owned()
    })?;

    let probe_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| e.to_string())?;
    let temp_port = probe_listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(probe_listener);

    let temp_gw = GatewayManager::new();
    let settings = state.config.read().upstream.clone();
    let (_, effective_up) = upstream::resolve_effective_upstream(&settings);
    temp_gw.set_upstream(effective_up);

    let temp_line = FixedLineConfig {
        id: "adhoc_accept".to_owned(),
        name: label.unwrap_or_else(|| format!("{}:{}", endpoint.host, endpoint.port)),
        region_tag: String::new(),
        local_port: temp_port,
        enabled: true,
        chain_mode,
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
        standby: false,
        domain_guard: anchor_gateway::LineDomainGuard::default(),
        sticky_session: None,
        auto_failover_standby: false,
        failover_consecutive_threshold: 3,
        created_at: None,
        note: String::new(),
    };

    temp_gw
        .sync_lines(vec![LineSpec {
            id: temp_line.id.clone(),
            name: temp_line.name.clone(),
            local_port: temp_port,
            enabled: true,
            chain_mode,
            jump: None,
            exit: temp_line.exit.clone(),
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .map_err(|e| e.to_string())?;

    let (mut report, _) = probe::probe_line_and_enforce(&temp_line, &temp_gw, true).await;
    temp_gw.shutdown_all();
    state.enrich_probe_report(&mut report).await;
    Ok(report)
}

#[tauri::command]
async fn test_alert_webhook(
    state: State<'_, Arc<AppState>>,
    alerts_cfg: AlertSettings,
) -> Result<String, String> {
    let upstream_fallbacks = alerts::collect_upstream_fallbacks(&state.gateway.upstream());
    alerts::send_alert(
        &alerts_cfg,
        "远程告警测试通知",
        "AnchorIP Studio 远程监控通道已连通（本通道仅推送状态元数据，绝不上传任何代理凭据或浏览记录）。",
        "ok",
        true,
        &upstream_fallbacks,
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok("测试告警发送成功，请查看对应群聊或接收端".to_owned())
}

#[tauri::command]
fn export_backup_bundle(
    state: State<'_, Arc<AppState>>,
    passphrase: String,
) -> Result<String, String> {
    let cfg = state.config.read().clone();
    backup::export_encrypted_backup(&cfg, &passphrase).map_err(|e| e.to_string())
}

fn decode_backup_config(bundle_json: &str, passphrase: &str) -> Result<StudioConfig, String> {
    let mut restored =
        backup::import_encrypted_backup(bundle_json, passphrase).map_err(|e| e.to_string())?;
    // Portable backups serialize the in-memory config. Disk prefix strings here are literal data.
    if restored.api_token.trim().is_empty() {
        restored.api_token = format!("ast_{}", Uuid::new_v4().simple());
    }
    Ok(restored)
}

#[tauri::command]
async fn import_backup_bundle(
    state: State<'_, Arc<AppState>>,
    bundle_json: String,
    passphrase: String,
) -> Result<StudioConfig, String> {
    let mut restored = decode_backup_config(&bundle_json, &passphrase)?;
    // Clear foreign-OS file paths that do not exist on this machine so imported workspaces/SSH
    // configs don't fail unpredictably across Windows <-> macOS migrations.
    for ws in &mut restored.workspaces {
        if let Some(ref p) = ws.custom_browser_path
            && !std::path::Path::new(p.trim()).is_file()
        {
            ws.custom_browser_path = None;
        }
    }
    for line in &mut restored.lines {
        if let Some(ref mut ssh) = line.ssh_jump
            && let Some(ref kp) = ssh.key_path
            && !std::path::Path::new(kp.trim()).is_file()
        {
            ssh.key_path = None;
        }
    }
    restored.ai_client_paths.retain(|_, p| std::path::Path::new(p.trim()).exists());
    let removed = commit_imported_config(&state, &mut restored, None)?;
    *state.cached_ai_apps.write() = None;
    *state.cached_running_app_radar.write() = None;
    for line in &restored.lines {
        state.sticky_rolls.cancel_line(&line.id);
    }
    state.temp_routes.write().clear();
    state.sync_domain_guard_to_gateway(&restored);
    state.refresh_app_router_cache(&restored);
    state.agent_leases.release_all(&state.gateway);
    state.tracked_workspaces.write().clear();
    let _ = state
        .remote_panel
        .sync_listener(
            Arc::clone(&state),
            restored.remote_panel.enabled,
            restored.remote_panel.listen_port,
        )
        .await;
    let _ = register_panic_hotkey_handler(&state, restored.panic_hotkey.as_deref());
    state
        .sync_gateway_and_bridges()
        .await
        .map_err(|e| e.to_string())?;

    let needs_verify_probe = finish_imported_config(&state, &removed);
    #[cfg(not(debug_assertions))]
    {
        let _ = autostart::apply_launch_at_login(restored.launch_at_login, restored.start_minimized);
    }
    tray::refresh_tray_if_changed(&state);
    if needs_verify_probe {
        let bg = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            let _ = probe_all_enabled_lines(&bg).await;
        });
    }
    Ok(restored)
}

#[tauri::command]
fn generate_diagnostic_report(state: State<'_, Arc<AppState>>) -> String {
    let cfg = state.config.read().clone();
    let up = state.upstream_health.read().clone();
    let probes = state.probes.read().clone();
    let events = state.events.read().clone();
    backup::build_redacted_diagnostic_report(&cfg, up.as_ref(), &probes, &events)
}

#[tauri::command]
fn upsert_app_route(
    state: State<'_, Arc<AppState>>,
    mut route: AppRouteBinding,
) -> Result<(StudioConfig, AppRouterStatus), String> {
    if route.executable_name.trim().is_empty() {
        return Err("请填写应用可执行文件名（例如 Telegram.exe）".to_owned());
    }
    let mut guard = state.config.write();
    if route.id.trim().is_empty() {
        route.id = format!("app_{}", &Uuid::new_v4().simple().to_string()[..8]);
    }
    if let Some(slot) = guard.app_routes.iter_mut().find(|r| r.id == route.id) {
        *slot = route;
    } else {
        guard.app_routes.push(route);
    }
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    let status = app_router::sync_app_router_config(&guard.app_routes, &guard.lines)
        .map_err(|e| e.to_string())?;
    *state.cached_app_router.write() = Some(status.clone());
    Ok((guard.clone(), status))
}

#[tauri::command]
fn delete_app_route(
    state: State<'_, Arc<AppState>>,
    route_id: String,
) -> Result<(StudioConfig, AppRouterStatus), String> {
    let mut guard = state.config.write();
    guard.app_routes.retain(|r| r.id != route_id);
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    let status = app_router::sync_app_router_config(&guard.app_routes, &guard.lines)
        .map_err(|e| e.to_string())?;
    *state.cached_app_router.write() = Some(status.clone());
    Ok((guard.clone(), status))
}

#[tauri::command]
fn clear_guard_events(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.events.write().clear();
    storage::save_events(&[]).map_err(|e| e.to_string())
}

#[tauri::command]
fn clear_connection_records(state: State<'_, Arc<AppState>>) {
    state.harvest_traffic_ledger();
    state.gateway.clear_closed_connections();
}

#[tauri::command]
async fn close_active_connection(state: State<'_, Arc<AppState>>, conn_id: String) -> Result<bool, String> {
    let closed = state.gateway.close_connection(conn_id.trim());
    if closed {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    state.harvest_traffic_ledger();
    Ok(closed)
}

#[tauri::command]
async fn close_all_active_connections(
    state: State<'_, Arc<AppState>>,
    line_id: Option<String>,
) -> Result<usize, String> {
    let clean_line = line_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");
    let count = state.gateway.close_all_active_connections(clean_line);
    if count > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    state.harvest_traffic_ledger();
    Ok(count)
}

#[tauri::command]
fn reset_traffic_ledger(
    state: State<'_, Arc<AppState>>,
    scope: String,
) -> traffic_ledger::TrafficLedgerSnapshot {
    let all = state
        .gateway
        .recent_connections(anchor_gateway::manager::MAX_RECENT_CONNECTIONS);
    state.traffic_ledger.write().reset(scope.trim(), &all)
}

pub(crate) fn evaluate_workspace_risk_for_state(
    state: &Arc<AppState>,
    workspace_id: &str,
) -> telemetry::AssociationRiskCheck {
    let cfg = state.config.read().clone();
    let probes = state.probes.read().clone();
    let active_listening: std::collections::HashSet<String> = state
        .gateway
        .snapshots()
        .into_iter()
        .filter(|s| s.listening && s.gate_state == LineGateState::Active)
        .map(|s| s.line_id)
        .collect();
    let unavailable: std::collections::HashSet<String> = cfg
        .lines
        .iter()
        .filter(|l| l.standby || l.local_port == 0 || !active_listening.contains(&l.id))
        .map(|l| l.id.clone())
        .collect();
    let store = state.telemetry.read();
    telemetry::evaluate_workspace_association_risk(
        &store,
        &cfg,
        &probes,
        &unavailable,
        workspace_id,
        Utc::now(),
    )
}

#[tauri::command]
fn check_workspace_association_risk(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
) -> telemetry::AssociationRiskCheck {
    evaluate_workspace_risk_for_state(&state, &workspace_id)
}

#[tauri::command]
async fn export_workspace_bundle(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
    passphrase: String,
) -> Result<String, String> {
    let fs_lock = state.workspace_fs_lock(&workspace_id);
    let _fs_guard = fs_lock.lock().await;
    let (ws, line_name) = {
        let cfg = state.config.read();
        let ws = cfg
            .workspaces
            .iter()
            .find(|w| w.id == workspace_id)
            .cloned()
            .ok_or_else(|| "未找到该工作空间".to_owned())?;
        let ln = cfg
            .lines
            .iter()
            .find(|l| l.id == ws.line_id)
            .map(|l| l.name.clone());
        (ws, ln)
    };
    let profile_dir = launcher::workspace_profile_dir(&ws.id).map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        backup::export_encrypted_workspace_bundle(&ws, line_name, &profile_dir, &passphrase)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn import_workspace_bundle(
    state: State<'_, Arc<AppState>>,
    bundle_json: String,
    passphrase: String,
    target_line_id: Option<String>,
) -> Result<(WorkspaceConfig, usize, StudioConfig), String> {
    let profiles_root = storage::profiles_dir().map_err(|e| e.to_string())?;
    let resolved_line_id = {
        let cfg = state.config.read();
        target_line_id
            .filter(|id| {
                !id.trim().is_empty()
                    && cfg
                        .lines
                        .iter()
                        .any(|l| l.id == *id && !l.standby && l.local_port > 0)
            })
            .or_else(|| {
                cfg.lines
                    .iter()
                    .find(|l| !l.standby && l.local_port > 0)
                    .map(|l| l.id.clone())
            })
            .ok_or_else(|| {
                "请先在固定 IP 池添加至少一条正式固定专线（非热备池），再导入隔离工作空间"
                    .to_owned()
            })?
    };

    let (mut ws, file_count) = backup::import_encrypted_workspace_bundle(
        &bundle_json,
        &passphrase,
        &profiles_root,
        &resolved_line_id,
    )
    .map_err(|e| e.to_string())?;

    if let Some(ref custom_path) = ws.custom_browser_path
        && !std::path::Path::new(custom_path.trim()).is_file()
    {
        ws.custom_browser_path = None;
    }

    let next_cfg = {
        let mut guard = state.config.write();
        let reserved = reserved_local_ports(&guard);
        let port_conflicts = ws.cdp_port.is_some_and(|p| {
            p < 1024
                || reserved.contains(&p)
                || guard.workspaces.iter().any(|w| w.cdp_port == Some(p))
        });
        if port_conflicts || (ws.cdp_enabled && ws.cdp_port.is_none()) {
            ws.cdp_port = Some(launcher::allocate_free_cdp_port_excluding(
                &guard.workspaces,
                Some(&ws.id),
                &reserved,
            ));
        }
        guard.workspaces.push(ws.clone());
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    Ok((ws, file_count, next_cfg))
}

#[tauri::command]
fn export_rule_pack(
    state: State<'_, Arc<AppState>>,
    name: String,
    description: String,
) -> Result<String, String> {
    let cfg = state.config.read().clone();
    backup::export_shareable_rule_pack(&cfg, &name, &description).map_err(|e| e.to_string())
}

#[tauri::command]
fn import_rule_pack(
    state: State<'_, Arc<AppState>>,
    pack_json: String,
    target_line_id: String,
) -> Result<(usize, usize, StudioConfig), String> {
    let pack = backup::parse_rule_pack(&pack_json).map_err(|e| e.to_string())?;
    let mut guard = state.config.write();
    if !guard
        .lines
        .iter()
        .any(|l| l.id == target_line_id && !l.standby && l.local_port > 0)
    {
        return Err("请选择要绑定规则包的目标正式固定专线（不可绑定热备池条目）".to_owned());
    }

    let mut dom_added = 0usize;
    for raw_dom in pack.domains {
        let clean = local_api::normalize_domain(&raw_dom);
        if clean.is_empty() {
            continue;
        }
        dom_added += 1;
        if let Some(existing) = guard
            .pac_rules
            .iter_mut()
            .find(|r| r.domain.eq_ignore_ascii_case(&clean))
        {
            existing.line_id = target_line_id.clone();
            existing.enabled = true;
            existing.note = pack.name.clone();
        } else {
            guard.pac_rules.push(PacRule {
                id: format!("pac_{}", &Uuid::new_v4().simple().to_string()[..8]),
                domain: clean,
                line_id: target_line_id.clone(),
                enabled: true,
                note: pack.name.clone(),
                preset_id: None,
            });
        }
    }

    let mut app_added = 0usize;
    for app in pack.apps {
        let exe = app.executable_name.trim().to_owned();
        if exe.is_empty() {
            continue;
        }
        app_added += 1;
        if let Some(existing) = guard
            .app_routes
            .iter_mut()
            .find(|a| a.executable_name.eq_ignore_ascii_case(&exe))
        {
            existing.line_id = target_line_id.clone();
            existing.enabled = true;
        } else {
            guard.app_routes.push(AppRouteBinding {
                id: format!("app_{}", &Uuid::new_v4().simple().to_string()[..8]),
                app_name: app.app_name,
                executable_name: exe,
                line_id: target_line_id.clone(),
                include_children: app.include_children,
                enabled: true,
            });
        }
    }

    for bd in pack.bypass_domains {
        let clean = local_api::normalize_domain(&bd);
        if !clean.is_empty()
            && !guard
                .bypass_domains
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&clean))
        {
            guard.bypass_domains.push(clean);
        }
    }

    storage::save_config(&guard).map_err(|e| e.to_string())?;
    let next_cfg = guard.clone();
    drop(guard);
    state.refresh_app_router_cache(&next_cfg);
    state.sync_smart_router_rules_in_place();
    maybe_auto_push_sync_dir(&state);
    Ok((dom_added, app_added, next_cfg))
}

#[tauri::command]
fn add_bypass_domain(
    state: State<'_, Arc<AppState>>,
    domain: String,
) -> Result<StudioConfig, String> {
    let clean = local_api::normalize_domain(&domain);
    if clean.is_empty() {
        return Err("请输入有效域名".to_owned());
    }
    let (next_cfg, changed) = {
        let mut guard = state.config.write();
        let mut added = false;
        if !guard
            .bypass_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&clean))
        {
            let mut next = guard.clone();
            next.bypass_domains.push(clean);
            storage::save_config(&next).map_err(|e| e.to_string())?;
            *guard = next;
            added = true;
        }
        (guard.clone(), added)
    };
    if changed {
        state.sync_smart_router_rules_in_place();
        maybe_auto_push_sync_dir(&state);
    }
    Ok(next_cfg)
}

#[tauri::command]
fn remove_direct_domains(
    state: State<'_, Arc<AppState>>,
    domains: Vec<String>,
) -> Result<Vec<String>, String> {
    let targets: std::collections::HashSet<String> = domains
        .iter()
        .map(|d| anchor_gateway::domain_guard::normalize_rule_pattern(d).to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if targets.is_empty() {
        return Ok(state.config.read().smart_router.direct_domains.clone());
    }
    let (next_direct, changed) = {
        let mut guard = state.config.write();
        let mut next = guard.clone();
        let before = next.smart_router.direct_domains.len();
        next.smart_router.direct_domains.retain(|d| {
            let norm = anchor_gateway::domain_guard::normalize_rule_pattern(d).to_ascii_lowercase();
            !targets.contains(&norm) && !targets.contains(&d.trim().to_ascii_lowercase())
        });
        let did_change = next.smart_router.direct_domains.len() != before;
        if did_change {
            storage::save_config(&next).map_err(|e| e.to_string())?;
            *guard = next;
        }
        (guard.smart_router.direct_domains.clone(), did_change)
    };
    if changed {
        state.sync_smart_router_rules_in_place();
        maybe_auto_push_sync_dir(&state);
    }
    Ok(next_direct)
}

#[tauri::command]
fn remove_bypass_domain(
    state: State<'_, Arc<AppState>>,
    domain: String,
) -> Result<StudioConfig, String> {
    let clean = local_api::normalize_domain(&domain);
    let (next_cfg, changed) = {
        let mut guard = state.config.write();
        let mut next = guard.clone();
        let before = next.bypass_domains.len();
        next.bypass_domains
            .retain(|d| !local_api::normalize_domain(d).eq_ignore_ascii_case(&clean));
        let did_change = next.bypass_domains.len() != before;
        if did_change {
            storage::save_config(&next).map_err(|e| e.to_string())?;
            *guard = next;
        }
        (guard.clone(), did_change)
    };
    if changed {
        state.sync_smart_router_rules_in_place();
        maybe_auto_push_sync_dir(&state);
    }
    Ok(next_cfg)
}

/// Computes monotonic byte delta across first tick, midnight rollover, and listener restarts
/// without losing any transferred bytes. Returns `(accumulated_bytes, warned_80, paused_100, delta, dirty)`.
pub(crate) fn record_daily_gateway_bytes(
    entry: &mut telemetry::DailyLineTraffic,
    today_utc: &str,
    cur_gw_bytes: u64,
) -> (u64, bool, bool, u64, bool) {
    let delta = if cur_gw_bytes >= entry.last_gateway_bytes {
        cur_gw_bytes - entry.last_gateway_bytes
    } else {
        cur_gw_bytes
    };
    if entry.day != today_utc {
        *entry = telemetry::DailyLineTraffic {
            day: today_utc.to_owned(),
            last_gateway_bytes: cur_gw_bytes,
            accumulated_bytes: delta,
            warned_80: false,
            paused_100: false,
        };
        (entry.accumulated_bytes, entry.warned_80, entry.paused_100, delta, true)
    } else {
        let dirty = delta > 0 || entry.last_gateway_bytes != cur_gw_bytes;
        if dirty {
            entry.accumulated_bytes = entry.accumulated_bytes.saturating_add(delta);
            entry.last_gateway_bytes = cur_gw_bytes;
        }
        (entry.accumulated_bytes, entry.warned_80, entry.paused_100, delta, dirty)
    }
}

/// Evaluates whether `line` is currently at or over 100% of an active auto-pause traffic quota.
/// Returns `Some(user_facing_error)` when still over limit, or `None` when `< 100%` of both limits.
pub(crate) fn active_quota_pause_violation(
    line: &FixedLineConfig,
    tele: &telemetry::TelemetryStore,
    now_utc: DateTime<Utc>,
) -> Option<String> {
    if tele.ledger_unreadable
        && ((line.pause_on_traffic_limit && line.daily_traffic_limit_mb.is_some_and(|m| m > 0))
            || (line.pause_on_cycle_limit && line.billing_cycle_limit_gb.is_some_and(|g| g > 0.0)))
    {
        return Some("流量账本无法读取，请检查或恢复 telemetry.json 后重启".into());
    }
    let today_utc = now_utc.format("%Y-%m-%d").to_string();
    if line.pause_on_traffic_limit
        && let Some(limit_mb) = line.daily_traffic_limit_mb.filter(|&m| m > 0)
    {
        let limit_bytes = limit_mb.saturating_mul(1024 * 1024);
        let used = tele
            .daily_traffic_by_line
            .get(&line.id)
            .filter(|d| d.day == today_utc)
            .map(|d| d.accumulated_bytes)
            .unwrap_or(0);
        if used >= limit_bytes {
            return Some(format!(
                "该专线今日流量已达限额上限（{} MB），请先在专线设置中调高或清空每日流量限额后再恢复转发",
                limit_mb
            ));
        }
    }
    if line.pause_on_cycle_limit
        && let Some(limit_gb) = line
            .billing_cycle_limit_gb
            .filter(|g| g.is_finite() && *g > 0.0)
    {
        let limit_bytes = (limit_gb * 1024.0 * 1024.0 * 1024.0) as u64;
        let reset_day = line.billing_cycle_reset_day.unwrap_or(1).clamp(1, 31);
        let cycle_key = telemetry::compute_billing_cycle_start(now_utc, reset_day)
            .format("%Y-%m-%d")
            .to_string();
        let used = tele
            .cycle_traffic_by_line
            .get(&line.id)
            .filter(|c| c.cycle_key == cycle_key)
            .map(|c| c.accumulated_bytes)
            .unwrap_or(0);
        if used >= limit_bytes {
            return Some(format!(
                "该专线本计费周期流量已达配额上限（{:.2} GB），请先在专线设置中调高或清空周期流量配额后再恢复转发",
                limit_gb
            ));
        }
    }
    None
}

fn check_daily_traffic_budgets(state: &Arc<AppState>) {
    let now_utc = Utc::now();
    let today_utc = now_utc.format("%Y-%m-%d").to_string();
    let lines = state.config.read().lines.clone();
    let snapshots = state.gateway.snapshots();
    let mut events_to_fire: Vec<GuardEvent> = Vec::new();
    let mut reconcile = false;
    let mut dirty = false;

    {
        let mut tele = state.telemetry.write();
        for snap in &snapshots {
            let cur_gw_bytes = snap.bytes_up.saturating_add(snap.bytes_down);
            let (daily_accumulated, daily_warned, daily_paused, delta) = {
                let entry = tele
                    .daily_traffic_by_line
                    .entry(snap.line_id.clone())
                    .or_default();
                let (acc, w80, p100, d, entry_dirty) =
                    record_daily_gateway_bytes(entry, &today_utc, cur_gw_bytes);
                if entry_dirty {
                    dirty = true;
                }
                (acc, w80, p100, d)
            };

            if let Some(line) = lines.iter().find(|l| l.id == snap.line_id) {
                // 1. Daily MB budget check
                if let Some(limit_mb) = line.daily_traffic_limit_mb.filter(|&m| m > 0) {
                    let limit_bytes = limit_mb.saturating_mul(1024 * 1024);
                    let warn_bytes = limit_bytes.saturating_mul(80) / 100;
                    if daily_accumulated >= limit_bytes && !daily_paused {
                        if let Some(entry) = tele.daily_traffic_by_line.get_mut(&snap.line_id) {
                            entry.paused_100 = true;
                            entry.warned_80 = true;
                        }
                        dirty = true;
                        let msg = format!(
                            "今日流量已达限额上限（{} MB），{}防止按量计费住宅 IP 超支！",
                            limit_mb,
                            if line.pause_on_traffic_limit {
                                "已自动暂停转发"
                            } else {
                                "请及时排查耗流进程以"
                            }
                        );
                        events_to_fire.push(GuardEvent {
                            id: Uuid::new_v4().to_string(),
                            ts: now_utc,
                            line_id: Some(line.id.clone()),
                            line_name: line.name.clone(),
                            kind: "traffic_budget_exceeded".to_owned(),
                            severity: "error".to_owned(),
                            message: msg,
                            detail: None,
                        });
                    } else if daily_accumulated >= warn_bytes && !daily_warned {
                        if let Some(entry) = tele.daily_traffic_by_line.get_mut(&snap.line_id) {
                            entry.warned_80 = true;
                        }
                        dirty = true;
                        events_to_fire.push(GuardEvent {
                            id: Uuid::new_v4().to_string(),
                            ts: now_utc,
                            line_id: Some(line.id.clone()),
                            line_name: line.name.clone(),
                            kind: "traffic_budget_warn".to_owned(),
                            severity: "warn".to_owned(),
                            message: format!(
                                "今日流量已消耗超过 80%（限额 {} MB），可在「流量与监控」查看耗流 Top 5 网站。",
                                limit_mb
                            ),
                            detail: None,
                        });
                    }
                }

                // 2. Billing-cycle (monthly) GB budget check — reuses the EXACT same `delta`
                // so restarts never double-count and Feb 28/29 reset days clamp cleanly.
                let reset_day = line.billing_cycle_reset_day.unwrap_or(1).clamp(1, 31);
                let cycle_start = telemetry::compute_billing_cycle_start(now_utc, reset_day);
                let cycle_key = cycle_start.format("%Y-%m-%d").to_string();
                let c_entry = tele
                    .cycle_traffic_by_line
                    .entry(snap.line_id.clone())
                    .or_default();
                if c_entry.cycle_key != cycle_key {
                    *c_entry = telemetry::CycleLineTraffic {
                        cycle_key: cycle_key.clone(),
                        cycle_start_date: cycle_key,
                        accumulated_bytes: delta,
                        warned_80: false,
                        paused_100: false,
                    };
                    dirty = true;
                } else if delta > 0 {
                    c_entry.accumulated_bytes = c_entry.accumulated_bytes.saturating_add(delta);
                    dirty = true;
                }

                if let Some(limit_gb) = line
                    .billing_cycle_limit_gb
                    .filter(|g| g.is_finite() && *g > 0.0)
                {
                    let limit_bytes = (limit_gb * 1024.0 * 1024.0 * 1024.0) as u64;
                    let warn_bytes = limit_bytes.saturating_mul(80) / 100;
                    if c_entry.accumulated_bytes >= limit_bytes && !c_entry.paused_100 {
                        c_entry.paused_100 = true;
                        c_entry.warned_80 = true;
                        dirty = true;
                        let msg = format!(
                            "本计费周期累计流量已达配额上限（{:.2} GB），{}防止套餐超额扣费！",
                            limit_gb,
                            if line.pause_on_cycle_limit {
                                "已自动暂停转发"
                            } else {
                                "请及时续费或扩容流量以"
                            }
                        );
                        events_to_fire.push(GuardEvent {
                            id: Uuid::new_v4().to_string(),
                            ts: now_utc,
                            line_id: Some(line.id.clone()),
                            line_name: line.name.clone(),
                            kind: "traffic_budget_exceeded".to_owned(),
                            severity: "error".to_owned(),
                            message: msg,
                            detail: None,
                        });
                    } else if c_entry.accumulated_bytes >= warn_bytes && !c_entry.warned_80 {
                        c_entry.warned_80 = true;
                        dirty = true;
                        events_to_fire.push(GuardEvent {
                            id: Uuid::new_v4().to_string(),
                            ts: now_utc,
                            line_id: Some(line.id.clone()),
                            line_name: line.name.clone(),
                            kind: "traffic_budget_warn".to_owned(),
                            severity: "warn".to_owned(),
                            message: format!(
                                "本计费周期累计流量已超过 80%（配额 {:.2} GB），可在「固定 IP 池」查看剩余天数预测。",
                                limit_gb
                            ),
                            detail: None,
                        });
                    }
                }
            }
        }

        // Notification deduplication flags do not control whether traffic may flow.
        for line in &lines {
            if !line.standby && line.quota_paused != active_quota_pause_violation(line, &tele, now_utc).is_some() {
                reconcile = true;
                break;
            }
        }
        if dirty {
            telemetry::save_telemetry_store(&tele);
        }
    }

    if reconcile {
        let mut cfg = state.config.write();
        let mut changed = false;
        for line in cfg.lines.iter_mut().filter(|l| !l.standby) {
            let reason = active_quota_pause_violation(line, &state.telemetry.read(), Utc::now());
            if line.quota_paused == reason.is_some() {
                continue;
            }
            line.quota_paused = reason.is_some();
            changed = true;
            if state.gateway.gate_state_of(&line.id) == Some(LineGateState::PausedByLock) {
                continue;
            }
            if let Some(reason) = reason {
                state.gateway.pause_line(&line.id, LineGateState::PausedManual, reason);
            } else if line.enabled && !line.manual_paused
                && state.gateway.gate_state_of(&line.id) == Some(LineGateState::PausedManual)
            {
                unpause_line_respecting_lock(state, line, "配额周期重置前正在实测复核固定出口一致性…");
            }
        }
        if changed {
            let _ = storage::save_config(&cfg);
        }
    }
    for ev in events_to_fire {
        state.maybe_dispatch_alert(&ev);
        state.push_event(ev);
    }
}

fn maybe_send_daily_digest(state: &Arc<AppState>) {
    let cfg = state.config.read();
    if !cfg.alerts.enabled || !cfg.alerts.daily_digest_enabled {
        return;
    }
    let local_now = Local::now();
    let local_hour = alerts::current_local_hour();
    if local_hour < cfg.alerts.daily_digest_hour % 24 {
        return;
    }
    if alerts::should_suppress_for_quiet_hours(&cfg.alerts, "daily_digest", local_hour) {
        return;
    }
    let today_local = local_now.format("%Y-%m-%d").to_string();

    if state.telemetry.read().last_digest_date.as_deref() == Some(today_local.as_str()) {
        return;
    }
    if state
        .last_digest_attempt
        .read()
        .is_some_and(|ts| ts.elapsed() < Duration::from_secs(300))
    {
        return;
    }
    if state
        .digest_sending
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    *state.last_digest_attempt.write() = Some(Instant::now());

    let lines = cfg.lines.clone();
    let alerts_cfg = cfg.alerts.clone();
    drop(cfg);
    let (total_today_mb, top_line) = {
        let ledger_snap = state.traffic_ledger.read().snapshot();
        let mut total_bytes: u64 = 0;
        let mut top: Option<(String, u64)> = None;
        for entry in &ledger_snap.daily.by_line {
            total_bytes = total_bytes.saturating_add(entry.total_bytes);
            if top.as_ref().is_none_or(|(_, b)| entry.total_bytes > *b)
                && let Some(line) = lines.iter().find(|l| l.id == entry.key)
            {
                top = Some((line.name.clone(), entry.total_bytes));
            }
        }
        (
            total_bytes as f64 / (1024.0 * 1024.0),
            top.map(|(n, b)| (n, b as f64 / (1024.0 * 1024.0))),
        )
    };

    let snaps = state.gateway.snapshots();
    let active_lines = snaps
        .iter()
        .filter(|s| s.listening && s.gate_state == LineGateState::Active)
        .count();
    let paused_by_lock = snaps
        .iter()
        .filter(|s| s.gate_state == LineGateState::PausedByLock)
        .count();
    let standby_lines = lines.iter().filter(|l| l.standby).count();
    let now_utc = Utc::now();
    let expiring: Vec<String> = lines
        .iter()
        .filter_map(|l| {
            evaluate_expiry_alert(l, now_utc)
                .map(|(days, _, _)| format!("{} ({}天)", l.name, days))
        })
        .collect();
    let top_ref = top_line.as_ref().map(|(n, mb)| (n.as_str(), *mb));
    let digest_msg = alerts::build_daily_digest_message(
        active_lines,
        paused_by_lock,
        standby_lines,
        total_today_mb,
        &expiring,
        top_ref,
    );
    let upstream_fallbacks = alerts::collect_upstream_fallbacks(&state.gateway.upstream());
    let st = Arc::clone(state);
    tokio::spawn(async move {
        let res = alerts::send_alert(
            &alerts_cfg,
            "每日守护简报",
            &digest_msg,
            "ok",
            false,
            &upstream_fallbacks,
        )
        .await;
        if res.is_ok() {
            let mut tele = st.telemetry.write();
            tele.last_digest_date = Some(today_local);
            telemetry::save_telemetry_store(&tele);
        }
        st.digest_sending.store(false, Ordering::Release);
    });
}

/// One-click rescue from TrafficMonitorView when a connection was blocked by Per-Line Domain Guard:
/// - In `StrictWhitelist`: adds the normalized host to the line's allowlist.
/// - In `Blacklist`: removes matching rules for that host from the line's blocklist (and disables
///   `block_heavy_updates` if the host belongs to `DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS`).
///
/// Hot-updates gateway immediately with zero tunnel drop.
pub(crate) fn apply_allow_domain_guard_host(line: &mut FixedLineConfig, clean: &str) {
    let hits_heavy_update = anchor_gateway::DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS
        .iter()
        .any(|d| anchor_gateway::domain_guard::rule_matches_host(clean, d));
    match line.domain_guard.mode {
        DomainGuardMode::StrictWhitelist => {
            if !line.domain_guard.rules.iter().any(|r| {
                anchor_gateway::domain_guard::normalize_rule_pattern(r)
                    .eq_ignore_ascii_case(clean)
            }) {
                line.domain_guard.rules.push(clean.to_owned());
            }
        }
        DomainGuardMode::Blacklist => {
            line.domain_guard.rules.retain(|r| {
                let norm = anchor_gateway::domain_guard::normalize_rule_pattern(r);
                !anchor_gateway::domain_guard::rule_matches_host(clean, &norm)
            });
            if hits_heavy_update {
                line.domain_guard.block_heavy_updates = false;
            }
        }
        DomainGuardMode::Off => {
            line.domain_guard.block_heavy_updates = false;
        }
    }
}

#[tauri::command]
fn allow_domain_guard_host(
    state: State<'_, Arc<AppState>>,
    line_id: String,
    host: String,
) -> Result<StudioConfig, String> {
    let clean = anchor_gateway::domain_guard::normalize_target_host(&host);
    if clean.is_empty() {
        return Err("无效的目标主机名".to_owned());
    }
    let cfg = {
        let mut guard = state.config.write();
        let line = guard
            .lines
            .iter_mut()
            .find(|l| l.id == line_id)
            .ok_or_else(|| "未找到对应专线".to_owned())?;
        apply_allow_domain_guard_host(line, &clean);
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    state.sync_domain_guard_to_gateway(&cfg);
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

pub(crate) fn apply_block_domain_guard_host(
    line: &mut FixedLineConfig,
    clean: &str,
) -> Result<(), String> {
    match line.domain_guard.mode {
        DomainGuardMode::StrictWhitelist => {
            let mut exact_removed = false;
            let mut broader_parent: Option<String> = None;
            let mut kept_valid = 0usize;
            let mut next_rules = Vec::with_capacity(line.domain_guard.rules.len());
            for r in &line.domain_guard.rules {
                let norm = anchor_gateway::domain_guard::normalize_rule_pattern(r);
                if norm.is_empty() {
                    continue;
                }
                if norm.eq_ignore_ascii_case(clean) {
                    exact_removed = true;
                    continue;
                }
                if broader_parent.is_none()
                    && anchor_gateway::domain_guard::rule_matches_host(clean, &norm)
                {
                    broader_parent = Some(norm.clone());
                }
                kept_valid += 1;
                next_rules.push(r.clone());
            }
            if let Some(parent) = broader_parent {
                return Err(format!(
                    "当前专线处于「严格白名单」模式，{clean} 由父规则 {parent} 放行；如需单独拉黑子域名，请将该专线防火墙模式切为「黑名单拦截」"
                ));
            }
            if !exact_removed {
                return Ok(());
            }
            if kept_valid == 0 {
                return Err(
                    "严格白名单至少需保留 1 条放行规则（清空会导致整条白名单失效）；如需仅拦截该域名，请切为「黑名单拦截」模式"
                        .to_owned(),
                );
            }
            line.domain_guard.rules = next_rules;
            Ok(())
        }
        DomainGuardMode::Blacklist => {
            let already = line.domain_guard.rules.iter().any(|r| {
                let norm = anchor_gateway::domain_guard::normalize_rule_pattern(r);
                anchor_gateway::domain_guard::rule_matches_host(clean, &norm)
            });
            if !already {
                line.domain_guard.rules.push(clean.to_owned());
            }
            Ok(())
        }
        DomainGuardMode::Off => {
            line.domain_guard.mode = DomainGuardMode::Blacklist;
            line.domain_guard.rules.push(clean.to_owned());
            Ok(())
        }
    }
}

#[tauri::command]
fn block_domain_guard_host(
    state: State<'_, Arc<AppState>>,
    line_id: String,
    host: String,
) -> Result<StudioConfig, String> {
    let clean = anchor_gateway::domain_guard::normalize_target_host(&host);
    if clean.is_empty() || clean.starts_with('(') {
        return Err("无效的目标主机名".to_owned());
    }
    if anchor_gateway::domain_guard::is_loopback_host(&clean) {
        return Err("本机回环地址始终豁免，不可加入域名防火墙黑名单".to_owned());
    }
    let cfg = {
        let mut guard = state.config.write();
        let line = guard
            .lines
            .iter_mut()
            .find(|l| l.id == line_id)
            .ok_or_else(|| "未找到对应专线".to_owned())?;
        apply_block_domain_guard_host(line, &clean)?;
        guard.domain_guard_enabled = true;
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    state.sync_domain_guard_to_gateway(&cfg);
    // Immediately sever any active tunnel on this line matching the newly blocked host
    for rec in state
        .gateway
        .recent_connections(anchor_gateway::manager::MAX_RECENT_CONNECTIONS)
    {
        if rec.active && rec.line_id == line_id {
            let rec_host = anchor_gateway::domain_guard::normalize_target_host(&rec.target_host);
            if anchor_gateway::domain_guard::rule_matches_host(&rec_host, &clean) {
                let _ = state.gateway.close_connection(&rec.id);
            }
        }
    }
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

pub(crate) fn panic_pause_all_lines_inner(state: &Arc<AppState>) -> StudioConfig {
    let cfg = {
        let mut guard = state.config.write();
        state.verification_epoch.fetch_add(1, Ordering::SeqCst);
        for line in &mut guard.lines {
            if line.enabled && !line.standby {
                line.manual_paused = true;
                if state.gateway.gate_state_of(&line.id) != Some(LineGateState::PausedByLock) {
                    state.gateway.pause_line(
                        &line.id,
                        LineGateState::PausedManual,
                        "已通过紧急全部暂停开关停止转发".to_owned(),
                    );
                }
            }
        }
        let _ = storage::save_config(&guard);
        guard.clone()
    };
    state.agent_leases.release_all(&state.gateway);
    tray::refresh_tray_if_changed(state);
    cfg
}

pub(crate) async fn resume_manual_paused_lines_inner(state: &Arc<AppState>) -> StudioConfig {
    let (cfg, verify) = {
        let mut guard = state.config.write();
        let mut next = guard.clone();
        let mut verify = false;
        let mut changes = Vec::new();
        for line in next
            .lines
            .iter_mut()
            .filter(|l| l.enabled && !l.standby && l.manual_paused)
        {
            if state.gateway.gate_state_of(&line.id) == Some(LineGateState::PausedByLock) {
                continue;
            }
            let reason = active_quota_pause_violation(line, &state.telemetry.read(), Utc::now());
            line.manual_paused = false;
            line.quota_paused = reason.is_some();
            changes.push((line.id.clone(), line.protection_mode, reason));
        }
        if storage::save_config(&next).is_err() {
            return guard.clone();
        }
        *guard = next;
        for (id, mode, reason) in changes {
            if let Some(reason) = reason {
                state
                    .gateway
                    .pause_line(&id, LineGateState::PausedManual, reason);
            } else if mode == ProtectionMode::AlertOnly {
                if guard
                    .lines
                    .iter()
                    .any(|l| l.id == id && state.listener_matches(l))
                {
                    state.gateway.resume_line(&id);
                }
            } else {
                state.gateway.transition_manual_pause_to_verifying(
                    &id,
                    "恢复转发前正在复核固定出口一致性…".to_owned(),
                );
                verify = true;
            }
        }
        (guard.clone(), verify)
    };
    if verify {
        run_sentinel_checks(state).await;
    }
    tray::refresh_tray_if_changed(state);
    cfg
}

#[tauri::command]
fn install_ide_mcp_config(
    state: State<'_, Arc<AppState>>,
    target: String,
) -> Result<mcp_installer::McpInstallResult, String> {
    let cfg = state.config.read().clone();
    let script_owned = state
        .cached_runtime_paths
        .mcp_server_path
        .clone()
        .filter(|p| std::path::Path::new(p).is_file())
        .or_else(materialize_embedded_mcp_server)
        .unwrap_or_default();
    let effective_port = if cfg.local_api_port == 0 {
        18199
    } else {
        cfg.local_api_port
    };
    let path = mcp_installer::resolve_ide_mcp_config_path(&target).map_err(|e| e.to_string())?;
    let normalized_target = target.trim().to_ascii_lowercase();
    let label = match normalized_target.as_str() {
        "claude" | "claude-code" | "claude_code" => "Claude Code",
        "cursor" => "Cursor",
        other => other,
    };
    mcp_installer::upsert_mcp_server_in_file(
        &path,
        label,
        &script_owned,
        effective_port,
        &cfg.api_token,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn panic_pause_all_lines(state: State<'_, Arc<AppState>>) -> StudioConfig {
    panic_pause_all_lines_inner(&state)
}

#[tauri::command]
fn preview_telemetry_payload(state: State<'_, Arc<AppState>>) -> telemetry::L2TelemetryPayload {
    let cfg = state.config.read().clone();
    let probes = state.probes.read().clone();
    let store = state.telemetry.read().clone();
    telemetry::build_l2_payload(&cfg, &probes, &store)
}

#[tauri::command]
fn dismiss_star_prompt(
    state: State<'_, Arc<AppState>>,
    clicked_star: bool,
) -> telemetry::StarPromptStatus {
    let star_cfg = state.catalog.read().catalog.star_prompt.clone();
    let status = {
        let mut store = state.telemetry.write();
        let next = telemetry::snooze_star_prompt(&mut store, &star_cfg, clicked_star, Utc::now());
        telemetry::save_telemetry_store(&store);
        next
    };
    if clicked_star {
        *state.last_telemetry_attempt.write() = None;
        maybe_spawn_telemetry_heartbeat(Arc::clone(&state));
    }
    status
}

#[tauri::command]
fn record_partner_click(state: State<'_, Arc<AppState>>, target_id: String) {
    let Some(clean_id) = telemetry::sanitize_partner_target_id(&target_id) else {
        return;
    };
    {
        let mut store = state.telemetry.write();
        let entry = store.pending_partner_clicks.entry(clean_id).or_insert(0);
        *entry = entry.saturating_add(1);
        telemetry::save_telemetry_store(&store);
    }
    *state.last_telemetry_attempt.write() = None;
    maybe_spawn_telemetry_heartbeat(Arc::clone(&state));
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RouteVerifyResult {
    target_host: String,
    pac_matched: bool,
    matched_rule_domain: Option<String>,
    bypassed: bool,
    matched_bypass_domain: Option<String>,
    line_id: Option<String>,
    line_name: Option<String>,
    local_port: Option<u16>,
    gate_state: String,
    expected_exit_ip: Option<String>,
    observed_exit_ip: Option<String>,
    matches_expected_exit: bool,
    witness_consistent: bool,
    probe_age_secs: Option<i64>,
    recent_gateway_hits_60s: usize,
    recent_processes: Vec<String>,
    bypass_leak_count: usize,
    bypass_summary: String,
    target_reachable: bool,
    target_http_status: Option<u16>,
    latency_ms: Option<u64>,
    verdict: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LanFirewallStatus {
    platform: String,
    rule_detected: bool,
    allow_command: String,
}

#[tauri::command]
async fn detect_antidetect_browsers(
    adspower_port: Option<u16>,
    bitbrowser_port: Option<u16>,
) -> antidetect::AntidetectStatus {
    antidetect::detect_antidetect_services(adspower_port, bitbrowser_port).await
}

#[tauri::command]
async fn push_lines_to_antidetect_browser(
    state: State<'_, Arc<AppState>>,
    vendor: String,
    line_ids: Vec<String>,
    api_port: Option<u16>,
    api_key: Option<String>,
) -> Result<antidetect::AntidetectPushResult, String> {
    let (selected_lines, local_api_port) = {
        let cfg = state.config.read();
        let list: Vec<FixedLineConfig> = if line_ids.is_empty() {
            cfg.lines
                .iter()
                .filter(|l| l.enabled && !l.standby && l.local_port > 0)
                .cloned()
                .collect()
        } else {
            cfg.lines
                .iter()
                .filter(|l| !l.standby && l.local_port > 0 && line_ids.iter().any(|id| id == &l.id))
                .cloned()
                .collect()
        };
        (list, cfg.local_api_port)
    };
    let probes = state.probes.read().clone();
    antidetect::push_lines_to_antidetect(
        &vendor,
        api_port,
        api_key.as_deref(),
        &selected_lines,
        &probes,
        local_api_port,
    )
    .await
}

#[tauri::command]
fn export_port_pool_template(
    state: State<'_, Arc<AppState>>,
    format: String,
    line_ids: Option<Vec<String>>,
) -> String {
    let cfg = state.config.read().clone();
    let probes = state.probes.read().clone();
    let selected: Vec<FixedLineConfig> = match line_ids {
        Some(ids) if !ids.is_empty() => cfg
            .lines
            .into_iter()
            .filter(|l| !l.standby && l.local_port > 0 && ids.iter().any(|id| id == &l.id))
            .collect(),
        _ => cfg
            .lines
            .into_iter()
            .filter(|l| !l.standby && l.local_port > 0)
            .collect(),
    };
    antidetect::render_port_pool_template(&format, &selected, &probes, cfg.local_api_port)
}

#[tauri::command]
async fn audit_antidetect_browser_profiles(
    state: State<'_, Arc<AppState>>,
    vendor: String,
    api_port: Option<u16>,
    api_key: Option<String>,
) -> Result<antidetect::AntidetectAuditReport, String> {
    let lines = state.config.read().lines.clone();
    let probes = state.probes.read().clone();
    let paused_ids: std::collections::HashSet<String> = state
        .gateway
        .snapshots()
        .into_iter()
        .filter(|s| s.gate_state != LineGateState::Active)
        .map(|s| s.line_id)
        .collect();
    antidetect::audit_antidetect_profiles(
        &vendor,
        api_port,
        api_key.as_deref(),
        &lines,
        &probes,
        &paused_ids,
    )
    .await
}

#[tauri::command]
async fn update_antidetect_browser_proxies(
    state: State<'_, Arc<AppState>>,
    vendor: String,
    api_port: Option<u16>,
    api_key: Option<String>,
    bindings: Vec<antidetect::AntidetectProfileBinding>,
) -> Result<antidetect::AntidetectUpdateResult, String> {
    let lines = state.config.read().lines.clone();
    antidetect::update_antidetect_profiles_proxy(
        &vendor,
        api_port,
        api_key.as_deref(),
        &bindings,
        &lines,
    )
    .await
}

#[tauri::command]
async fn batch_verify_proxies(
    state: State<'_, Arc<AppState>>,
    raw_text: String,
    chain_mode: ChainMode,
) -> Result<batch_verify::BatchVerifySummary, String> {
    let (upstream_settings, existing_lines, pc_key, iq_key) = {
        let cfg = state.config.read();
        (
            cfg.upstream.clone(),
            cfg.lines.clone(),
            cfg.proxycheck_api_key.clone(),
            cfg.ipqs_api_key.clone(),
        )
    };
    let (_, effective_up) = upstream::resolve_effective_upstream(&upstream_settings);
    let existing_probes = state.probes.read().clone();
    let app_h = state.app_handle.read().clone();
    batch_verify::run_batch_pre_verify(
        &raw_text,
        chain_mode,
        effective_up,
        existing_lines,
        existing_probes,
        pc_key,
        iq_key,
        app_h,
    )
    .await
}

/// Validates that a live standby probe report satisfies the target line's ExactIpLock / RegionLock
/// policy before allowing an atomic standby-to-line promotion.
pub(crate) fn validate_standby_promotion_report(
    target_line: &FixedLineConfig,
    standby_name: &str,
    report: &ProbeReport,
) -> Result<(), String> {
    if !report.ok || report.exit_ip.is_none() {
        return Err(format!(
            "热备 IP「{}」当前不可用，已拒绝顶替以保护原专线安全：{}",
            standby_name,
            report.error.as_deref().unwrap_or(&report.verdict)
        ));
    }
    if report.rotation_detected {
        return Err(format!(
            "热备 IP「{}」在多源复核中出现动态轮换出口，拒绝顶替到固定专线",
            standby_name
        ));
    }
    if target_line.protection_mode != ProtectionMode::AlertOnly && !report.dual_source_match {
        return Err(format!(
            "热备 IP「{}」双源出口 IP 不一致（未通过严格锁定核验），已拒绝顶替并保持原专线保护状态不变",
            standby_name
        ));
    }
    if target_line.protection_mode == ProtectionMode::RegionLock {
        let Some(actual_cc) = report
            .country_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(format!(
                "热备 IP「{}」预检未返回归属国家代码，无法完成地区锁定基准核验，已拒绝顶替并保持原专线不变",
                standby_name
            ));
        };
        if let Some(expected_cc) = target_line
            .locked_country_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !expected_cc.eq_ignore_ascii_case(actual_cc)
        {
            return Err(format!(
                "热备 IP「{}」实测归属地区为 {}，与目标专线锁定的地区基准（{}）不一致；如需跨地区替换，请先在目标专线中调整或解除地区锁定基准",
                standby_name, actual_cc, expected_cc
            ));
        }
    }
    Ok(())
}

/// Fail-Closed atomic swap from a verified Standby Pool IP onto an active/paused business line,
/// preserving the target line's `id` and `local_port` so AdsPower / workspaces / PAC need zero changes.
#[tauri::command]
async fn promote_standby_to_line(
    state: State<'_, Arc<AppState>>,
    target_line_id: String,
    standby_line_id: String,
) -> Result<(StudioConfig, ProbeReport), String> {
    let _promo_guard = state.auto_failover.global_lock.lock().await;
    promote_standby_to_line_internal(&state, &target_line_id, &standby_line_id, false).await
}

// A pending map label is neither a successful check nor an observed outage.
fn is_failed_measurement(report: &ProbeReport) -> bool {
    !report.ok && report.error.is_some()
}

fn still_needs_failover(state: &AppState, line: &FixedLineConfig) -> bool {
    line.auto_failover_standby
        && line.enabled
        && !line.standby
        && !line.manual_paused
        && !line.quota_paused
        && !matches!(
            state.gateway.gate_state_of(&line.id),
            Some(LineGateState::PausedManual | LineGateState::PausedByLock)
        )
        && state
            .probes
            .read()
            .get(&line.id)
            .is_some_and(|p| is_failed_measurement(p) && !p.lock_triggered)
}

fn commit_standby_promotion(
    state: &AppState,
    original: &FixedLineConfig,
    standby: &FixedLineConfig,
    report: &ProbeReport,
    automatic: bool,
    epoch: u64,
) -> Result<StudioConfig, String> {
    let mut guard = state.config.write();
    let mut next = guard.clone();
    if !next
        .lines
        .iter()
        .any(|l| l.standby && same_probe_target(l, standby))
    {
        return Err("该热备 IP 已被修改或使用，请刷新后重试".into());
    }
    let slot = next
        .lines
        .iter_mut()
        .find(|l| same_probe_target(l, original))
        .ok_or_else(|| "目标专线已变化，请重新复测".to_owned())?;
    // Selection happened before the network probe. An emergency stop wins over the entire operation.
    if state.verification_epoch.load(Ordering::SeqCst) != epoch
        || slot.manual_paused != original.manual_paused
        || newer_drift(state, report)
        || (automatic && !still_needs_failover(state, slot))
    {
        return Err("目标专线已恢复、暂停或策略已变化，已取消热备切换".into());
    }
    if automatic
        && let Some(expected) = auto_failover::required_country(slot)
        && report
            .country_code
            .as_deref()
            .is_none_or(|cc| !cc.eq_ignore_ascii_case(&expected))
    {
        return Err("热备实测地区与目标专线不符，已取消自动切换".into());
    }
    slot.exit = standby.exit.clone();
    slot.jump = standby.jump.clone();
    slot.ssh_jump = standby.ssh_jump.clone();
    slot.sticky_session = standby.sticky_session.clone();
    slot.chain_mode = standby.chain_mode;
    slot.enabled = true;
    if slot.protection_mode != ProtectionMode::AlertOnly || slot.locked_ip.is_some() {
        slot.locked_ip.clone_from(&report.exit_ip);
    }
    if report.country_code.is_some() {
        slot.locked_country_code.clone_from(&report.country_code);
    }
    if standby.provider_name.is_some() {
        slot.provider_name.clone_from(&standby.provider_name);
    }
    if standby.expires_at.is_some() {
        slot.expires_at.clone_from(&standby.expires_at);
    }
    if standby.monthly_cost_usd.is_some() {
        slot.monthly_cost_usd = standby.monthly_cost_usd;
    }
    next.lines.retain(|l| l.id != standby.id);
    let mut proofs = state.probes.write();
    let mut updated = proofs.clone();
    updated.remove(&standby.id);
    updated.insert(original.id.clone(), report.clone());
    if let Err(err) = persist_config_and_probes(&guard, &next, &updated) {
        state.gateway.pause_line(
            &original.id,
            LineGateState::PausedByLock,
            "热备顶替写盘失败，保持熔断保护".into(),
        );
        return Err(err);
    }
    state
        .gateway
        .begin_verifying_line(&original.id, "切换热备，正在更新本地监听".into());
    *guard = next;
    *proofs = updated;
    Ok(guard.clone())
}

// A listener restart may yield to a newer pause, drift decision or edit.
fn resume_verified_swap(
    state: &AppState,
    expected: &FixedLineConfig,
    epoch: u64,
    allow_unlock: bool,
) {
    let cfg = state.config.write();
    if state.verification_epoch.load(Ordering::SeqCst) == epoch
        && state.listener_matches(expected)
        && cfg.lines.iter().any(|l| {
            same_probe_target(l, expected)
                && l.enabled
                && !l.standby
                && !l.manual_paused
                && !l.quota_paused
        })
        && (allow_unlock
            || state.gateway.gate_state_of(&expected.id) != Some(LineGateState::PausedByLock))
        && state
            .probes
            .read()
            .get(&expected.id)
            .is_some_and(|p| fresh_verified_probe(expected, p))
    {
        state.gateway.resume_line(&expected.id);
    }
}

pub(crate) async fn promote_standby_to_line_internal(
    state: &Arc<AppState>,
    target_line_id: &str,
    standby_line_id: &str,
    automatic: bool,
) -> Result<(StudioConfig, ProbeReport), String> {
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    if target_line_id == standby_line_id {
        return Err("目标专线与热备 IP 不能为同一条".to_owned());
    }
    let (target_line, standby_line, peer_active_ips) = {
        let cfg = state.config.read();
        let target = cfg
            .lines
            .iter()
            .find(|l| l.id == target_line_id && !l.standby)
            .cloned()
            .ok_or_else(|| "未找到目标业务专线".to_owned())?;
        let standby = cfg
            .lines
            .iter()
            .find(|l| l.id == standby_line_id && l.standby)
            .cloned()
            .ok_or_else(|| "未找到对应的热备池 IP".to_owned())?;
        let probes = state.probes.read();
        let peers: std::collections::HashSet<String> = cfg
            .lines
            .iter()
            .filter(|l| !l.standby && l.enabled && l.id != target.id)
            .filter_map(|l| {
                probes
                    .get(&l.id)
                    .and_then(|p| p.exit_ip.clone())
                    .or_else(|| l.locked_ip.clone())
            })
            .collect();
        (
            target,
            standby,
            peers,
        )
    };
    let target_was_locked =
        state.gateway.gate_state_of(&target_line.id) == Some(LineGateState::PausedByLock);

    // 1. Live-verify standby IP on an ephemeral loopback port BEFORE touching the target line
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| format!("热备复测端口分配失败: {e}"))?;
    let temp_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);

    let temp_gw = GatewayManager::new();
    let effective_up = state.gateway.upstream();
    temp_gw.set_upstream(effective_up);
    let (mut probe_line_cfg, _ephem_ssh) = state
        .resolve_effective_line_with_ephemeral_ssh(&standby_line)
        .await?;
    probe_line_cfg.local_port = temp_port;
    probe_line_cfg.standby = false;
    probe_line_cfg.enabled = true;
    temp_gw
        .sync_lines(vec![LineSpec {
            id: probe_line_cfg.id.clone(),
            name: probe_line_cfg.name.clone(),
            local_port: temp_port,
            enabled: true,
            chain_mode: probe_line_cfg.chain_mode,
            jump: probe_line_cfg.jump.clone(),
            exit: probe_line_cfg.exit.clone(),
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .map_err(|e| format!("热备复测网关启动失败: {e}"))?;

    let (mut report, _) = probe::probe_line_and_enforce(&probe_line_cfg, &temp_gw, true).await;
    temp_gw.shutdown_all();
    state.enrich_probe_report(&mut report).await;

    if automatic && !sticky::grade_meets_target(&report.grade, "A") {
        return Err(format!(
            "热备候选「{}」纯净度为 {} ({}分)，低于自动接管 A 级门槛，已跳过",
            standby_line.name, report.grade, report.score
        ));
    }

    if let Some(ref cand_ip) = report.exit_ip
        && let Some(col_reason) = sticky::detect_pool_collision(cand_ip, &peer_active_ips)
    {
        let err_msg = format!(
            "热备候选「{}」实测出口 {} {}，为防多账号同段关联已拒绝顶替",
            standby_line.name, cand_ip, col_reason
        );
        if target_was_locked {
            state.gateway.pause_line(
                &target_line.id,
                LineGateState::PausedByLock,
                err_msg.clone(),
            );
        }
        return Err(err_msg);
    }

    if let Err(err_msg) = validate_standby_promotion_report(&target_line, &standby_line.name, &report)
    {
        if target_was_locked {
            state.gateway.pause_line(
                &target_line.id,
                LineGateState::PausedByLock,
                err_msg.clone(),
            );
        }
        return Err(err_msg);
    }

    report.line_id = target_line.id.clone();

    // Cancel any concurrent sticky roll on the target line before promoting standby
    state.sticky_rolls.cancel_line(&target_line.id);

    let cfg = commit_standby_promotion(state, &target_line, &standby_line, &report, automatic, epoch)?;
    state.gateway.resume_line(&standby_line.id);
    state.record_probe_health(&report);
    {
        let mut site_guard = state.site_probes.write();
        site_guard.remove(&standby_line.id);
        site_guard.remove(&target_line.id);
    }
    {
        let mut health_guard = state.health.write();
        if health_guard.remove(&standby_line.id).is_some() {
            let _ = health::save_health_store(&health_guard);
        }
    }

    state.sync_domain_guard_to_gateway(&cfg);
    state.refresh_app_router_cache(&cfg);
    state
        .sync_gateway_and_bridges()
        .await
        .map_err(|e| e.to_string())?;
    if let Some(saved) = cfg.lines.iter().find(|l| l.id == target_line.id) {
        resume_verified_swap(state, saved, epoch, !automatic && target_was_locked);
    }
    tray::refresh_tray_if_changed(state);
    maybe_auto_push_sync_dir(state);

    let ev = GuardEvent {
        id: Uuid::new_v4().to_string(),
        ts: Utc::now(),
        line_id: Some(target_line.id.clone()),
        line_name: target_line.name.clone(),
        kind: "standby_promoted".to_owned(),
        severity: "ok".to_owned(),
        message: format!(
            "已从热备池无感顶替为新出口 {}（本地端口 :{} 保持不变，已完成双源复核）",
            report.exit_ip.as_deref().unwrap_or("-"),
            target_line.local_port
        ),
        detail: None,
    };
    state.push_event(ev);
    Ok((cfg, report))
}

#[tauri::command]
fn save_sync_dir_settings(
    state: State<'_, Arc<AppState>>,
    sync_dir: model::SyncDirSettings,
) -> Result<StudioConfig, String> {
    let mut guard = state.config.write();
    // Preserve previous stored passphrase if caller passed empty string while sync stays enabled
    let next_pass = match sync_dir.passphrase.as_deref().map(str::trim) {
        Some(p) if !p.is_empty() => Some(p.to_owned()),
        _ => guard.sync_dir.passphrase.clone(),
    };
    guard.sync_dir = model::SyncDirSettings {
        enabled: sync_dir.enabled,
        folder_path: sync_dir.folder_path.trim().to_owned(),
        passphrase: next_pass,
        auto_push: sync_dir.auto_push,
        auto_pull_on_startup: sync_dir.auto_pull_on_startup,
        last_synced_hash: guard.sync_dir.last_synced_hash.clone(),
        last_synced_at: guard.sync_dir.last_synced_at.clone(),
    };
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    Ok(guard.clone())
}

#[tauri::command]
fn push_config_to_sync_dir(
    state: State<'_, Arc<AppState>>,
    passphrase_override: Option<String>,
) -> Result<sync_dir::SyncActionResult, String> {
    let cfg = state.config.read().clone();
    let folder = cfg.sync_dir.folder_path.clone();
    let pass = passphrase_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(cfg.sync_dir.passphrase.as_deref())
        .unwrap_or("")
        .to_owned();
    let machine_id = state.telemetry.read().fallback_salt_id.clone();
    let res = sync_dir::push_to_sync_dir(&cfg, &folder, &pass, &machine_id)
        .map_err(|e| e.to_string())?;
    if let Some(h) = res.content_hash.clone() {
        let mut guard = state.config.write();
        guard.sync_dir.last_synced_hash = Some(h);
        guard.sync_dir.last_synced_at = res.updated_at.clone();
        let _ = storage::save_config(&guard);
    }
    Ok(res)
}

/// Asynchronously pushes the latest portable config snapshot to the configured encrypted sync directory
/// when `sync_dir.enabled && sync_dir.auto_push` and both folder + passphrase (>= 6 chars) are present.
pub(crate) fn maybe_auto_push_sync_dir(state: &Arc<AppState>) {
    {
        let guard = state.config.read();
        if !guard.sync_dir.enabled || !guard.sync_dir.auto_push {
            return;
        }
        if guard.sync_dir.folder_path.trim().is_empty() {
            return;
        }
        if guard
            .sync_dir
            .passphrase
            .as_deref()
            .map(str::trim)
            .is_none_or(|p| p.len() < 6)
        {
            return;
        }
    }
    let st = Arc::clone(state);
    std::thread::spawn(move || {
        let _push_guard = st.sync_push_lock.lock();
        let cfg = st.config.read().clone();
        if !cfg.sync_dir.enabled || !cfg.sync_dir.auto_push {
            return;
        }
        let folder = cfg.sync_dir.folder_path.trim().to_owned();
        let Some(pass) = cfg
            .sync_dir
            .passphrase
            .as_deref()
            .map(str::trim)
            .filter(|p| p.len() >= 6)
            .map(str::to_owned)
        else {
            return;
        };
        if folder.is_empty() {
            return;
        }
        let machine_id = st.telemetry.read().fallback_salt_id.clone();
        if let Ok(res) = sync_dir::push_to_sync_dir(&cfg, &folder, &pass, &machine_id)
            && let Some(h) = res.content_hash
        {
            let mut guard = st.config.write();
            if guard.sync_dir.last_synced_hash.as_deref() != Some(h.as_str()) {
                guard.sync_dir.last_synced_hash = Some(h);
                if res.updated_at.is_some() {
                    guard.sync_dir.last_synced_at = res.updated_at;
                }
                let _ = storage::save_config(&guard);
            }
        }
    });
}

// Install gates and configuration together. No stale post-await snapshot is allowed to resume a line.
fn commit_imported_config(
    state: &Arc<AppState>,
    next: &mut StudioConfig,
    sync_verifications: Option<&[String]>,
) -> Result<Vec<String>, String> {
    let mut current = state.config.write();
    let previous: HashMap<_, _> = current.lines.iter().map(|l| (l.id.as_str(), l)).collect();
    let mut cache = state.probes.read().clone();
    let mut stale = std::collections::HashSet::new();
    let mut removed = Vec::new();
    let mut verify = Vec::new();
    let now = Utc::now();
    let tele = state.telemetry.read();
    for line in &mut next.lines {
        let old = previous.get(line.id.as_str()).copied();
        let gate = state.gateway.gate_state_of(&line.id);
        if let Some(old) = old {
            line.manual_paused |= old.manual_paused;
            if gate == Some(LineGateState::PausedByLock) {
                // Only explicit confirmation may clear a local drift latch.
                line.protection_mode = old.protection_mode;
                line.locked_ip.clone_from(&old.locked_ip);
                line.locked_country_code
                    .clone_from(&old.locked_country_code);
            }
        }
        line.quota_paused =
            !line.standby && active_quota_pause_violation(line, &tele, now).is_some();
        let changed = old.is_none_or(|l| !same_probe_target(l, line))
            || sync_verifications.is_none_or(|ids| ids.contains(&line.id));
        if changed {
            stale.insert(line.id.clone());
        }
        if gate == Some(LineGateState::PausedByLock) {
            if let Some(proof) = cache.get_mut(&line.id)
                && old.is_some_and(|l| same_line_route(l, line))
            {
                proof.lock_triggered = true;
                if changed {
                    proof.ok = false;
                }
            } else {
                let pending = locked_route_placeholder(line, cache.get(&line.id));
                cache.insert(line.id.clone(), pending);
            }
        } else if changed {
            cache.remove(&line.id);
        }
        if line.enabled
            && !line.standby
            && (changed
                || matches!(
                    gate,
                    Some(LineGateState::PausedManual | LineGateState::Verifying)
                )
                || (line.protection_mode != ProtectionMode::AlertOnly
                    && cache
                        .get(&line.id)
                        .is_none_or(|p| !fresh_verified_probe(line, p))))
        {
            verify.push(line.id.clone());
        }
    }
    drop(tele);
    let valid: std::collections::HashSet<_> = next.lines.iter().map(|l| l.id.as_str()).collect();
    cache.retain(|id, _| valid.contains(id.as_str()));
    persist_config_and_probes(&current, next, &cache)?;
    state.verification_epoch.fetch_add(1, Ordering::SeqCst);
    for old in &current.lines {
        if !valid.contains(old.id.as_str()) {
            cleanup_removed_line_runtime(state, &old.id);
            removed.push(old.id.clone());
        }
    }
    for line in &next.lines {
        if line.standby || !line.enabled {
            if state.gateway.gate_state_of(&line.id).is_some() {
                cleanup_removed_line_runtime(state, &line.id);
            }
        } else if let Some((gate, reason)) = should_restore_lock_pause(line, cache.get(&line.id)) {
            state.gateway.pause_line(&line.id, gate, reason);
        } else if verify.contains(&line.id) {
            let reason = "载入配置，正在核验固定出口";
            state
                .gateway
                .transition_manual_pause_to_verifying(&line.id, reason.into());
            state.gateway.begin_verifying_line(&line.id, reason.into());
        }
    }
    if sync_verifications.is_none() {
        let excluded = reserved_local_ports(next);
        let (_, effective) =
            upstream::resolve_effective_upstream_with_exclusions(&next.upstream, &excluded);
        state.gateway.set_upstream(effective.clone());
        state.ssh_jump.set_upstream(effective);
    }
    *current = next.clone();
    *state.probes.write() = cache;
    state
        .site_probes
        .write()
        .retain(|id, _| valid.contains(id.as_str()) && !stale.contains(id));
    Ok(removed)
}

fn forget_removed_gates(state: &AppState, removed: &[String]) {
    let cfg = state.config.read();
    for id in removed {
        if !cfg.lines.iter().any(|l| l.id == *id)
            && !state.gateway.snapshots().iter().any(|s| s.line_id == *id)
        {
            state.gateway.resume_line(id);
        }
    }
}

fn finish_imported_config(state: &AppState, removed: &[String]) -> bool {
    forget_removed_gates(state, removed);
    let cfg = state.config.write();
    let mut needs_probe = false;
    for line in &cfg.lines {
        if line.enabled
            && !line.standby
            && !line.manual_paused
            && !line.quota_paused
            && state.gateway.gate_state_of(&line.id) == Some(LineGateState::Verifying)
        {
            if line.protection_mode == ProtectionMode::AlertOnly {
                if state.listener_matches(line) {
                    state.gateway.complete_verifying_line(&line.id);
                }
            } else {
                needs_probe = true;
            }
        }
    }
    needs_probe
}

async fn apply_pulled_sync_config(
    state: &Arc<AppState>,
    mut merged_cfg: StudioConfig,
    needs_verify: &[String],
) -> Result<bool, String> {
    let removed = commit_imported_config(state, &mut merged_cfg, Some(needs_verify))?;
    for lease_rec in state.agent_leases.list(&state.gateway) {
        if !merged_cfg.workspaces.iter().any(|ws| {
            ws.id == lease_rec.workspace_id
                && ws.line_id == lease_rec.line_id
                && ws.kind == model::WorkspaceKind::Browser
        }) && matches!(
            lease_rec.state,
            agent_lease::AgentLeaseState::Active
                | agent_lease::AgentLeaseState::WaitingHuman
                | agent_lease::AgentLeaseState::Resumed
        ) {
            let _ = state
                .agent_leases
                .release(&lease_rec.lease_id, &state.gateway);
            state
                .tracked_workspaces
                .write()
                .remove(&lease_rec.workspace_id);
        }
    }

    state.sync_domain_guard_to_gateway(&merged_cfg);
    state.refresh_app_router_cache(&merged_cfg);
    state
        .sync_gateway_and_bridges()
        .await
        .map_err(|e| e.to_string())?;

    let any_verifying = finish_imported_config(state, &removed);
    tray::refresh_tray_if_changed(state);
    Ok(any_verifying || !needs_verify.is_empty())
}

#[tauri::command]
async fn pull_config_from_sync_dir(
    state: State<'_, Arc<AppState>>,
    passphrase_override: Option<String>,
    force_overwrite: bool,
) -> Result<(StudioConfig, sync_dir::SyncActionResult), String> {
    let cfg = state.config.read().clone();
    let folder = cfg.sync_dir.folder_path.clone();
    let pass = passphrase_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(cfg.sync_dir.passphrase.as_deref())
        .unwrap_or("")
        .to_owned();
    let machine_id = state.telemetry.read().fallback_salt_id.clone();

    let (merged_opt, res) = sync_dir::pull_from_sync_dir(
        &cfg,
        &folder,
        &pass,
        &machine_id,
        force_overwrite,
    )
    .map_err(|e| e.to_string())?;

    let Some((merged_cfg, needs_verify)) = merged_opt else {
        return Ok((cfg, res));
    };

    let should_spawn_verify = apply_pulled_sync_config(&state, merged_cfg, &needs_verify).await?;

    if should_spawn_verify {
        let bg = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            run_sentinel_checks(&bg).await;
        });
    }

    Ok((state.config.read().clone(), res))
}

#[tauri::command]
async fn reassign_pool_ports(
    state: State<'_, Arc<AppState>>,
    start_port: u16,
) -> Result<StudioConfig, String> {
    if !(1024..=60000).contains(&start_port) {
        return Err("起始端口需在 1024 ~ 60000 之间（建议 18101 或 20001）".to_owned());
    }
    let next_cfg = {
        let mut guard = state.config.write();
        let reserved = [
            if guard.local_api_port == 0 {
                18199
            } else {
                guard.local_api_port
            },
            if guard.smart_router.listen_port == 0 {
                anchor_gateway::DEFAULT_SMART_ROUTER_PORT
            } else {
                guard.smart_router.listen_port
            },
            if guard.remote_panel.listen_port == 0 {
                18198
            } else {
                guard.remote_panel.listen_port
            },
        ];
        let mut cur = start_port;
        for line in &mut guard.lines {
            if line.standby {
                line.local_port = 0;
                continue;
            }
            while reserved.contains(&cur) {
                cur = cur.saturating_add(1);
            }
            line.local_port = cur;
            cur = cur.saturating_add(1);
        }
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    state.refresh_app_router_cache(&next_cfg);
    state
        .sync_gateway_and_bridges()
        .await
        .map_err(|e| e.to_string())?;
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    Ok(next_cfg)
}

#[tauri::command]
fn poll_gateway_connections_since(
    state: State<'_, Arc<AppState>>,
    since_ms: i64,
    line_id: Option<String>,
) -> Vec<ConnectionRecord> {
    let scoped_line = line_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");
    state
        .gateway
        .recent_connections(anchor_gateway::manager::MAX_RECENT_CONNECTIONS)
        .into_iter()
        .filter(|c| {
            (c.active
                || c.started_at.timestamp_millis() >= since_ms
                || c.closed_at.is_some_and(|t| t.timestamp_millis() >= since_ms))
                && scoped_line.is_none_or(|id| c.line_id == id)
        })
        .collect()
}

#[tauri::command]
fn clear_line_health_history(
    state: State<'_, Arc<AppState>>,
    line_id: String,
) -> Result<HashMap<String, LineHealthSummary>, String> {
    let mut store = state.health.write();
    health::clear_line(&mut store, line_id.trim());
    health::save_health_store(&store).map_err(|e| e.to_string())?;
    Ok(health::summarize_all(&store, Utc::now()))
}

#[tauri::command]
async fn check_line_ip_families(
    state: State<'_, Arc<AppState>>,
    line_id: String,
) -> Result<probe::DualStackCheckResult, String> {
    let line = state
        .config
        .read()
        .lines
        .iter()
        .find(|l| l.id == line_id)
        .cloned()
        .ok_or_else(|| "未找到指定固定专线".to_owned())?;
    if line.standby || line.local_port == 0 {
        return Err("热备池条目尚未分配本地端口，请激活后再测试 IPv4/IPv6 双栈出口".to_owned());
    }
    if !line.enabled {
        return Err("该专线当前未启用，请先启用".to_owned());
    }
    if let Some(snap) = state
        .gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == line.id)
        && snap.gate_state != LineGateState::Active
    {
        return Err(format!(
            "专线「{}」处于熔断/暂停状态，请先恢复后再测双栈出口",
            line.name
        ));
    }
    // Bypass per-line Domain Guard via a short-lived loopback-only ephemeral port when active
    // so StrictWhitelist/Blacklist rules never block `api4.ipify.org`/`api6.ipify.org` or pollute blocked logs.
    if state.gateway.has_active_domain_guard(&line.id) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("双栈检测临时端口分配失败: {e}"))?;
        let ephem_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        drop(listener);

        let ephem = GatewayManager::new();
        ephem.set_upstream(state.gateway.upstream());
        let (eff_line, _ephem_ssh) = state
        .resolve_effective_line_with_ephemeral_ssh(&line)
        .await?;
        ephem
            .sync_lines(vec![LineSpec {
                id: format!("dualstack_{}", eff_line.id),
                name: eff_line.name.clone(),
                local_port: ephem_port,
                enabled: true,
                chain_mode: eff_line.chain_mode,
                jump: eff_line.jump.clone(),
                exit: eff_line.exit.clone(),
                lan_share: false,
                lan_username: None,
                lan_password: None,
            }])
            .await
            .map_err(|e| format!("双栈检测临时网关启动失败: {e}"))?;
        let res = probe::check_line_dual_stack(&eff_line, ephem_port).await;
        ephem.shutdown_all();
        return Ok(res);
    }

    Ok(probe::check_line_dual_stack(&line, line.local_port).await)
}

#[tauri::command]
async fn deploy_vps_jump_gost(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    request: vps_deploy::VpsDeployRequest,
) -> Result<vps_deploy::VpsDeployResult, String> {
    if state
        .vps_deploying
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("当前已有跳板 VPS 部署任务正在执行中，请等待完成后再试".to_owned());
    }
    struct DeployGuard<'a>(&'a AtomicBool);
    impl Drop for DeployGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _deploy_guard = DeployGuard(&state.vps_deploying);

    let fallbacks = alerts::collect_upstream_fallbacks(&state.gateway.upstream());
    vps_deploy::deploy_vps_gost(Some(&app), request, fallbacks)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn diagnose_line_connectivity(
    state: State<'_, Arc<AppState>>,
    line_id: String,
) -> Result<probe::LineDiagnosisReport, String> {
    let (line, upstream_cfg, excluded_ports) = {
        let cfg = state.config.read();
        let line = cfg
            .lines
            .iter()
            .find(|l| l.id == line_id)
            .cloned()
            .ok_or_else(|| "未找到该固定专线".to_owned())?;
        (line, cfg.upstream.clone(), reserved_local_ports(&cfg))
    };
    let (eff_line, _ephem_ssh) = state
        .resolve_effective_line_with_ephemeral_ssh(&line)
        .await?;
    let (_, upstream_pair) =
        upstream::resolve_effective_upstream_with_exclusions(&upstream_cfg, &excluded_ports);
    let upstream_reachable = state
        .upstream_health
        .read()
        .as_ref()
        .is_some_and(|h| h.reachable);
    let snap = state
        .gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == line.id);
    Ok(
        probe::diagnose_line_connectivity(&eff_line, snap.as_ref(), upstream_pair, upstream_reachable)
            .await,
    )
}

fn commit_route_drift(
    state: &AppState,
    line: &FixedLineConfig,
    epoch: u64,
    observed: &str,
    secondary: Option<&str>,
    reason: &str,
) -> Result<(), String> {
    let current = state.config.write();
    if state.verification_epoch.load(Ordering::SeqCst) != epoch
        || !current.lines.iter().any(|l| same_probe_target(l, line))
    {
        return Err("专线已变化，请重新核验走流".into());
    }
    state
        .gateway
        .pause_line(&line.id, LineGateState::PausedByLock, reason.to_owned());
    // Route witnesses supply IPs, not geolocation or a complete probe of this exit.
    let now = Utc::now();
    let mut report = probe::pending_report(line, now, "走流核验触发漂移锁定，待复核");
    report.sentinel_checked_at = Some(now);
    report.lock_triggered = true;
    report.lock_message = Some(reason.to_owned());
    report.exit_ip = Some(observed.to_owned());
    report.witness_ips.push(observed.to_owned());
    report.witness_count = 1;
    if let Some(second) = secondary {
        report.secondary_ip = Some(second.to_owned());
        report.witness_count = 2;
        if !observed.eq_ignore_ascii_case(second) {
            report.rotation_detected = true;
            report.witness_ips.push(second.to_owned());
        }
    }
    let mut probes = state.probes.write();
    probes.insert(line.id.clone(), report);
    let _ = storage::save_probes(&probes);
    Ok(())
}

#[tauri::command]
async fn verify_target_route(
    state: State<'_, Arc<AppState>>,
    target: String,
    line_id: Option<String>,
) -> Result<RouteVerifyResult, String> {
    let host = local_api::normalize_domain(&target);
    if host.is_empty() {
        return Err("请输入要核验的网站域名或网址（如 chatgpt.com、tiktok.com）".to_owned());
    }

    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let (cfg, probes) = {
        let c = state.config.read().clone();
        let p = state.probes.read().clone();
        (c, p)
    };

    let active_temp = state.active_temp_routes();
    let matched_temp = active_temp
        .iter()
        .filter(|r| local_api::domain_matches(&host, &r.pattern))
        .max_by_key(|r| anchor_gateway::domain_guard::rule_pattern_specificity(&r.pattern))
        .cloned();
    let raw_custom_direct = if matched_temp.is_some() {
        None
    } else {
        anchor_gateway::match_custom_direct_domain(&host, &cfg.smart_router.direct_domains)
    };
    let raw_bypass = if matched_temp.is_some() {
        None
    } else {
        local_api::find_matching_bypass_domain(&cfg, &host)
    };
    let underlying_pac_rule = cfg
        .pac_rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.enabled && local_api::domain_matches(&host, &r.domain))
        .max_by(|(ia, a), (ib, b)| {
            let na = local_api::normalize_domain(&a.domain);
            let nb = local_api::normalize_domain(&b.domain);
            anchor_gateway::domain_guard::rule_pattern_specificity(&na)
                .cmp(&anchor_gateway::domain_guard::rule_pattern_specificity(&nb))
                .then_with(|| nb.cmp(&na))
                .then_with(|| ib.cmp(ia))
        })
        .map(|(_, r)| r.clone());
    let winner_t2 = [
        (
            raw_custom_direct
                .as_deref()
                .map(|d| (anchor_gateway::domain_guard::rule_pattern_specificity(d), 2u8)),
            "direct",
        ),
        (
            raw_bypass
                .as_deref()
                .map(|d| (anchor_gateway::domain_guard::rule_pattern_specificity(d), 1u8)),
            "bypass",
        ),
        (
            underlying_pac_rule
                .as_ref()
                .map(|r| (anchor_gateway::domain_guard::rule_pattern_specificity(&r.domain), 0u8)),
            "pac",
        ),
    ]
    .into_iter()
    .filter_map(|(k, kind)| k.map(|key| (key, kind)))
    .max_by_key(|(key, _)| *key)
    .map(|(_, kind)| kind);
    let custom_direct_matched = if matched_temp.is_none() && winner_t2 == Some("direct") {
        raw_custom_direct
    } else {
        None
    };
    let bypassed_by = if matched_temp.is_none() && winner_t2 == Some("bypass") {
        raw_bypass
    } else {
        None
    };
    let is_en = cfg.language == "en";
    // Unified specificity-merged Tier 2: temp_override > max-specificity(direct(2), bypass(1), pac(0)).
    let matched_rule = if let Some(ref tr) = matched_temp {
        Some(model::PacRule {
            id: "temp_override".to_owned(),
            domain: tr.pattern.clone(),
            line_id: tr.line_id.clone(),
            enabled: true,
            note: if is_en { "15-min temp override".to_owned() } else { "15分钟临时试走".to_owned() },
            preset_id: None,
        })
    } else if winner_t2 == Some("pac") {
        underlying_pac_rule.clone()
    } else {
        None
    };
    let sr_snap_for_verify = state.gateway.smart_router_snapshot();
    let physical_direct_active = custom_direct_matched.is_some()
        && sr_snap_for_verify.listening
        && sr_snap_for_verify.listen_port > 0
        && cfg.smart_router.tun_bypass_direct;

    let chosen_line = line_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|id| {
            cfg.lines
                .iter()
                .find(|l| l.id == id && !l.standby && l.local_port > 0)
        })
        .or_else(|| {
            matched_rule.as_ref().and_then(|r| {
                cfg.lines
                    .iter()
                    .find(|l| l.id == r.line_id && !l.standby && l.local_port > 0)
            })
        })
        .or_else(|| {
            underlying_pac_rule.as_ref().and_then(|r| {
                cfg.lines
                    .iter()
                    .find(|l| l.id == r.line_id && !l.standby && l.local_port > 0)
            })
        })
        .or_else(|| {
            cfg.lines
                .iter()
                .find(|l| l.enabled && !l.standby && l.local_port > 0)
        })
        .cloned();

    let Some(line) = chosen_line else {
        return Ok(RouteVerifyResult {
            target_host: host,
            pac_matched: false,
            matched_rule_domain: None,
            bypassed: bypassed_by.is_some(),
            matched_bypass_domain: bypassed_by,
            line_id: None,
            line_name: None,
            local_port: None,
            gate_state: "none".to_owned(),
            expected_exit_ip: None,
            observed_exit_ip: None,
            matches_expected_exit: false,
            witness_consistent: false,
            probe_age_secs: None,
            recent_gateway_hits_60s: 0,
            recent_processes: Vec::new(),
            bypass_leak_count: 0,
            bypass_summary: "尚无运行中的受监控工作空间或绑定进程".to_owned(),
            target_reachable: false,
            target_http_status: None,
            latency_ms: None,
            verdict: "当前尚未添加或启用任何固定住宅 IP 专线。".to_owned(),
        });
    };

    let snap = state
        .gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == line.id);
    let gate_state = snap
        .as_ref()
        .map(|s| match s.gate_state {
            LineGateState::Active => "active",
            LineGateState::PausedByLock => "pausedByLock",
            LineGateState::PausedManual => "pausedManual",
            LineGateState::Verifying => "verifying",
            LineGateState::Stopped => "stopped",
        })
        .unwrap_or("stopped")
        .to_owned();

    let line_probe = probes.get(&line.id);
    let probe_age_secs = line_probe.map(|p| {
        let latest_ts = p.sentinel_checked_at.unwrap_or(p.probed_at).max(p.probed_at);
        (Utc::now() - latest_ts).num_seconds().max(0)
    });
    let expected_exit_ip = line
        .locked_ip
        .clone()
        .or_else(|| line_probe.and_then(|p| p.exit_ip.clone()));

    // Gather 60s real gateway hits + OS-level bypass audit for 4-in-1 proof
    let cutoff_60s = Utc::now() - chrono::Duration::seconds(60);
    let matching_conns: Vec<_> = state
        .gateway
        .recent_connections(anchor_gateway::manager::MAX_RECENT_CONNECTIONS)
        .into_iter()
        .filter(|c| {
            c.line_id == line.id
                && c.started_at >= cutoff_60s
                && c.inbound_protocol != "blocked"
                && local_api::domain_matches(&c.target_host.to_ascii_lowercase(), &host)
        })
        .collect();
    let recent_gateway_hits_60s = matching_conns.len();
    let mut recent_processes: Vec<String> = Vec::new();
    for c in &matching_conns {
        if let Some(p) = &c.client_process
            && !recent_processes.contains(p)
        {
            recent_processes.push(p.clone());
        }
    }
    let audits = run_bypass_audit_cached(&state, &cfg, true).await;
    let line_audits: Vec<_> = audits.iter().filter(|a| a.line_id == line.id).collect();
    let bypass_leak_count: usize = line_audits.iter().map(|a| a.direct_bypass_count).sum();
    let bypass_summary = if bypass_leak_count > 0 {
        format!(
            "🔴 检测到 {} 条旁路直连泄漏，请立即排查下方进程审计！",
            bypass_leak_count
        )
    } else if line_audits.iter().any(|a| a.via_gateway_count > 0) {
        format!(
            "🛡️ 0 旁路实证（{} 个受监控进程全部严格走 :{}）",
            line_audits.len(),
            line.local_port
        )
    } else {
        "尚未启动绑定此专线的独立浏览器/应用进程".to_owned()
    };

    if gate_state != "active" {
        return Ok(RouteVerifyResult {
            target_host: host,
            pac_matched: matched_rule.is_some(),
            matched_rule_domain: matched_rule.map(|r| r.domain),
            bypassed: bypassed_by.is_some(),
            matched_bypass_domain: bypassed_by,
            line_id: Some(line.id),
            line_name: Some(line.name.clone()),
            local_port: Some(line.local_port),
            gate_state: gate_state.clone(),
            expected_exit_ip,
            observed_exit_ip: None,
            matches_expected_exit: false,
            witness_consistent: false,
            probe_age_secs,
            recent_gateway_hits_60s,
            recent_processes,
            bypass_leak_count,
            bypass_summary,
            target_reachable: false,
            target_http_status: None,
            latency_ms: None,
            verdict: if gate_state == "verifying" {
                format!(
                    "🟡 专线「{} (:{})」正在执行开机/唤醒零真空复核，核验一致前暂不放行连接。",
                    line.name, line.local_port
                )
            } else {
                format!(
                    "🔴 专线「{} (:{})」当前处于熔断/暂停拦截状态，已物理阻断流量以防暴露真实 IP。",
                    line.name, line.local_port
                )
            },
        });
    }

    let real_proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", line.local_port))
        .map_err(|e| e.to_string())?;
    let real_client = reqwest::Client::builder()
        .proxy(real_proxy)
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(8))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .map_err(|e| e.to_string())?;

    // When per-line Domain Guard is active, probe `target_url` through the real `line.local_port`
    // while fetching exit-IP witnesses (`ip-echo` + `ipify`) through an ephemeral guard-free gateway
    // port so StrictWhitelist rules never block internal witness endpoints!
    let mut temp_witness_gw: Option<GatewayManager> = None;
    let witness_client = if state.gateway.has_active_domain_guard(&line.id) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("核验见证端口分配失败: {e}"))?;
        let witness_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        drop(listener);

        let eff_witness = state.resolve_effective_line(&line);
        let ephem = GatewayManager::new();
        ephem.set_upstream(state.gateway.upstream());
        ephem
            .sync_lines(vec![LineSpec {
                id: format!("verify_witness_{}", eff_witness.id),
                name: eff_witness.name.clone(),
                local_port: witness_port,
                enabled: true,
                chain_mode: eff_witness.chain_mode,
                jump: eff_witness.jump.clone(),
                exit: eff_witness.exit.clone(),
                lan_share: false,
                lan_username: None,
                lan_password: None,
            }])
            .await
            .map_err(|e| format!("核验见证网关启动失败: {e}"))?;
        temp_witness_gw = Some(ephem);

        let w_proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{witness_port}"))
            .map_err(|e| e.to_string())?;
        reqwest::Client::builder()
            .proxy(w_proxy)
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(|e| e.to_string())?
    } else {
        real_client.clone()
    };

    let policy_guard_reason = match state.gateway.domain_guard().evaluate(&line.id, &host) {
        anchor_gateway::DomainGuardDecision::Block { reason, .. } => Some(reason),
        anchor_gateway::DomainGuardDecision::Allow => None,
    };
    let domain_guard_preblocked = state.gateway.domain_guard_blocks(&line.id, &host);

    let started = Instant::now();
    let target_url = format!("https://{}", host.split('/').next().unwrap_or(&host));
    let (echo_res, ip_res, site_res) = tokio::join!(
        witness_client.get("https://api.anchor-ip.cc/api/v1/ip-echo").send(),
        witness_client.get("https://api.ipify.org").send(),
        real_client.get(&target_url).send(),
    );
    if let Some(gw) = temp_witness_gw {
        gw.shutdown_all();
    }

    let echo_ip = match echo_res {
        Ok(resp) if resp.status().is_success() => resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("ip").and_then(|x| x.as_str()).map(|s| s.trim().to_owned()))
            .filter(|s| s.parse::<std::net::IpAddr>().is_ok()),
        _ => None,
    };
    let ipify_ip = match ip_res {
        Ok(resp) => resp
            .text()
            .await
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| s.parse::<std::net::IpAddr>().is_ok()),
        Err(_) => None,
    };
    let observed_exit_ip = echo_ip.clone().or_else(|| ipify_ip.clone());
    let witness_consistent = match (&echo_ip, &ipify_ip) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (Some(_), None) | (None, Some(_)) => true,
        _ => false,
    };

    let mut header_guard_blocked = false;
    let (mut target_reachable, mut target_http_status) = match site_res {
        Ok(resp) => {
            if resp
                .headers()
                .get("x-anchorip-block")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("domain-guard"))
            {
                header_guard_blocked = true;
                (false, Some(resp.status().as_u16()))
            } else {
                (true, Some(resp.status().as_u16()))
            }
        }
        Err(_) => (false, None),
    };
    let domain_guard_blocked = domain_guard_preblocked || header_guard_blocked;
    if domain_guard_blocked {
        target_reachable = false;
        if target_http_status.is_none() {
            target_http_status = Some(403);
        }
    }
    let latency_ms = Some(started.elapsed().as_millis() as u64);

    let mut gate_state = gate_state;
    let matches_expected_exit = witness_consistent
        && match (&expected_exit_ip, &observed_exit_ip) {
            (Some(exp), Some(obs)) => exp.eq_ignore_ascii_case(obs),
            (None, Some(_)) => true,
            _ => false,
        };

    // If live route verification catches an active IP drift or multi-witness split on an ExactIpLock
    // line right now, trigger Fail-Closed `PausedByLock` immediately instead of waiting for the 30s sentinel!
    if let Some(observed) = observed_exit_ip.as_deref()
        && !matches_expected_exit
        && line.protection_mode == ProtectionMode::ExactIpLock
    {
        let mismatch_desc = if !witness_consistent {
            format!(
                "走流核验检出多源出口分歧（{} vs {}），已立即触发防漂移物理熔断",
                echo_ip.as_deref().unwrap_or("—"),
                ipify_ip.as_deref().unwrap_or("—")
            )
        } else {
            format!(
                "走流核验检出出口漂移：锁定基准 {}，实测变为 {}，已立即触发物理熔断",
                expected_exit_ip.as_deref().unwrap_or("—"),
                observed
            )
        };
        let secondary = echo_ip.as_ref().and(ipify_ip.as_deref());
        commit_route_drift(&state, &line, epoch, observed, secondary, &mismatch_desc)?;
        gate_state = "pausedByLock".to_owned();
        let ev = GuardEvent {
            id: Uuid::new_v4().to_string(),
            ts: Utc::now(),
            line_id: Some(line.id.clone()),
            line_name: line.name.clone(),
            kind: "lock_paused".to_owned(),
            severity: "error".to_owned(),
            message: mismatch_desc,
            detail: None,
        };
        state.maybe_dispatch_alert(&ev);
        state.push_event(ev);
    }

    let pac_matched = matched_rule.is_some();
    let effective_bypass = custom_direct_matched.clone().or(bypassed_by.clone());
    let verdict = if let Some(ref cd) = custom_direct_matched {
        if !physical_direct_active {
            if is_en {
                format!(
                    "⚠️ Custom direct rule ({cd}) matches \"{host}\", but Smart Router is offline or TUN-bypass is disabled — browser uses plain DIRECT (does not bypass TUN/Fake-IP)."
                )
            } else {
                format!(
                    "⚠️ 「{host}」命中自定义直连规则（{cd}），但智能总口未开启或穿透 TUN 已关闭，当前仅走浏览器普通 DIRECT（未能穿透 TUN / Fake-IP）。"
                )
            }
        } else if is_en {
            if underlying_pac_rule.is_some() {
                format!(
                    "⚠️ Physical Direct Override: \"{host}\" matches a fixed-line rule, but custom physical direct rule ({cd}) takes priority — traffic bypasses proxy & TUN."
                )
            } else {
                format!(
                    "⚡ Physical Direct: \"{host}\" matches custom physical direct rule ({cd}) and exits directly via your physical NIC (bypassing TUN/Fake-IP)."
                )
            }
        } else if underlying_pac_rule.is_some() {
            format!(
                "⚡ 物理真直连覆盖提醒：「{host}」虽在分流名单中，但已被自定义物理真直连规则（{cd}）置顶覆盖，直接走本地物理宽带出站（不消耗住宅 IP 流量）！"
            )
        } else {
            format!(
                "⚡ 「{host}」命中自定义物理真直连规则（{cd}），流量将绕过代理与虚拟网卡直接走本机物理宽带出站。"
            )
        }
    } else if let Some(ref bd) = bypassed_by {
        if is_en {
            if underlying_pac_rule.is_some() {
                format!(
                    "⚠️ Bypass Override: \"{host}\" is in your routing rules, but Data-Saver Bypass ({bd}) overrides it to DIRECT."
                )
            } else {
                format!(
                    "ℹ️ \"{host}\" matches Data-Saver Bypass ({bd}) and routes directly without using residential quota."
                )
            }
        } else if underlying_pac_rule.is_some() {
            format!(
                "⚠️ 直连覆盖提醒：「{}」虽在分流名单中，但已被省流排除规则（{}）置顶覆盖为直连（不走固定 IP）！若需走固定出口，请前往「分流与场景」将其从省流排除移除。",
                host, bd
            )
        } else {
            format!(
                "ℹ️ 「{}」当前命中大文件省流排除规则（{}），日常浏览器将直连访问而不消耗住宅 IP 流量。",
                host, bd
            )
        }
    } else if domain_guard_blocked && (observed_exit_ip.is_none() || matches_expected_exit) {
        if is_en {
            format!(
                "🛡️ Domain Guard blocked \"{host}\" on line \"{}\" (:{}) ({}){}.",
                line.name,
                line.local_port,
                policy_guard_reason.as_deref().unwrap_or("HTTP 403 · Domain Guard"),
                observed_exit_ip
                    .as_deref()
                    .map(|ip| format!("; fixed exit {ip} itself is healthy"))
                    .unwrap_or_default()
            )
        } else {
            format!(
                "🛡️ 本机专线域名防火墙已拦截：「{}」在专线「{} (:{})」上被规则阻断（{}）{}。如需放行可在流量监控列表点击「一键加入允许名单」或在专线编辑中调整域名守卫。",
                host,
                line.name,
                line.local_port,
                policy_guard_reason
                    .as_deref()
                    .unwrap_or("HTTP 403 · 命中专线域名防火墙"),
                observed_exit_ip
                    .as_deref()
                    .map(|ip| format!("；专线自身固定出口 {} 在线正常", ip))
                    .unwrap_or_default()
            )
        }
    } else {
        match (&observed_exit_ip, matches_expected_exit, pac_matched) {
            (Some(obs), true, true) => if is_en {
                format!(
                    "✅ Verified: \"{host}\" is bound in PAC and exits via :{} at fixed IP {obs} (target {}).",
                    line.local_port,
                    target_http_status
                        .map(|c| format!("HTTP {c}"))
                        .unwrap_or_else(|| "timeout".to_owned())
                )
            } else {
                format!(
                    "✅ 核验通过：日常浏览器 PAC 已绑定「{}」，实测经由 :{} 走出固定 IP {}（目标站 {}）！",
                    host,
                    line.local_port,
                    obs,
                    target_http_status
                        .map(|c| format!("HTTP {c}"))
                        .unwrap_or_else(|| "连接超时".to_owned())
                )
            },
            (Some(obs), true, false) => if is_en {
                format!(
                    "⚠️ Line healthy (exits via :{} at fixed IP {obs}), but \"{host}\" is not bound in Browser Rules yet.",
                    line.local_port
                )
            } else {
                format!(
                    "⚠️ 专线实测正常（经 :{} 走出固定 IP {}），但「{}」尚未勾选进日常浏览器分流名单！建议点右侧一键绑定，或通过隔离浏览器访问。",
                    line.local_port, obs, host
                )
            },
            (Some(obs), false, _) => {
                if !witness_consistent {
                    if is_en {
                        format!(
                            "🔴 Multi-witness split detected ({} / {}). {}",
                            echo_ip.as_deref().unwrap_or("—"),
                            ipify_ip.as_deref().unwrap_or("—"),
                            if gate_state == "pausedByLock" {
                                "Fail-Closed lock engaged immediately."
                            } else {
                                "Check line or enable Exact IP Lock."
                            }
                        )
                    } else {
                        format!(
                            "🔴 多源出口分歧警告：实测出现两个不同公网出口（{} / {}），疑似轮换或伪装代理！{}",
                            echo_ip.as_deref().unwrap_or("—"),
                            ipify_ip.as_deref().unwrap_or("—"),
                            if gate_state == "pausedByLock" {
                                "已立即触发防漂移物理熔断。"
                            } else {
                                "请立即排查或开启精确 IP 锁！"
                            }
                        )
                    }
                } else if is_en {
                    format!(
                        "🔴 Exit IP mismatch: observed {obs}, expected {}. {}",
                        expected_exit_ip.as_deref().unwrap_or("—"),
                        if gate_state == "pausedByLock" {
                            "Fail-Closed lock engaged immediately."
                        } else {
                            "Run a probe and verify lock baseline."
                        }
                    )
                } else {
                    format!(
                        "🔴 出口不一致警告：实测走出 {}，与预期固定 IP {} 不一致！{}",
                        obs,
                        expected_exit_ip.as_deref().unwrap_or("—"),
                        if gate_state == "pausedByLock" {
                            "已立即触发防漂移物理熔断。"
                        } else {
                            "请立即执行体检锁定！"
                        }
                    )
                }
            }
            (None, _, _) => if is_en {
                format!(
                    "❌ Line \"{}\" (:{}) could not reach the internet. Run Troubleshooting to check gateway or credentials.",
                    line.name, line.local_port
                )
            } else {
                format!(
                    "❌ 专线「{} (:{})」当前未能连出公网，请使用「一键排障」检查前置通道或代理账密。",
                    line.name, line.local_port
                )
            },
        }
    };

    Ok(RouteVerifyResult {
        target_host: host,
        pac_matched,
        matched_rule_domain: matched_rule.map(|r| r.domain),
        bypassed: effective_bypass.is_some(),
        matched_bypass_domain: effective_bypass,
        line_id: Some(line.id),
        line_name: Some(line.name),
        local_port: Some(line.local_port),
        gate_state,
        expected_exit_ip,
        observed_exit_ip,
        matches_expected_exit,
        witness_consistent,
        probe_age_secs,
        recent_gateway_hits_60s,
        recent_processes,
        bypass_leak_count,
        bypass_summary,
        target_reachable,
        target_http_status,
        latency_ms,
        verdict,
    })
}

pub(crate) fn is_trusted_update_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.starts_with("https://") || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    if host == "anchor-ip.cc" || host.ends_with(".anchor-ip.cc") {
        return true;
    }
    if host == "github.com" {
        return parsed
            .path()
            .to_ascii_lowercase()
            .starts_with("/caseyjie-create/anchorip-studio/releases/download/");
    }
    false
}

fn is_trusted_update_redirect_target(url: &reqwest::Url) -> bool {
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    host == "anchor-ip.cc"
        || host.ends_with(".anchor-ip.cc")
        || (host == "github.com"
            && url
                .path()
                .to_ascii_lowercase()
                .starts_with("/caseyjie-create/anchorip-studio/releases/download/"))
        || host == "objects.githubusercontent.com"
        || host == "release-assets.githubusercontent.com"
}

async fn fetch_update_installer_bytes(
    url: &str,
    proxy: Option<ProxyEndpoint>,
) -> Result<Vec<u8>, String> {
    const MAX_INSTALLER_BYTES: usize = 64 * 1024 * 1024;
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 6 {
            attempt.error("更新跳转次数超出限制")
        } else if !is_trusted_update_redirect_target(attempt.url()) {
            attempt.error("更新重定向目标未通过官方域名白名单校验")
        } else {
            attempt.follow()
        }
    });
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(12))
        .timeout(Duration::from_secs(90))
        .redirect(redirect_policy)
        .user_agent(format!(
            "AnchorIP-Studio-Updater/{}",
            env!("CARGO_PKG_VERSION")
        ));
    if let Some(ep) = proxy {
        let p = alerts::build_reqwest_proxy(&ep).map_err(|e| e.to_string())?;
        builder = builder.proxy(p);
    } else {
        builder = builder.no_proxy();
    }

    let client = builder.build().map_err(|e| e.to_string())?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("下载请求失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("下载服务器返回 HTTP {}", resp.status()));
    }
    if let Some(cl) = resp.content_length()
        && cl > MAX_INSTALLER_BYTES as u64
    {
        return Err("安装包体积超出安全上限 (64 MiB)".to_owned());
    }
    let mut out = Vec::with_capacity(4 * 1024 * 1024);
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("下载中断: {e}"))? {
        if out.len() + chunk.len() > MAX_INSTALLER_BYTES {
            return Err("安装包体积超出安全上限 (64 MiB)".to_owned());
        }
        out.extend_from_slice(&chunk);
    }
    if out.len() < 1024 {
        return Err("下载的安装包内容不完整".to_owned());
    }
    Ok(out)
}

#[tauri::command]
async fn download_and_install_update(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    version: String,
    download_url: String,
    expected_sha256: Option<String>,
) -> Result<String, String> {
    use sha2::{Digest, Sha256};

    if state
        .update_installing
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("升级安装包正在下载或启动中，请勿重复点击".to_owned());
    }
    struct UpdateGuard<'a>(&'a AtomicBool);
    impl Drop for UpdateGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _install_guard = UpdateGuard(&state.update_installing);

    if !is_trusted_update_url(&download_url) {
        return Err(
            "更新下载地址未通过官方域名校验（仅允许 anchor-ip.cc 与官方 GitHub Release HTTPS 地址）"
                .to_owned(),
        );
    }
    let clean_expected_sha = expected_sha256
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(ref sha) = clean_expected_sha
        && (sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err("提供的 SHA-256 校验值格式无效".to_owned());
    }

    // Try direct HTTPS download first; if blocked/slow on domestic network, transparently fall back
    // to the user's read-only detected local upstream proxy while keeping full SHA-256/PE verification.
    let (_, upstream_cfg) = upstream::resolve_effective_upstream(&state.config.read().upstream);
    let bytes = match fetch_update_installer_bytes(&download_url, None).await {
        Ok(b) => b,
        Err(direct_err) => {
            if let Some(primary) = upstream_cfg.primary {
                match fetch_update_installer_bytes(&download_url, Some(primary)).await {
                    Ok(b) => b,
                    Err(_) => {
                        if let Some(backup) = upstream_cfg.backup {
                            fetch_update_installer_bytes(&download_url, Some(backup)).await?
                        } else {
                            return Err(format!("直连与本机通道下载安装包均未成功：{direct_err}"));
                        }
                    }
                }
            } else {
                return Err(direct_err);
            }
        }
    };

    if let Some(ref expected) = clean_expected_sha {
        let actual = hex::encode(Sha256::digest(&bytes));
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(
                "安装包 SHA-256 完整性校验未通过，已自动丢弃并拒绝运行以保护系统安全".to_owned(),
            );
        }
    }

    #[cfg(windows)]
    if bytes.len() < 256 || &bytes[0..2] != b"MZ" {
        return Err("下载的文件不是有效的 Windows 安装程序 (.exe)，请点击手动下载重试".to_owned());
    }

    let safe_ver: String = version
        .trim()
        .trim_start_matches(['v', 'V'])
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(24)
        .collect();
    let ver_tag = if safe_ver.is_empty() { "latest" } else { &safe_ver };

    #[cfg(windows)]
    let ext = "exe";
    #[cfg(target_os = "macos")]
    let ext = "dmg";
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let ext = "bin";

    let primary_path = std::env::temp_dir().join(format!("AnchorIP-Studio-Setup-v{ver_tag}.{ext}"));
    let file_path = if std::fs::write(&primary_path, &bytes).is_ok() {
        primary_path
    } else {
        let fallback_path = std::env::temp_dir().join(format!(
            "AnchorIP-Studio-Setup-v{ver_tag}-{}.{ext}",
            &Uuid::new_v4().simple().to_string()[..6]
        ));
        std::fs::write(&fallback_path, &bytes)
            .map_err(|e| format!("写入临时安装文件失败: {e}"))?;
        fallback_path
    };

    #[cfg(windows)]
    {
        let launch_path = file_path.clone();
        let shell_code = tokio::task::spawn_blocking(move || -> isize {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::UI::Shell::ShellExecuteW;
            use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

            let verb: Vec<u16> = std::ffi::OsStr::new("open")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let target: Vec<u16> = launch_path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let res = unsafe {
                ShellExecuteW(
                    std::ptr::null_mut(),
                    verb.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    SW_SHOWNORMAL,
                )
            };
            res as isize
        })
        .await
        .map_err(|e| format!("拉起安装向导线程失败: {e}"))?;

        if shell_code <= 32 {
            if shell_code == 5 {
                return Err(
                    "已取消 Windows 安装授权（UAC），AnchorIP Studio 与全部固定专线保持正常运行；如需升级可重新点击或改用手动下载"
                        .to_owned(),
                );
            }
            return Err(format!(
                "启动安装向导未成功（系统返回码 {shell_code}），AnchorIP Studio 保持运行，请点击手动下载重试"
            ));
        }

        state.quitting.store(true, Ordering::Release);
        let st_exit = Arc::clone(&state);
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            st_exit.harvest_and_flush_traffic_ledger();
            st_exit.hotkey.unregister();
            st_exit.remote_panel.stop();
            st_exit.agent_leases.release_all(&st_exit.gateway);
            st_exit.ssh_jump.shutdown_all();
            st_exit.gateway.shutdown_all();
            app_clone.exit(0);
        });
        Ok(format!(
            "已下载并校验 v{ver_tag} 安装包，正在启动升级向导…"
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let _ = &app;
        let _ = &state;
        std::process::Command::new("open")
            .arg(&file_path)
            .spawn()
            .map_err(|e| format!("打开安装包失败: {e}"))?;
        Ok(format!("已下载 v{ver_tag} 安装镜像并打开，请拖入 Applications 完成升级"))
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = &app;
        let _ = &state;
        Ok(format!("已下载更新文件至 {}", file_path.display()))
    }
}

#[tauri::command]
async fn check_lan_firewall_status(port: u16) -> LanFirewallStatus {
    let allow_command = format!(
        "New-NetFirewallRule -DisplayName \"AnchorIP Studio LAN (:{port})\" -Direction Inbound -LocalPort {port} -Protocol TCP -Profile Private -Action Allow"
    );
    #[cfg(windows)]
    {
        let rule_detected = tokio::task::spawn_blocking(move || {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let ps = format!(
                "$r = Get-NetFirewallPortFilter -Protocol TCP -ErrorAction SilentlyContinue | Where-Object {{ $_.LocalPort -eq '{port}' }}; if ($r) {{ 'ALLOW_FOUND' }}"
            );
            std::process::Command::new("powershell.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
                .output()
                .ok()
                .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("ALLOW_FOUND"))
        })
        .await
        .unwrap_or(false);

        LanFirewallStatus {
            platform: "windows".to_owned(),
            rule_detected,
            allow_command,
        }
    }
    #[cfg(not(windows))]
    {
        LanFirewallStatus {
            platform: std::env::consts::OS.to_owned(),
            rule_detected: true,
            allow_command,
        }
    }
}

fn maybe_spawn_telemetry_heartbeat(state: Arc<AppState>) {
    maybe_spawn_telemetry_heartbeat_inner(state, false);
}

fn maybe_spawn_telemetry_heartbeat_inner(
    state: Arc<AppState>,
    bypass_backoff_if_unregistered: bool,
) {
    if !state.config.read().telemetry_enabled {
        return;
    }
    let now_utc = Utc::now();
    let today_utc = now_utc.format("%Y-%m-%d").to_string();
    let today_local = chrono::Local::now().format("%Y-%m-%d").to_string();
    let now_unix = now_utc.timestamp();
    let current_ver = env!("CARGO_PKG_VERSION");
    let (backoff, is_unregistered) = {
        let store = state.telemetry.read();
        if !telemetry::needs_heartbeat_flush_with_version(
            &store,
            &today_utc,
            &today_local,
            current_ver,
            now_unix,
        ) {
            return;
        }
        (
            telemetry::heartbeat_retry_backoff(&store),
            store.last_heartbeat_date.is_none(),
        )
    };
    if !(bypass_backoff_if_unregistered && is_unregistered)
        && state
            .last_telemetry_attempt
            .read()
            .is_some_and(|ts| ts.elapsed() < backoff)
    {
        return;
    }
    if state
        .telemetry_flushing
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        if bypass_backoff_if_unregistered && is_unregistered {
            state.telemetry_retry_pending.store(true, Ordering::Release);
        }
        return;
    }
    *state.last_telemetry_attempt.write() = Some(Instant::now());

    tokio::spawn(async move {
        let (cfg, excluded_ports, probes, snapshot_store) = {
            let c = state.config.read().clone();
            let excluded = reserved_local_ports(&c);
            let p = state.probes.read().clone();
            let s = state.telemetry.read().clone();
            (c, excluded, p, s)
        };
        if cfg.telemetry_enabled {
            let payload = telemetry::build_l2_payload(&cfg, &probes, &snapshot_store);
            let sent_clicks = payload.partner_clicks.clone();
            let mut delivered = telemetry::send_l2_heartbeat(&payload, &[]).await;
            if !delivered {
                let mut fresh_fallbacks =
                    alerts::collect_upstream_fallbacks(&state.gateway.upstream());
                if fresh_fallbacks.is_empty() {
                    fresh_fallbacks =
                        upstream::discover_quick_fallback_proxies(&cfg.upstream, &excluded_ports)
                            .await;
                }
                if !fresh_fallbacks.is_empty() {
                    delivered = telemetry::send_l2_heartbeat(&payload, &fresh_fallbacks).await;
                }
            }
            if !delivered
                && state.telemetry_retry_pending.swap(false, Ordering::AcqRel)
                && state.telemetry.read().last_heartbeat_date.is_none()
            {
                let mut fresh_fallbacks =
                    alerts::collect_upstream_fallbacks(&state.gateway.upstream());
                if fresh_fallbacks.is_empty() {
                    fresh_fallbacks =
                        upstream::discover_quick_fallback_proxies(&cfg.upstream, &excluded_ports)
                            .await;
                }
                delivered = telemetry::send_l2_heartbeat(&payload, &fresh_fallbacks).await;
            }
            state.telemetry_retry_pending.store(false, Ordering::Release);
            if delivered {
                let mut store = state.telemetry.write();
                store.last_heartbeat_date = Some(today_utc);
                store.last_heartbeat_local_date = Some(today_local);
                store.last_heartbeat_version = Some(payload.app_version.clone());
                store.last_heartbeat_unix = Some(Utc::now().timestamp());
                for (k, sent_count) in sent_clicks {
                    if let Some(cur) = store.pending_partner_clicks.get_mut(&k) {
                        *cur = cur.saturating_sub(sent_count);
                        if *cur == 0 {
                            store.pending_partner_clicks.remove(&k);
                        }
                    }
                }
                telemetry::save_telemetry_store(&store);
            }
        }
        state.telemetry_flushing.store(false, Ordering::Release);
    });
}

/// Combined early-exit handler for:
/// 1. Desktop Shortcut launches (`--launch-workspace <id>`)
/// 2. Single-instance auto-wakeup (if AnchorIP Studio is already running in tray, brings it to focus
///    and exits `0` instead of opening a conflicting second instance).
pub fn try_handle_early_exit() -> Option<i32> {
    if let Some(code) = try_handle_cli_args() {
        return Some(code);
    }
    try_wake_existing_instance()
}

fn try_wake_existing_instance() -> Option<i32> {
    let cfg = storage::load_config().ok()?;
    let port = if cfg.local_api_port == 0 {
        18199
    } else {
        cfg.local_api_port
    };
    // Fast 0.05ms check: if port is free, no existing instance is running -> proceed immediately
    if let Ok(probe_listener) = std::net::TcpListener::bind(("127.0.0.1", port)) {
        drop(probe_listener);
        return None;
    }

    let start_hidden = std::env::args().any(|a| a == "--minimized");
    let token = cfg.api_token;
    if token.trim().is_empty() {
        return None;
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let woke = rt.block_on(async move {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(900))
            .build()
            .ok()?;
        let auth = format!("Bearer {token}");
        let resp = if start_hidden {
            client
                .get(format!("http://127.0.0.1:{port}/api/v1/status"))
                .header("Authorization", &auth)
                .send()
                .await
                .ok()?
        } else {
            client
                .post(format!("http://127.0.0.1:{port}/api/v1/window/show"))
                .header("Authorization", &auth)
                .send()
                .await
                .ok()?
        };
        resp.status().is_success().then_some(())
    });

    woke.map(|_| 0)
}

/// Headless fast-path for Desktop Shortcuts (`anchorip-studio.exe --launch-workspace <id>`).
/// Delegates launch through the running daemon's authenticated Local API so Fail-Closed checks
/// and WebRTC/TZ/Lang flags are ALWAYS enforced. Auto-starts Studio minimized if not running.
pub fn try_handle_cli_args() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    let idx = args.iter().position(|a| a == "--launch-workspace")?;
    let workspace_id = args.get(idx + 1)?.trim().to_owned();
    if workspace_id.is_empty() {
        return Some(1);
    }

    let Ok(cfg) = storage::load_config() else {
        show_cli_block_notice(CONFIG_LOAD_ERROR);
        return Some(1);
    };
    let port = if cfg.local_api_port == 0 {
        18199
    } else {
        cfg.local_api_port
    };
    let token = cfg.api_token;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let result = rt.block_on(async move {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?;

        let launch_url = format!("http://127.0.0.1:{port}/api/v1/workspaces/launch");
        let status_url = format!("http://127.0.0.1:{port}/api/v1/status");
        let auth = format!("Bearer {token}");

        // If Studio daemon is not running yet, spawn it minimized and wait up to 8s
        let alive = client
            .get(&status_url)
            .header("Authorization", &auth)
            .send()
            .await
            .is_ok();
        if !alive {
            if let Ok(exe) = std::env::current_exe() {
                let _ = std::process::Command::new(exe).arg("--minimized").spawn();
            }
            let mut ready = false;
            for _ in 0..16 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if client
                    .get(&status_url)
                    .header("Authorization", &auth)
                    .send()
                    .await
                    .is_ok()
                {
                    ready = true;
                    break;
                }
            }
            if !ready {
                return Err(
                    "无法连接 AnchorIP Studio 守护进程，请先打开主程序确保固定 IP 端口在线"
                        .to_owned(),
                );
            }
        }

        let resp = client
            .post(&launch_url)
            .header("Authorization", &auth)
            .json(&serde_json::json!({ "workspaceId": workspace_id }))
            .send()
            .await
            .map_err(|e| format!("调用本地守护接口失败: {e}"))?;

        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        if status.is_success() {
            Ok(())
        } else {
            Err(body
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("固定专线未就绪或已触发防漂移熔断，已阻止启动")
                .to_owned())
        }
    });

    match result {
        Ok(()) => Some(0),
        Err(msg) => {
            show_cli_block_notice(&msg);
            Some(1)
        }
    }
}

fn show_cli_block_notice(message: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const PS_NOTICE: &str = r#"$ws = New-Object -ComObject WScript.Shell; $ws.Popup($env:ANCHOR_IP_BLOCK_MSG, 0, 'AnchorIP Studio', 48) | Out-Null"#;
        let _ = std::process::Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", PS_NOTICE])
            .env("ANCHOR_IP_BLOCK_MSG", message)
            .status();
    }
    #[cfg(not(windows))]
    {
        eprintln!("[AnchorIP Studio] {message}");
    }
}

#[tauri::command]
async fn save_smart_router_settings(
    state: State<'_, Arc<AppState>>,
    mut settings: model::SmartRouterSettings,
) -> Result<anchor_gateway::SmartRouterSnapshot, String> {
    if settings.listen_port == 0 {
        settings.listen_port = anchor_gateway::DEFAULT_SMART_ROUTER_PORT;
    }
    if settings.listen_port < 1024 {
        return Err("智能分流总口端口须在 1024–65535 之间".to_owned());
    }
    if settings.lan_share {
        let user_ok = settings
            .lan_username
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty());
        let pass_ok = settings
            .lan_password
            .as_deref()
            .is_some_and(|p| p.trim().len() >= 4);
        if !user_ok || !pass_ok {
            return Err("开启智能总口局域网共享必须设置账号与至少 4 位密码".to_owned());
        }
    }
    let prev_smart_router = {
        let mut guard = state.config.write();
        let api_port = if guard.local_api_port == 0 {
            18199
        } else {
            guard.local_api_port
        };
        let panel_port = if guard.remote_panel.listen_port == 0 {
            18198
        } else {
            guard.remote_panel.listen_port
        };
        if settings.listen_port == api_port || settings.listen_port == panel_port {
            return Err(format!(
                "端口 :{} 与本地控制接口冲突，请换用其他端口",
                settings.listen_port
            ));
        }
        if guard
            .lines
            .iter()
            .any(|l| !l.standby && l.local_port == settings.listen_port)
        {
            return Err(format!(
                "端口 :{} 已被某条固定专线占用，请换用其他端口",
                settings.listen_port
            ));
        }
        let mut next = guard.clone();
        next.smart_router = settings;
        storage::save_config(&next).map_err(|e| e.to_string())?;
        std::mem::replace(&mut guard.smart_router, next.smart_router)
    };
    if let Err(e) = state.sync_smart_router().await {
        let mut guard = state.config.write();
        let mut rollback = guard.clone();
        rollback.smart_router = prev_smart_router;
        if storage::save_config(&rollback).is_ok() {
            *guard = rollback;
        }
        return Err(e.to_string());
    }
    Ok(state.gateway.smart_router_snapshot())
}

#[tauri::command]
fn get_smart_router_status(
    state: State<'_, Arc<AppState>>,
) -> anchor_gateway::SmartRouterSnapshot {
    state.gateway.smart_router_snapshot()
}

#[tauri::command]
fn get_wsl_bridge_snippet(state: State<'_, Arc<AppState>>) -> Result<serde_json::Value, String> {
    let cfg = state.config.read().clone();
    let port = if cfg.smart_router.listen_port == 0 {
        anchor_gateway::DEFAULT_SMART_ROUTER_PORT
    } else {
        cfg.smart_router.listen_port
    };
    let snap = state.gateway.smart_router_snapshot();
    let lan_ip = anchor_gateway::detect_lan_ipv4();
    let loopback_url = format!("http://127.0.0.1:{port}");
    let socks_url = format!("socks5h://127.0.0.1:{port}");
    let wsl_bash = format!(
        "# WSL2 Mirrored 模式直接用 127.0.0.1；NAT 模式自动探测 Windows 宿主机 IP\n\
         if curl -s --max-time 1 http://127.0.0.1:{port} >/dev/null 2>&1; then\n\
           ANCHOR_HOST=\"127.0.0.1\"\n\
         else\n\
           ANCHOR_HOST=$(ip route show | awk '/default/ {{print $3; exit}}')\n\
         fi\n\
         export HTTP_PROXY=\"http://$ANCHOR_HOST:{port}\"\n\
         export HTTPS_PROXY=\"http://$ANCHOR_HOST:{port}\"\n\
         export ALL_PROXY=\"socks5h://$ANCHOR_HOST:{port}\"\n\
         export NO_PROXY=\"localhost,127.0.0.1,.local\"\n\
         export NODE_USE_ENV_PROXY=1"
    );
    let powershell = format!(
        "$env:HTTP_PROXY=\"{loopback_url}\"\n\
         $env:HTTPS_PROXY=\"{loopback_url}\"\n\
         $env:ALL_PROXY=\"{socks_url}\"\n\
         $env:NO_PROXY=\"localhost,127.0.0.1,.local\"\n\
         $env:NODE_USE_ENV_PROXY=\"1\""
    );
    let docker_env = format!(
        "HTTP_PROXY=http://host.docker.internal:{port}\n\
         HTTPS_PROXY=http://host.docker.internal:{port}\n\
         NO_PROXY=localhost,127.0.0.1,.local\n\
         NODE_USE_ENV_PROXY=1"
    );
    Ok(serde_json::json!({
        "port": port,
        "enabled": snap.enabled,
        "listening": snap.listening,
        "allowWslDockerBridge": snap.allow_wsl_docker_bridge,
        "wslSubnets": snap.wsl_subnets,
        "lanIp": lan_ip,
        "loopbackHttp": loopback_url,
        "loopbackSocks5": socks_url,
        "wslBash": wsl_bash,
        "powershell": powershell,
        "dockerEnv": docker_env,
    }))
}

#[tauri::command]
async fn test_ssh_jump_connection(
    state: State<'_, Arc<AppState>>,
    ssh_jump: model::SshJumpConfig,
) -> Result<ssh_jump::SshJumpTestResult, String> {
    let upstream = state.gateway.upstream();
    ssh_jump::test_ssh_jump(ssh_jump, &upstream)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn benchmark_line_quality(
    state: State<'_, Arc<AppState>>,
    line_id: String,
    target_host: Option<String>,
    stream_frames: Option<u32>,
    stream_interval_ms: Option<u64>,
) -> Result<line_benchmark::LineBenchmarkReport, String> {
    let line = state
        .config
        .read()
        .lines
        .iter()
        .find(|l| l.id == line_id)
        .cloned()
        .ok_or_else(|| "未找到指定固定专线".to_owned())?;
    let (eff, _ephem_ssh) = state
        .resolve_effective_line_with_ephemeral_ssh(&line)
        .await?;
    let spec = LineSpec {
        id: eff.id.clone(),
        name: eff.name.clone(),
        local_port: eff.local_port,
        enabled: true,
        chain_mode: eff.chain_mode,
        jump: eff.jump.clone(),
        exit: eff.exit.clone(),
        lan_share: false,
        lan_username: None,
        lan_password: None,
    };
    let upstream = state.gateway.upstream();
    let rep = line_benchmark::benchmark_line_hops_and_stream(
        &eff,
        &spec,
        &upstream,
        target_host.as_deref(),
        stream_frames.unwrap_or(10),
        stream_interval_ms.unwrap_or(3000),
    )
    .await
    .map_err(|e| format!("{e:#}"))?;
    maybe_submit_asn_radar_sse_pulse(&state, &line.id, rep.stream.stable);
    Ok(rep)
}

fn canonical_lease_domains(raw: &[String]) -> Result<Vec<String>, (u16, String)> {
    let mut rules: Vec<_> = raw
        .iter()
        .map(|rule| anchor_gateway::domain_guard::normalize_rule_pattern(rule))
        .collect();
    if rules.iter().any(String::is_empty) {
        return Err((400, "租借域名白名单含无效条目".to_owned()));
    }
    rules.sort_unstable();
    rules.dedup();
    Ok(rules)
}

pub(crate) async fn lease_workspace_internal(
    state: &Arc<AppState>,
    ws_id: &str,
    purpose: String,
    budget_mb: Option<u64>,
    allowed_domains: Vec<String>,
    ttl_mins: Option<u64>,
    from_mcp: bool,
) -> Result<agent_lease::AgentLeaseRecord, (u16, String)> {
    let ws_id = ws_id.trim();
    if ws_id.is_empty() {
        return Err((400, "workspaceId 不能为空".to_owned()));
    }

    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let (cfg_mcp, all_workspaces, ws, line) = {
        let cfg = state.config.read();
        if from_mcp {
            if !cfg.mcp_control.allow_browser_orchestration {
                return Err((
                    403,
                    "MCP_CONTROL_DISABLED: AI Agent 浏览器编排总开关未开启，请在 AnchorIP Studio 设置中主动授权"
                        .to_owned(),
                ));
            }
            if !cfg
                .mcp_control
                .allowed_workspace_ids
                .iter()
                .any(|id| id == ws_id)
            {
                return Err((
                    403,
                    format!(
                        "MCP_WORKSPACE_NOT_ALLOWED: 工作空间「{ws_id}」未列入 MCP 可编排白名单，请在设置中勾选授权"
                    ),
                ));
            }
        }
        let ws = cfg
            .workspaces
            .iter()
            .find(|w| w.id == ws_id)
            .cloned()
            .ok_or_else(|| (404, format!("未找到工作空间: {ws_id}")))?;
        if ws.kind != model::WorkspaceKind::Browser {
            return Err((400, "仅浏览器类隔离工作空间支持 AI Agent 租借编排".to_owned()));
        }
        let is_gecko_ws = matches!(
            ws.browser,
            Some(model::BrowserKind::Firefox | model::BrowserKind::Camoufox)
        ) || (ws.browser == Some(model::BrowserKind::Custom)
            && ws
                .custom_browser_path
                .as_deref()
                .is_some_and(|p| {
                    let low = p.to_ascii_lowercase();
                    low.contains("firefox") || low.contains("camoufox")
                }));
        if is_gecko_ws {
            return Err((
                400,
                "Gecko 内核（Firefox / Camoufox）不支持 Chromium CDP 端口接管，AI Agent 租借请选用 Chrome / Edge / Brave / CloakBrowser 工作空间"
                    .to_owned(),
            ));
        }
        let line = cfg
            .lines
            .iter()
            .find(|l| l.id == ws.line_id)
            .cloned()
            .ok_or_else(|| (404, "该工作空间绑定的固定专线不存在".to_owned()))?;
        (cfg.mcp_control.clone(), cfg.workspaces.clone(), ws, line)
    };

    if line.standby || line.local_port == 0 || !line.enabled {
        return Err((
            409,
            "绑定的固定专线未启用或位于热备池，无法提供 AI Agent 租借通道".to_owned(),
        ));
    }

    // Fail-Closed gate check MUST run BEFORE any idempotent lease reuse so a paused/drifted
    // or unbound line NEVER returns `200 OK` with an active lease.
    let mut is_verifying = false;
    match state
        .gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == line.id)
    {
        Some(snap) if !snap.listening => {
            return Err((
                409,
                format!("专线「{}」本地网关监听未就绪，已拒绝租借", line.name),
            ));
        }
        Some(snap) => {
            if snap.gate_state == LineGateState::Verifying {
                is_verifying = true;
            } else if snap.gate_state != LineGateState::Active {
                return Err((
                    409,
                    format!(
                        "LINE_PAUSED_FAIL_CLOSED: 专线「{}」处于熔断/暂停状态（{}），拒绝放行 AI Agent",
                        line.name,
                        snap.pause_reason
                            .unwrap_or_else(|| "请先核验恢复".to_owned())
                    ),
                ));
            }
        }
        None => {
            return Err((
                409,
                format!("专线「{}」本地网关监听未就绪，已拒绝租借", line.name),
            ));
        }
    }

    let allowed_domains = canonical_lease_domains(&allowed_domains)?;
    let eff_budget_mb = budget_mb.unwrap_or(cfg_mcp.default_budget_mb).clamp(10, 50_000);
    let budget_bytes = eff_budget_mb.saturating_mul(1024 * 1024);
    let eff_ttl_mins = ttl_mins.unwrap_or(cfg_mcp.default_ttl_mins).clamp(5, 720);

    let validate = |cfg: &StudioConfig, preflight: bool| -> Result<(), (u16, String)> {
        if from_mcp && (!cfg.mcp_control.allow_browser_orchestration
            || !cfg.mcp_control.allowed_workspace_ids.contains(&ws.id))
        {
            return Err((403, "MCP_WORKSPACE_NOT_ALLOWED: 租借授权已撤销".into()));
        }
        if from_mcp && cfg.mcp_control != cfg_mcp {
            return Err((409, "MCP 租借策略已变化，请重试".into()));
        }
        validate_workspace_launch(state, cfg, &ws, &line, epoch, preflight).map_err(|err| (409, err))
    };

    // Retries must not terminate a running browser, renew a TTL or silently reuse a different budget.
    let reuse = || {
        let existing = state.agent_leases.get_healthy_active_lease_for_workspace(&ws.id, &state.gateway)?;
        let live = state.config.read();
        if let Err(err) = validate(&live, false) {
            return Some(Err(err));
        }
        if existing.line_id == line.id
            && state.gateway.gate_state_of(&line.id) == Some(LineGateState::Active)
            && state.gateway.lease_proxy_snapshot(&existing.lease_id).is_some()
            && existing.allowed_domains == allowed_domains
            && existing.budget_bytes == budget_bytes
            && existing.expires_at - existing.created_at == chrono::Duration::minutes(eff_ttl_mins as i64)
        {
            Some(Ok(existing))
        } else {
            Some(Err((409, "LEASE_CONFLICT: 已有租借正在使用，请确认配置或显式释放后再试".to_owned())))
        }
    };
    if let Some(result) = reuse() {
        return result;
    }

    let profile_dir = launcher::workspace_profile_dir(&ws.id)
        .map_err(|e| (500, format!("解析隔离目录失败: {e}")))?;
    if state.is_workspace_running(&ws.id) || snapshots::has_browser_profile_lock(&profile_dir) {
        return Err((
            409,
            "WORKSPACE_ALREADY_OPEN_MANUALLY: 该工作空间浏览器窗口正由人工打开，请先关闭窗口再由 AI Agent 租借隔离运行"
                .to_owned(),
        ));
    }

    let fresh = !is_verifying && has_fresh_preflight(state, &line);
    let must_preflight = ws.preflight_check || (from_mcp && cfg_mcp.require_preflight_pass);
    if is_verifying || (must_preflight && !fresh) {
        let report = probe_single_line_internal(state, &line.id)
            .await
            .map_err(|e| (409, format!("启动前出口核验失败: {e}")))?;
        if !report.ok || report.lock_triggered {
            return Err((
                409,
                report
                    .lock_message
                    .or(report.error)
                    .unwrap_or_else(|| "启动前出口核验未通过，已拒绝租借".to_owned()),
            ));
        }
        if state.gateway.gate_state_of(&line.id) != Some(LineGateState::Active) {
            return Err((
                409,
                "启动前零真空复核未通过，已拒绝 AI Agent 租借".to_owned(),
            ));
        }
    }

    let risk = evaluate_workspace_risk_for_state(state, &ws.id);
    if risk.has_risk && risk.risk_level == "high" {
        return Err((
            409,
            format!("WORKSPACE_ASSOCIATION_RISK: {}", risk.message),
        ));
    }

    let lease_id = format!("lease_{}", &Uuid::new_v4().simple().to_string()[..10]);
    // Serialize lease allocation + CDP port reservation + browser spawn across all workspaces
    // so concurrent `POST /api/v1/agent/lease` requests can NEVER double-lease a workspace or
    // assign the same loopback CDP port to two different agents!
    let fs_lock = state.workspace_fs_lock(&ws.id);
    let (cdp_port, lease_snap, rec, latest_probe) = {
        let _alloc_guard = state.lease_alloc_lock.lock().await;
        let _fs_guard = fs_lock.lock().await;
        validate(&state.config.read(), false)?;
        if let Some(result) = reuse() {
            return result;
        }
        if state.is_workspace_running(&ws.id) || snapshots::has_browser_profile_lock(&profile_dir) {
            return Err((
                409,
                "WORKSPACE_ALREADY_OPEN_MANUALLY: 该工作空间浏览器窗口正由人工打开，请先关闭窗口再由 AI Agent 租借隔离运行"
                    .to_owned(),
            ));
        }
        let active_cdp = state.agent_leases.active_cdp_ports();
        let cdp_port = ws
            .cdp_port
            .filter(|&p| p >= 1024 && !active_cdp.contains(&p))
            .unwrap_or_else(|| {
                launcher::allocate_free_cdp_port_excluding(
                    &all_workspaces,
                    Some(&ws.id),
                    &active_cdp,
                )
            });

        // Best-effort automatic pre-lease clean snapshot (ignores brand-new empty profiles)
        if profile_dir.is_dir() {
            let ws_id_snap = ws.id.clone();
            let dir_snap = profile_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                snapshots::create_workspace_snapshot(
                    &ws_id_snap,
                    "AI 租借前自动快照",
                    true,
                    &dir_snap,
                    false,
                )
            })
            .await;
        }

        let lease_snap = state
            .gateway
            .open_lease_proxy(
                lease_id.clone(),
                ws.id.clone(),
                line.id.clone(),
                budget_bytes,
                allowed_domains.clone(),
            )
            .await
            .map_err(|e| (500, format!("创建 AI 专属沙盒代理端口失败: {e}")))?;

        let live = state.config.read();
        if let Err(err) = validate(&live, is_verifying || must_preflight) {
            state.gateway.close_lease_proxy(&lease_id);
            return Err(err);
        }
        let latest_probe = state.probes.read().get(&line.id).cloned();
        let (spawned_pid, _msg) = match launcher::launch_workspace_with_overrides(
            &ws,
            &line,
            latest_probe.as_ref(),
            Some(lease_snap.listen_port),
            Some(cdp_port),
        ) {
            Ok(res) => res,
            Err(err) => {
                let _ = state.gateway.close_lease_proxy(&lease_id);
                return Err((500, format!("启动 AI 租借浏览器失败: {err}")));
            }
        };

        if let Some(pid) = spawned_pid {
            state.tracked_workspaces.write().insert(
                ws.id.clone(),
                (
                    pid,
                    ws.name.clone(),
                    line.id.clone(),
                    line.name.clone(),
                    lease_snap.listen_port,
                    Some(cdp_port),
                    Utc::now(),
                ),
            );
            *state.cached_bypass_audits.write() = None;
        }

        let rec = state.agent_leases.register_lease(
            Some(lease_id),
            ws.id.clone(),
            ws.name.clone(),
            line.id.clone(),
            line.name.clone(),
            lease_snap.listen_port,
            cdp_port,
            spawned_pid,
            purpose.clone(),
            budget_bytes,
            allowed_domains,
            latest_probe.as_ref().and_then(|p| p.country_code.clone()),
            latest_probe.as_ref().and_then(|p| p.timezone.clone()),
            eff_ttl_mins,
        );
        (cdp_port, lease_snap, rec, latest_probe)
    };

    // Wait briefly (up to 4s) for loopback CDP endpoint readiness so MCP caller can attach immediately
    if let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(500))
        .build()
    {
        let version_url = format!("http://127.0.0.1:{cdp_port}/json/version");
        for _ in 0..16 {
            if let Ok(resp) = client.get(&version_url).send().await
                && resp.status().is_success()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    let still_active = validate(&state.config.read(), false).and_then(|_| {
        if state.agent_leases.has_active_lease_for_workspace(&ws.id)
            .is_some_and(|active| active.lease_id == rec.lease_id)
            && state.gateway.lease_proxy_snapshot(&rec.lease_id).is_some_and(|s| !s.budget_exceeded)
        {
            Ok(())
        } else {
            Err((409, "租借在浏览器启动期间已结束".to_owned()))
        }
    });
    if let Err(err) = still_active {
        if state.agent_leases.release(&rec.lease_id, &state.gateway).is_some() {
            state.tracked_workspaces.write().retain(|id, entry| {
                id != &ws.id || entry.4 != lease_snap.listen_port
            });
        }
        return Err(err);
    }
    let exit_ip = latest_probe
        .as_ref()
        .and_then(|p| p.exit_ip.as_deref())
        .or(line.locked_ip.as_deref())
        .unwrap_or("");
    {
        let mut tele = state.telemetry.write();
        telemetry::record_workspace_launch_footprint(
            &mut tele,
            &ws.id,
            &ws.name,
            &line.id,
            exit_ip,
            Utc::now(),
        );
        telemetry::save_telemetry_store(&tele);
    }

    state.push_event(GuardEvent {
        id: Uuid::new_v4().to_string(),
        ts: Utc::now(),
        line_id: Some(line.id.clone()),
        line_name: ws.name.clone(),
        kind: "agent_lease_opened".to_owned(),
        severity: "ok".to_owned(),
        message: format!(
            "AI Agent 已租借「{}」（沙盒端口 :{} · CDP :{} · 预算 {} MB · {} 分钟）：{}",
            ws.name, lease_snap.listen_port, cdp_port, eff_budget_mb, eff_ttl_mins, purpose
        ),
        detail: Some(rec.lease_id.clone()),
    });

    Ok(rec)
}

#[tauri::command]
fn save_mcp_control_settings(
    state: State<'_, Arc<AppState>>,
    mut settings: model::McpControlSettings,
) -> Result<StudioConfig, String> {
    settings.default_budget_mb = settings.default_budget_mb.clamp(10, 50_000);
    settings.default_ttl_mins = settings.default_ttl_mins.clamp(5, 720);
    let mut guard = state.config.write();
    let valid_ids: std::collections::HashSet<String> = guard
        .workspaces
        .iter()
        .filter(|w| w.kind == model::WorkspaceKind::Browser)
        .map(|w| w.id.clone())
        .collect();
    settings
        .allowed_workspace_ids
        .retain(|id| valid_ids.contains(id));
    settings.allowed_workspace_ids.sort();
    settings.allowed_workspace_ids.dedup();
    let mut next = guard.clone();
    next.mcp_control = settings;
    storage::save_config(&next).map_err(|e| e.to_string())?;
    *guard = next;
    Ok(guard.clone())
}

#[tauri::command]
async fn list_workspace_snapshots(
    workspace_id: String,
) -> Result<Vec<snapshots::WorkspaceSnapshotMeta>, String> {
    tokio::task::spawn_blocking(move || snapshots::list_workspace_snapshots(&workspace_id))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn create_workspace_snapshot(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
    label: Option<String>,
) -> Result<snapshots::WorkspaceSnapshotMeta, String> {
    let fs_lock = state.workspace_fs_lock(&workspace_id);
    let _guard = fs_lock.lock().await;
    let profile_dir = launcher::workspace_profile_dir(&workspace_id).map_err(|e| e.to_string())?;
    let running = state.is_workspace_running(&workspace_id);
    let lbl = label.unwrap_or_default();
    let ws_id = workspace_id.clone();
    tokio::task::spawn_blocking(move || {
        snapshots::create_workspace_snapshot(&ws_id, &lbl, false, &profile_dir, running)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn restore_workspace_snapshot(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
    snapshot_id: String,
) -> Result<usize, String> {
    let fs_lock = state.workspace_fs_lock(&workspace_id);
    let _guard = fs_lock.lock().await;
    let profile_dir = launcher::workspace_profile_dir(&workspace_id).map_err(|e| e.to_string())?;
    let running = state.is_workspace_running(&workspace_id);
    let ws_id = workspace_id.clone();
    let snap_id = snapshot_id.clone();
    let count = tokio::task::spawn_blocking(move || {
        snapshots::restore_workspace_snapshot(&ws_id, &snap_id, &profile_dir, running)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    state.cached_profile_footprints.write().remove(&workspace_id);
    Ok(count)
}

#[tauri::command]
async fn delete_workspace_snapshot(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
    snapshot_id: String,
) -> Result<(), String> {
    let fs_lock = state.workspace_fs_lock(&workspace_id);
    let _guard = fs_lock.lock().await;
    let ws_id = workspace_id.clone();
    let snap_id = snapshot_id.clone();
    tokio::task::spawn_blocking(move || snapshots::delete_workspace_snapshot(&ws_id, &snap_id))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn launch_ephemeral_sandbox(
    state: State<'_, Arc<AppState>>,
    line_id: String,
    browser: Option<model::BrowserKind>,
    startup_url: Option<String>,
) -> Result<String, String> {
    let line = state
        .config
        .read()
        .lines
        .iter()
        .find(|l| l.id == line_id)
        .cloned()
        .ok_or_else(|| "未找到指定固定专线".to_owned())?;
    if line.standby || line.local_port == 0 || !line.enabled {
        return Err("请选择一条已启用的正式固定专线启动临时沙盒".to_owned());
    }
    if state.gateway.gate_state_of(&line.id) != Some(LineGateState::Active) {
        return Err(format!(
            "专线「{}」当前处于熔断/暂停或复核状态，已阻止启动临时沙盒以防暴露真实 IP",
            line.name
        ));
    }
    let local_api_port = state.config.read().local_api_port;
    let probe = state.probes.read().get(&line.id).cloned();
    let (pid, sandbox_id, msg) = launcher::launch_ephemeral_sandbox(
        &line,
        probe.as_ref(),
        browser,
        startup_url.as_deref(),
        local_api_port,
    )
    .map_err(|e| e.to_string())?;
    state.tracked_workspaces.write().insert(
        sandbox_id,
        (
            pid,
            format!("临时沙盒 ({})", line.name),
            line.id.clone(),
            line.name.clone(),
            line.local_port,
            None,
            Utc::now(),
        ),
    );
    *state.cached_bypass_audits.write() = None;
    Ok(msg)
}

#[tauri::command]
async fn export_workspace_cookies(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
    format: String,
) -> Result<cookie_bridge::CookieExportResult, String> {
    let fs_lock = state.workspace_fs_lock(&workspace_id);
    let _guard = fs_lock.lock().await;
    let (ws, line) = {
        let cfg = state.config.read();
        let ws = cfg
            .workspaces
            .iter()
            .find(|w| w.id == workspace_id)
            .cloned()
            .ok_or_else(|| "未找到该工作空间".to_owned())?;
        let line = cfg
            .lines
            .iter()
            .find(|l| l.id == ws.line_id)
            .cloned()
            .ok_or_else(|| "绑定的固定专线不存在".to_owned())?;
        (ws, line)
    };
    let is_gecko_ws = matches!(
        ws.browser,
        Some(model::BrowserKind::Firefox | model::BrowserKind::Camoufox)
    ) || (ws.browser == Some(model::BrowserKind::Custom)
        && ws
            .custom_browser_path
            .as_deref()
            .is_some_and(|p| {
                let low = p.to_ascii_lowercase();
                low.contains("firefox") || low.contains("camoufox")
            }));
    if is_gecko_ws {
        return Err(
            "Gecko 内核（Firefox / Camoufox）不支持 Chromium CDP Cookie 桥接，请改用纯净快照或浏览器内导出扩展"
                .to_owned(),
        );
    }
    let running = state.is_workspace_running(&ws.id);
    let active_cdp_port = state
        .tracked_workspaces
        .read()
        .get(&ws.id)
        .and_then(|t| t.5);
    cookie_bridge::export_workspace_cookies(&ws, &line, &format, running, active_cdp_port)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn import_workspace_cookies(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
    raw_content: String,
) -> Result<cookie_bridge::CookieImportResult, String> {
    let fs_lock = state.workspace_fs_lock(&workspace_id);
    let _guard = fs_lock.lock().await;
    let (ws, line) = {
        let cfg = state.config.read();
        let ws = cfg
            .workspaces
            .iter()
            .find(|w| w.id == workspace_id)
            .cloned()
            .ok_or_else(|| "未找到该工作空间".to_owned())?;
        let line = cfg
            .lines
            .iter()
            .find(|l| l.id == ws.line_id)
            .cloned()
            .ok_or_else(|| "绑定的固定专线不存在".to_owned())?;
        (ws, line)
    };
    let is_gecko_ws = matches!(
        ws.browser,
        Some(model::BrowserKind::Firefox | model::BrowserKind::Camoufox)
    ) || (ws.browser == Some(model::BrowserKind::Custom)
        && ws
            .custom_browser_path
            .as_deref()
            .is_some_and(|p| {
                let low = p.to_ascii_lowercase();
                low.contains("firefox") || low.contains("camoufox")
            }));
    if is_gecko_ws {
        return Err(
            "Gecko 内核（Firefox / Camoufox）不支持 Chromium CDP Cookie 导入，请改用纯净快照"
                .to_owned(),
        );
    }
    let running = state.is_workspace_running(&ws.id);
    let active_cdp_port = state
        .tracked_workspaces
        .read()
        .get(&ws.id)
        .and_then(|t| t.5);
    cookie_bridge::import_workspace_cookies(&ws, &line, &raw_content, running, active_cdp_port)
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
fn list_agent_leases(state: State<'_, Arc<AppState>>) -> Vec<agent_lease::AgentLeaseRecord> {
    state.agent_leases.list(&state.gateway)
}

#[tauri::command]
fn complete_agent_handoff(
    state: State<'_, Arc<AppState>>,
    lease_id: String,
) -> Result<agent_lease::AgentLeaseRecord, String> {
    state
        .agent_leases
        .complete_handoff(lease_id.trim())
        .ok_or_else(|| "未找到对应的 AI Agent 租借记录".to_owned())
}

#[tauri::command]
fn release_agent_lease(
    state: State<'_, Arc<AppState>>,
    lease_id: String,
) -> Result<agent_lease::AgentLeaseRecord, String> {
    let rec = state
        .agent_leases
        .release(lease_id.trim(), &state.gateway)
        .ok_or_else(|| "未找到对应的 AI Agent 租借记录".to_owned())?;
    state.tracked_workspaces.write().remove(&rec.workspace_id);
    state.push_event(GuardEvent {
        id: Uuid::new_v4().to_string(),
        ts: Utc::now(),
        line_id: Some(rec.line_id.clone()),
        line_name: rec.workspace_name.clone(),
        kind: "agent_lease_released".to_owned(),
        severity: "ok".to_owned(),
        message: format!("已手动释放 AI Agent 租借「{}」并关闭专属沙盒端口", rec.workspace_name),
        detail: Some(rec.lease_id.clone()),
    });
    Ok(rec)
}

#[tauri::command]
fn upsert_scene_routine(
    state: State<'_, Arc<AppState>>,
    mut scene: model::SceneRoutine,
) -> Result<StudioConfig, String> {
    scene.name = scene.name.trim().to_owned();
    if scene.name.is_empty() {
        return Err("场景名称不能为空".to_owned());
    }
    scene.stagger_secs = scene.stagger_secs.clamp(0, 30);
    if scene.close_action != "pause_non_bg" && scene.close_action != "keep_lines" {
        scene.close_action = "pause_non_bg".to_owned();
    }
    let cfg = {
        let mut guard = state.config.write();
        if scene.id.trim().is_empty() {
            scene.id = format!("scene_{}", &Uuid::new_v4().simple().to_string()[..10]);
        }
        let valid_ws: std::collections::HashSet<String> =
            guard.workspaces.iter().map(|w| w.id.clone()).collect();
        scene.workspace_ids.retain(|id| valid_ws.contains(id));
        if let Some(slot) = guard.scenes.iter_mut().find(|s| s.id == scene.id) {
            *slot = scene;
        } else {
            guard.scenes.push(scene);
        }
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

#[tauri::command]
fn delete_scene_routine(
    state: State<'_, Arc<AppState>>,
    scene_id: String,
) -> Result<StudioConfig, String> {
    let cfg = {
        let mut guard = state.config.write();
        guard.scenes.retain(|s| s.id != scene_id);
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

#[tauri::command]
async fn run_scene_routine(
    state: State<'_, Arc<AppState>>,
    scene_id: String,
) -> Result<serde_json::Value, String> {
    let (scene, line_ids) = {
        let cfg = state.config.read();
        let scene = cfg
            .scenes
            .iter()
            .find(|s| s.id == scene_id)
            .cloned()
            .ok_or_else(|| "未找到指定场景".to_owned())?;
        let mut lids = Vec::new();
        for wid in &scene.workspace_ids {
            if let Some(ws) = cfg.workspaces.iter().find(|w| w.id == *wid)
                && !lids.contains(&ws.line_id)
            {
                lids.push(ws.line_id.clone());
            }
        }
        (scene, lids)
    };

    if scene.preflight_all_lines {
        for lid in &line_ids {
            let _ = probe_single_line_internal(&state, lid).await;
        }
    }

    let mut launched = 0usize;
    let mut errors = Vec::new();
    for (idx, wid) in scene.workspace_ids.iter().enumerate() {
        if idx > 0 && scene.stagger_secs > 0 {
            tokio::time::sleep(Duration::from_secs(scene.stagger_secs)).await;
        }
        match launch_workspace_internal(&state, wid).await {
            Ok(_) => launched += 1,
            Err(err) => errors.push(format!("{wid}: {err}")),
        }
    }

    Ok(serde_json::json!({
        "sceneName": scene.name,
        "launched": launched,
        "failed": errors.len(),
        "errors": errors,
    }))
}

#[tauri::command]
async fn tidy_scene_routine(
    state: State<'_, Arc<AppState>>,
    scene_id: String,
) -> Result<serde_json::Value, String> {
    let (scene_name, close_action, target_line_ids) = {
        let cfg = state.config.read();
        let scene = cfg
            .scenes
            .iter()
            .find(|s| s.id == scene_id)
            .cloned()
            .ok_or_else(|| "未找到指定场景".to_owned())?;
        let mut lids = Vec::new();
        for wid in &scene.workspace_ids {
            if let Some(ws) = cfg.workspaces.iter().find(|w| w.id == *wid)
                && !lids.contains(&ws.line_id)
            {
                lids.push(ws.line_id.clone());
            }
        }
        (scene.name, scene.close_action, lids)
    };

    let mut paused_lines = 0usize;
    if close_action == "pause_non_bg" {
        let mut cfg_changed = false;
        {
            let mut guard = state.config.write();
            for line in &mut guard.lines {
                if !target_line_ids.contains(&line.id) || line.standby {
                    continue;
                }
                if state.gateway.gate_state_of(&line.id) == Some(LineGateState::PausedByLock) {
                    continue;
                }
                if !line.manual_paused {
                    line.manual_paused = true;
                    cfg_changed = true;
                }
                state.gateway.pause_line(
                    &line.id,
                    LineGateState::PausedManual,
                    format!("场景「{scene_name}」收工一键暂停"),
                );
                paused_lines += 1;
            }
            if cfg_changed {
                let _ = storage::save_config(&guard);
            }
        }
        if cfg_changed {
            tray::refresh_tray_if_changed(&state);
            maybe_auto_push_sync_dir(&state);
        }
    }

    let cleaned_ephemeral =
        tokio::task::spawn_blocking(launcher::cleanup_stale_ephemeral_profiles)
            .await
            .unwrap_or(0);

    Ok(serde_json::json!({
        "sceneName": scene_name,
        "pausedLines": paused_lines,
        "cleanedEphemeral": cleaned_ephemeral,
    }))
}

fn maybe_submit_asn_radar_pulse(state: &Arc<AppState>, line_id: &str, report: &ProbeReport) {
    submit_asn_radar_pulse_with_scope(
        state,
        line_id,
        Some(report),
        None,
        asn_radar::AsnPulseScope::Base,
    );
}

fn maybe_submit_asn_radar_sites_pulse(state: &Arc<AppState>, line_id: &str) {
    submit_asn_radar_pulse_with_scope(
        state,
        line_id,
        None,
        None,
        asn_radar::AsnPulseScope::Sites,
    );
}

fn maybe_submit_asn_radar_sse_pulse(state: &Arc<AppState>, line_id: &str, sse_ok: bool) {
    submit_asn_radar_pulse_with_scope(
        state,
        line_id,
        None,
        Some(sse_ok),
        asn_radar::AsnPulseScope::Sse,
    );
}

fn submit_asn_radar_pulse_with_scope(
    state: &Arc<AppState>,
    line_id: &str,
    report_override: Option<&ProbeReport>,
    sse_ok: Option<bool>,
    scope: asn_radar::AsnPulseScope,
) {
    let (tele_on, line_opt, fallback_salt, site_res, probe_opt) = {
        let cfg = state.config.read();
        if !cfg.telemetry_enabled {
            return;
        }
        let line = cfg.lines.iter().find(|l| l.id == line_id).cloned();
        let salt = state.telemetry.read().fallback_salt_id.clone();
        let sites = state.site_probes.read().get(line_id).cloned();
        let probe_rep = report_override
            .cloned()
            .or_else(|| state.probes.read().get(line_id).cloned());
        (cfg.telemetry_enabled, line, salt, sites, probe_rep)
    };
    if !tele_on {
        return;
    }
    let (Some(line), Some(report)) = (line_opt, probe_opt) else {
        return;
    };
    let Some(pulse) = asn_radar::build_asn_radar_pulse_scoped(
        &fallback_salt,
        &line,
        &report,
        site_res.as_deref(),
        sse_ok,
        scope,
    ) else {
        return;
    };
    let fallback_proxy = state.gateway.upstream().primary;
    tokio::spawn(async move {
        asn_radar::submit_asn_radar_pulse(&pulse, fallback_proxy.as_ref()).await;
    });
}

async fn maybe_run_auto_failover_after_probe(state: &Arc<AppState>) {
    let now = Utc::now();
    // Respect wake-from-sleep grace period so transient post-wake probes never burn standbys!
    if state
        .wake_grace_until
        .read()
        .is_some_and(|until| now < until)
    {
        return;
    }

    let eligible_ids: Vec<String> = state
        .config
        .read()
        .lines
        .iter()
        .filter(|l| {
            l.auto_failover_standby
                && l.enabled
                && !l.standby
                && !l.manual_paused
                && !l.quota_paused
        })
        .map(|l| l.id.clone())
        .collect();
    if eligible_ids.is_empty() {
        return;
    }

    let _guard = state.auto_failover.global_lock.lock().await;
    for target_id in eligible_ids {
        // Never silently overwrite a line held under Fail-Closed drift lock
        if state.gateway.gate_state_of(&target_id) == Some(LineGateState::PausedByLock) {
            continue;
        }
        // Re-snapshot fresh state under `global_lock` for each failing line so consumed standbys
        // and updated `/24` pool IPs are immediately reflected on subsequent iterations!
        let now_iter = Utc::now();
        let (all_lines, probes, health_summaries, upstream_health) = {
            let cfg = state.config.read().clone();
            let probes = state.probes.read().clone();
            let hs = health::summarize_all(&state.health.read(), now_iter);
            let up = state.upstream_health.read().clone();
            (cfg.lines, probes, hs, up)
        };
        let Some(line) = all_lines.iter().find(|l| l.id == target_id) else {
            continue;
        };
        if !probes.get(&line.id).is_some_and(is_failed_measurement) {
            continue;
        }
        let enabled_active: Vec<&FixedLineConfig> = all_lines
            .iter()
            .filter(|l| l.enabled && !l.standby && !l.manual_paused && !l.quota_paused)
            .collect();
        let enabled_active_count = enabled_active.len();
        let concurrent_failed_count = enabled_active
            .iter()
            .filter(|l| probes.get(&l.id).is_some_and(is_failed_measurement))
            .count();
        let consec = health_summaries
            .get(&line.id)
            .map(|h| h.consecutive_failures)
            .unwrap_or(0);
        let last_prom = state.auto_failover.last_promoted(&line.id);

        if let auto_failover::FailoverGateDecision::Candidates(cands) =
            auto_failover::evaluate_failover_gates(
                line,
                &all_lines,
                &probes,
                upstream_health.as_ref(),
                enabled_active_count,
                concurrent_failed_count,
                consec as u32,
                last_prom,
                now_iter,
            )
        {
            // Try each matching standby candidate in order so a bad/low-grade SB1 never starves SB2!
            for sb_id in cands {
                if !state.config.read().lines.iter().any(|live| {
                    same_probe_target(live, line) && still_needs_failover(state, live)
                }) {
                    break;
                }
                if let Ok((_, rep)) =
                    promote_standby_to_line_internal(state, &line.id, &sb_id, true).await
                {
                    state.auto_failover.record_promoted(&line.id, Utc::now());
                    let ev = GuardEvent {
                        id: Uuid::new_v4().to_string(),
                        ts: Utc::now(),
                        line_id: Some(line.id.clone()),
                        line_name: line.name.clone(),
                        kind: "auto_failover_promoted".to_owned(),
                        severity: "warn".to_owned(),
                        message: format!(
                            "专线「{}」连续失联 {} 次，已自动从热备池无感切换为 {} ({}级，本地端口 :{} 不变)",
                            line.name,
                            consec as u32,
                            rep.exit_ip.as_deref().unwrap_or("-"),
                            rep.grade,
                            line.local_port
                        ),
                        detail: None,
                    };
                    state.maybe_dispatch_alert(&ev);
                    state.push_event(ev);
                    break;
                }
            }
        }
    }
}

struct StickyTokenCleanup<'a> {
    coord: &'a sticky::StickyRollCoordinator,
    line_id: String,
}

impl Drop for StickyTokenCleanup<'_> {
    fn drop(&mut self) {
        self.coord.clear_token(&self.line_id);
    }
}

pub(crate) async fn roll_sticky_session_internal(
    state: &Arc<AppState>,
    line_id: &str,
) -> Result<sticky::StickyRollResult, String> {
    let line_lock = state.sticky_rolls.line_lock(line_id);
    let Ok(_roll_guard) = line_lock.try_lock() else {
        return Err("该专线正在执行粘性会话淘金中，请等待完成或先点击停止".to_owned());
    };
    let cancel_token = state.sticky_rolls.begin_token(line_id);
    let _token_cleanup = StickyTokenCleanup {
        coord: &state.sticky_rolls,
        line_id: line_id.to_owned(),
    };

    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let (line, sticky_cfg, other_active_ips, prev_exit_ip) = {
        let cfg = state.config.read();
        let line = cfg
            .lines
            .iter()
            .find(|l| l.id == line_id)
            .cloned()
            .ok_or_else(|| "未找到指定固定专线".to_owned())?;
        let sticky_cfg = line
            .sticky_session
            .clone()
            .filter(|s| !s.template_username.trim().is_empty())
            .or_else(|| {
                line.exit
                    .username
                    .as_deref()
                    .and_then(sticky::detect_sticky_template)
                    .map(|d| model::StickySessionConfig {
                        enabled: true,
                        template_username: d.template_username,
                        ttl_mins: 30,
                        target_min_grade: "A".to_owned(),
                        max_roll_attempts: 6,
                        current_session_id: d.current_session_id,
                        started_at: None,
                    })
            })
            .ok_or_else(|| {
                "该专线未配置粘性会话模板（请在编辑专线中启用粘性会话或使用含 -session-/{session} 的用户名）"
                    .to_owned()
            })?;
        let probes = state.probes.read();
        let prev_ip = probes
            .get(&line.id)
            .and_then(|p| p.exit_ip.clone())
            .or_else(|| line.locked_ip.clone());
        let others: std::collections::HashSet<String> = cfg
            .lines
            .iter()
            .filter(|l| !l.standby && l.enabled && l.id != line.id)
            .filter_map(|l| {
                probes
                    .get(&l.id)
                    .and_then(|p| p.exit_ip.clone())
                    .or_else(|| l.locked_ip.clone())
            })
            .collect();
        (
            line,
            sticky_cfg,
            others,
            prev_ip,
        )
    };

    let max_attempts = sticky_cfg
        .max_roll_attempts
        .clamp(1, sticky::MAX_STICKY_ATTEMPTS);
    let effective_up = state.gateway.upstream();
    let (base_eff_line, _ephem_ssh) = state
        .resolve_effective_line_with_ephemeral_ssh(&line)
        .await?;
    let mut attempts = Vec::new();
    let mut cancelled = false;
    let mut winner: Option<(String, String, ProbeReport)> = None;

    for idx in 1..=max_attempts {
        if cancel_token.is_cancelled() {
            cancelled = true;
            break;
        }
        let session_id = sticky::generate_session_id();
        let candidate_user =
            sticky::render_sticky_username(&sticky_cfg.template_username, &session_id);

        let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await else {
            attempts.push(sticky::StickyAttemptRecord {
                attempt: idx,
                session_id,
                ok: false,
                exit_ip: None,
                country_code: None,
                asn: None,
                score: 0,
                grade: "-".to_owned(),
                collision_reason: None,
                radar_warning: None,
                accepted: false,
                reason: "临时探活端口分配失败".to_owned(),
            });
            continue;
        };
        let temp_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        drop(listener);

        let mut cand_line = base_eff_line.clone();
        cand_line.local_port = temp_port;
        cand_line.standby = false;
        cand_line.enabled = true;
        cand_line.exit.username = Some(candidate_user.clone());

        let temp_gw = GatewayManager::new();
        temp_gw.set_upstream(effective_up.clone());
        if temp_gw
            .sync_lines(vec![LineSpec {
                id: cand_line.id.clone(),
                name: cand_line.name.clone(),
                local_port: temp_port,
                enabled: true,
                chain_mode: cand_line.chain_mode,
                jump: cand_line.jump.clone(),
                exit: cand_line.exit.clone(),
                lan_share: false,
                lan_username: None,
                lan_password: None,
            }])
            .await
            .is_err()
        {
            temp_gw.shutdown_all();
            continue;
        }

        let probe_res = tokio::select! {
            _ = cancel_token.cancelled() => {
                temp_gw.shutdown_all();
                cancelled = true;
                break;
            }
            r = probe::probe_line_and_enforce(&cand_line, &temp_gw, true) => r,
        };
        temp_gw.shutdown_all();
        let (mut report, _) = probe_res;

        let enrich_cancelled = tokio::select! {
            _ = cancel_token.cancelled() => true,
            _ = state.enrich_probe_report(&mut report) => false,
        };
        if enrich_cancelled || cancel_token.is_cancelled() {
            cancelled = true;
            break;
        }

        let radar_warn = report
            .asn
            .as_deref()
            .and_then(|asn| state.asn_radar.get_cached(asn))
            .and_then(|r| asn_radar::summarize_asn_warning(&r));

        let (mut accepted, mut col, mut reason) = sticky::evaluate_sticky_candidate(
            &line,
            &sticky_cfg,
            &report,
            &other_active_ips,
            radar_warn.as_deref(),
        );
        if accepted
            && let (Some(prev), Some(cur)) = (prev_exit_ip.as_deref(), report.exit_ip.as_deref())
            && prev.trim() == cur.trim()
        {
            accepted = false;
            col = Some("与当前出口 IP 相同".to_owned());
            reason = format!("仍分配到原出口 IP ({cur})，继续更换会话 ID 淘新 IP");
        }
        attempts.push(sticky::StickyAttemptRecord {
            attempt: idx,
            session_id: session_id.clone(),
            ok: report.ok,
            exit_ip: report.exit_ip.clone(),
            country_code: report.country_code.clone(),
            asn: report.asn.clone(),
            score: report.score,
            grade: report.grade.clone(),
            collision_reason: col,
            radar_warning: radar_warn,
            accepted,
            reason,
        });
        if accepted {
            winner = Some((session_id, candidate_user, report));
            break;
        }
    }

    if !cancelled
        && !cancel_token.is_cancelled()
        && let Some((sid, next_user, mut report)) = winner
    {
        let now = Utc::now();
        report.line_id = line.id.clone();
        let next_ip = report.exit_ip.clone();
        let next_grade = report.grade.clone();
        let cfg = commit_verified_exit(state, &line, &report, epoch, false, |slot| {
            slot.exit.username = Some(next_user);
            let mut next_sticky = sticky_cfg.clone();
            next_sticky.enabled = true;
            next_sticky.current_session_id = Some(sid.clone());
            next_sticky.started_at = Some(now);
            slot.sticky_session = Some(next_sticky);
        })?;
        state.sync_gateway_and_bridges().await.map_err(|e| e.to_string())?;
        if let Some(saved) = cfg.lines.iter().find(|l| l.id == line.id) {
            resume_verified_swap(state, saved, epoch, false);
        }
        state.record_probe_health(&report);
        state.push_event(GuardEvent {
            id: Uuid::new_v4().to_string(),
            ts: now,
            line_id: Some(line.id.clone()),
            line_name: line.name.clone(),
            kind: "sticky_rolled".to_owned(),
            severity: "ok".to_owned(),
            message: format!(
                "粘性会话自动淘金命中纯净出口 {} ({}级，第 {} 次尝试，session={})",
                next_ip.as_deref().unwrap_or("-"),
                next_grade,
                attempts.len(),
                sid
            ),
            detail: None,
        });
        maybe_auto_push_sync_dir(state);
        return Ok(sticky::StickyRollResult {
            line_id: line.id,
            matched: true,
            cancelled: false,
            applied_session_id: Some(sid),
            applied_exit_ip: next_ip.clone(),
            applied_grade: Some(next_grade.clone()),
            summary: format!(
                "第 {} 次淘金命中 {} ({}级)，已原子落锁并热切",
                attempts.len(),
                next_ip.as_deref().unwrap_or("-"),
                next_grade
            ),
            attempts,
        });
    }

    Ok(sticky::StickyRollResult {
        line_id: line.id,
        matched: false,
        cancelled,
        applied_session_id: None,
        applied_exit_ip: None,
        applied_grade: None,
        summary: if cancelled {
            format!("已取消淘金（共尝试 {} 次），原专线配置保持 100% 不变", attempts.len())
        } else {
            format!(
                "连续尝试 {} 次均未抽中达标出口，原专线配置与锁状态保持 100% 不变",
                attempts.len()
            )
        },
        attempts,
    })
}

pub(crate) fn build_deep_doctor_report(state: &Arc<AppState>) -> leak_doctor::DeepDoctorReport {
    let sr = state.gateway.smart_router_snapshot();
    let snaps = state.gateway.snapshots();
    let active_line_count = snaps
        .iter()
        .filter(|s| s.listening && s.gate_state == LineGateState::Active)
        .count();
    let paused_line_count = snaps
        .iter()
        .filter(|s| matches!(s.gate_state, LineGateState::PausedByLock | LineGateState::PausedManual))
        .count();
    let bypass_leak_process_count = state
        .cached_bypass_audits
        .read()
        .as_ref()
        .map(|(_, list)| list.iter().filter(|a| a.direct_bypass_count > 0).count())
        .unwrap_or(0);
    let env_vars: Vec<(String, String)> = std::env::vars().collect();
    let env_issues = leak_doctor::check_env_proxy_conflicts(&env_vars);
    leak_doctor::DeepDoctorReport {
        smart_router_listening: sr.listening,
        smart_router_port: sr.listen_port,
        wsl_bridge_enabled: sr.allow_wsl_docker_bridge,
        wsl_subnets: sr.wsl_subnets,
        active_line_count,
        paused_line_count,
        bypass_leak_process_count,
        env_issues,
        checked_at: Utc::now().to_rfc3339(),
    }
}

pub(crate) async fn build_deep_doctor_report_live(
    state: &Arc<AppState>,
) -> leak_doctor::DeepDoctorReport {
    let cfg = state.config.read().clone();
    let _ = run_bypass_audit_cached(state, &cfg, false).await;
    build_deep_doctor_report(state)
}

#[tauri::command]
fn detect_sticky_template_cmd(username: String) -> Option<sticky::DetectedStickyTemplate> {
    sticky::detect_sticky_template(&username)
}

#[tauri::command]
async fn roll_sticky_session(
    state: State<'_, Arc<AppState>>,
    line_id: String,
) -> Result<sticky::StickyRollResult, String> {
    roll_sticky_session_internal(&state, &line_id).await
}

#[tauri::command]
fn cancel_sticky_roll(state: State<'_, Arc<AppState>>, line_id: String) -> bool {
    state.sticky_rolls.cancel_line(&line_id)
}

#[tauri::command]
async fn query_asn_radar_cmd(
    state: State<'_, Arc<AppState>>,
    asn: String,
) -> Result<asn_radar::AsnRadarReport, String> {
    let fallback = state.gateway.upstream().primary;
    Ok(asn_radar::query_asn_radar(&state.asn_radar, &asn, fallback.as_ref()).await)
}

#[tauri::command]
async fn query_provider_radar_cmd(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<asn_radar::ProviderRadarItem>, String> {
    let fallback = state.gateway.upstream().primary;
    Ok(asn_radar::query_provider_radar(&state.asn_radar, fallback.as_ref()).await)
}

#[tauri::command]
fn get_portfolio_roi(state: State<'_, Arc<AppState>>) -> roi_audit::PortfolioRoiSummary {
    let cfg = state.config.read().clone();
    let ledger = state.traffic_ledger.read().snapshot();
    let now = Utc::now();
    let hs = health::summarize_all(&state.health.read(), now);
    roi_audit::compute_portfolio_roi(&cfg.lines, &ledger, &hs, cfg.roi_baseline_at, now)
}

#[tauri::command]
async fn run_deep_doctor(state: State<'_, Arc<AppState>>) -> Result<leak_doctor::DeepDoctorReport, String> {
    Ok(build_deep_doctor_report_live(&state).await)
}

#[tauri::command]
async fn save_remote_panel_settings(
    state: State<'_, Arc<AppState>>,
    enabled: bool,
    listen_port: Option<u16>,
) -> Result<remote_panel::RemotePanelPairInfo, String> {
    let port = listen_port.unwrap_or(18198);
    if port < 1024 {
        return Err("手机遥控台端口须在 1024–65535 之间".to_owned());
    }
    {
        let mut guard = state.config.write();
        let api_port = if guard.local_api_port == 0 {
            18199
        } else {
            guard.local_api_port
        };
        let sr_port = if guard.smart_router.listen_port == 0 {
            anchor_gateway::DEFAULT_SMART_ROUTER_PORT
        } else {
            guard.smart_router.listen_port
        };
        if port == api_port || port == sr_port {
            return Err("手机遥控台端口不能与本地 API 或智能分流总口冲突".to_owned());
        }
        if guard.lines.iter().any(|l| !l.standby && l.local_port == port) {
            return Err("手机遥控台端口不能与现有固定专线端口冲突".to_owned());
        }
        guard.remote_panel.enabled = enabled;
        guard.remote_panel.listen_port = port;
        if enabled && guard.remote_panel.signing_secret.as_deref().is_none_or(|s| s.trim().is_empty()) {
            guard.remote_panel.signing_secret = Some(remote_panel::generate_signing_secret());
        }
        storage::save_config(&guard).map_err(|e| e.to_string())?;
    }
    state.sync_smart_router_rules_in_place();
    state
        .remote_panel
        .sync_listener(Arc::clone(&state), enabled, port)
        .await
        .map_err(|e| format!("启动手机遥控台监听失败: {e}"))?;
    let lan_ip = anchor_gateway::detect_lan_ipv4();
    Ok(remote_panel::RemotePanelPairInfo {
        enabled,
        listening: state.remote_panel.is_listening(),
        listen_port: port,
        lan_ip,
        pair_url: None,
        expires_at: None,
    })
}

#[tauri::command]
fn generate_remote_panel_pair(
    state: State<'_, Arc<AppState>>,
) -> Result<remote_panel::RemotePanelPairInfo, String> {
    let (enabled, port) = {
        let cfg = state.config.read();
        (cfg.remote_panel.enabled, cfg.remote_panel.listen_port)
    };
    if !enabled || !state.remote_panel.is_listening() {
        return Err("请先开启「手机局域网遥控台」开关再生成配对二维码".to_owned());
    }
    let lan_ip = anchor_gateway::detect_lan_ipv4()
        .ok_or_else(|| "未检测到本机局域网 IPv4 地址，请确认电脑已连接 Wi-Fi 或以太网".to_owned())?;
    let (nonce, exp) = state.remote_panel.generate_pair_nonce(Utc::now());
    Ok(remote_panel::RemotePanelPairInfo {
        enabled: true,
        listening: true,
        listen_port: port,
        lan_ip: Some(lan_ip.clone()),
        pair_url: Some(format!("http://{lan_ip}:{port}/panel?pair={nonce}")),
        expires_at: Some(exp),
    })
}

#[tauri::command]
fn revoke_remote_panel_sessions(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    state.remote_panel.clear_pending_nonce();
    let mut guard = state.config.write();
    guard.remote_panel.signing_secret = Some(remote_panel::generate_signing_secret());
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    Ok("已轮换会话密钥并作废所有未扫码配对码，全部已配对手机已立即强制下线".to_owned())
}

#[tauri::command]
fn set_temp_route(
    state: State<'_, Arc<AppState>>,
    domain: String,
    line_id: String,
    ttl_mins: Option<i64>,
) -> Result<Vec<anchor_gateway::SmartRouteRule>, String> {
    let clean = local_api::normalize_domain(&domain);
    if clean.is_empty() || line_id.trim().is_empty() {
        return Err("域名与目标专线不能为空".to_owned());
    }
    let ttl = ttl_mins.unwrap_or(15).clamp(1, 120);
    let expires_at = Utc::now() + chrono::Duration::minutes(ttl);
    {
        let mut guard = state.temp_routes.write();
        guard.retain(|r| !r.pattern.eq_ignore_ascii_case(&clean));
        guard.push(anchor_gateway::SmartRouteRule {
            pattern: clean,
            line_id: line_id.trim().to_owned(),
            is_temp_override: true,
            expires_at: Some(expires_at),
        });
    }
    state.sync_smart_router_rules_in_place();
    Ok(state.active_temp_routes())
}

#[tauri::command]
fn remove_temp_route(
    state: State<'_, Arc<AppState>>,
    domain: String,
) -> Vec<anchor_gateway::SmartRouteRule> {
    let clean = local_api::normalize_domain(&domain);
    {
        let mut guard = state.temp_routes.write();
        if clean.is_empty() {
            guard.clear();
        } else {
            guard.retain(|r| !r.pattern.eq_ignore_ascii_case(&clean));
        }
    }
    state.sync_smart_router_rules_in_place();
    state.active_temp_routes()
}

fn register_panic_hotkey_handler(
    state: &Arc<AppState>,
    spec: Option<&str>,
) -> Result<Option<String>, String> {
    let trigger_state = Arc::clone(state);
    state.hotkey.register(spec, move || {
        let cfg = panic_pause_all_lines_inner(&trigger_state);
        let count = cfg
            .lines
            .iter()
            .filter(|l| l.enabled && !l.standby && l.manual_paused)
            .count();
        trigger_state.push_event(GuardEvent {
            id: Uuid::new_v4().to_string(),
            ts: Utc::now(),
            line_id: None,
            line_name: "全局紧急熔断热键".to_owned(),
            kind: "panic_hotkey_triggered".to_owned(),
            severity: "error".to_owned(),
            message: format!(
                "全局紧急断网热键已触发：已物理切断全部 {count} 条固定专线与 AI 租借沙盒"
            ),
            detail: None,
        });
        trigger_state.focus_main_window();
    })
}

#[tauri::command]
fn save_panic_hotkey(
    state: State<'_, Arc<AppState>>,
    hotkey: Option<String>,
) -> Result<Option<String>, String> {
    let clean = hotkey
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let registered = register_panic_hotkey_handler(&state, clean.as_deref())?;
    let mut guard = state.config.write();
    guard.panic_hotkey = registered.clone();
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    Ok(registered)
}

const CONFIG_LOAD_ERROR: &str = "无法读取或解析 config.json。已停止启动，请检查权限或从备份恢复。\nCannot load config.json. Startup stopped. Check permissions or restore your backup.";

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let Ok(state) = AppState::new() else {
        show_cli_block_notice(CONFIG_LOAD_ERROR);
        return;
    };
    let app_state = Arc::new(state);
    let start_hidden_flag = std::env::args().any(|a| a == "--minimized");
    let hide_on_boot = start_hidden_flag || app_state.config.read().start_minimized;
    let context = tray_idle::startup_context(tauri::generate_context!(), hide_on_boot);

    let close_state = Arc::clone(&app_state);
    let tray_state = Arc::clone(&app_state);

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(Arc::clone(&app_state))
        .on_page_load(|webview, payload| {
            if webview.label() == "main"
                && matches!(payload.event(), tauri::webview::PageLoadEvent::Finished)
            {
                tray_idle::notify_hidden(webview.app_handle());
            }
        })
        .on_window_event(move |window, event| {
            if matches!(event, WindowEvent::Focused(true))
                && window.label() == "main"
                && let Some(w) = window.app_handle().get_webview_window("main")
            {
                tray_idle::restore(&w);
            }
            if let WindowEvent::CloseRequested { api, .. } = event {
                if !close_state.quitting.load(Ordering::Acquire)
                    && close_state.config.read().minimize_to_tray
                {
                    api.prevent_close();
                    if window.hide().is_ok() {
                        tray_idle::hidden(window.app_handle());
                    }
                } else {
                    close_state.quitting.store(true, Ordering::Release);
                    close_state.harvest_and_flush_traffic_ledger();
                    close_state.hotkey.unregister();
                    close_state.remote_panel.stop();
                    close_state.agent_leases.release_all(&close_state.gateway);
                    close_state.ssh_jump.shutdown_all();
                    close_state.gateway.shutdown_all();
                }
            }
        })
        .setup(move |app| {
            *app_state.app_handle.write() = Some(app.handle().clone());
            if hide_on_boot
                && let Some(w) = app.get_webview_window("main")
            {
                let _ = w.hide();
            }

            // Only sync OS autostart entry when the user has explicitly opted into `launch_at_login`
            // (defaults to `false` on fresh installs so unsigned first launch never touches HKCU\Run).
            #[cfg(not(debug_assertions))]
            {
                let (login_on, min_on) = {
                    let cfg = app_state.config.read();
                    (cfg.launch_at_login, cfg.start_minimized)
                };
                if login_on {
                    let _ = autostart::apply_launch_at_login(true, min_on);
                }
            }

            // Start all configured fixed-IP gateway ports & local control API immediately on startup
            let startup_state = Arc::clone(&app_state);
            tauri::async_runtime::spawn(async move {
                local_api::spawn_local_api(Arc::clone(&startup_state));

                // Optional non-destructive startup sync pull (`force_overwrite: false`) before binding ports
                let auto_pull_params = {
                    let cfg = startup_state.config.read();
                    let folder = cfg.sync_dir.folder_path.trim().to_owned();
                    let pass = cfg
                        .sync_dir
                        .passphrase
                        .as_deref()
                        .map(str::trim)
                        .filter(|p| p.len() >= 6)
                        .map(str::to_owned);
                    if cfg.sync_dir.enabled
                        && cfg.sync_dir.auto_pull_on_startup
                        && !folder.is_empty()
                        && let Some(p) = pass
                    {
                        Some((cfg.clone(), folder, p))
                    } else {
                        None
                    }
                };

                let mut synced_ports_via_pull = false;
                if let Some((cfg_snap, folder, pass)) = auto_pull_params {
                    let machine_id = startup_state.telemetry.read().fallback_salt_id.clone();
                    let pull_outcome = tokio::task::spawn_blocking(move || {
                        sync_dir::pull_from_sync_dir(&cfg_snap, &folder, &pass, &machine_id, false)
                    })
                    .await;

                    match pull_outcome {
                        Ok(Ok((Some((merged_cfg, needs_verify)), res))) => {
                            if apply_pulled_sync_config(&startup_state, merged_cfg, &needs_verify)
                                .await
                                .is_ok()
                            {
                                synced_ports_via_pull = true;
                            }
                            startup_state.push_event(GuardEvent {
                                id: Uuid::new_v4().to_string(),
                                ts: Utc::now(),
                                line_id: None,
                                line_name: "跨机加密同步".to_owned(),
                                kind: "sync_dir_pulled".to_owned(),
                                severity: "ok".to_owned(),
                                message: format!("启动自动同步拉取完成：{}", res.message),
                                detail: None,
                            });
                        }
                        Ok(Ok((None, res))) if res.status == "conflict" => {
                            startup_state.push_event(GuardEvent {
                                id: Uuid::new_v4().to_string(),
                                ts: Utc::now(),
                                line_id: None,
                                line_name: "跨机加密同步".to_owned(),
                                kind: "sync_dir_conflict".to_owned(),
                                severity: "warn".to_owned(),
                                message: res.message,
                                detail: None,
                            });
                        }
                        Ok(Err(err)) => {
                            startup_state.push_event(GuardEvent {
                                id: Uuid::new_v4().to_string(),
                                ts: Utc::now(),
                                line_id: None,
                                line_name: "跨机加密同步".to_owned(),
                                kind: "sync_dir_error".to_owned(),
                                severity: "warn".to_owned(),
                                message: format!("启动自动拉取同步目录未成功：{err}"),
                                detail: None,
                            });
                        }
                        _ => {}
                    }
                }

                // Clean up leftover burn-after-use ephemeral sandbox folders from previous crashes
                let _ = tokio::task::spawn_blocking(launcher::cleanup_stale_ephemeral_profiles).await;

                // Start opt-in LAN remote panel (:18198) & OS panic hotkey if enabled
                {
                    let (panel_on, panel_port, hk_spec) = {
                        let cfg = startup_state.config.read();
                        (
                            cfg.remote_panel.enabled,
                            cfg.remote_panel.listen_port,
                            cfg.panic_hotkey.clone(),
                        )
                    };
                    if panel_on {
                        let _ = startup_state
                            .remote_panel
                            .sync_listener(Arc::clone(&startup_state), true, panel_port)
                            .await;
                    }
                    if let Some(spec) = hk_spec {
                        let _ = register_panic_hotkey_handler(&startup_state, Some(&spec));
                    }
                }

                if !synced_ports_via_pull
                    && let Err(err) = startup_state.sync_gateway_and_bridges().await
                {
                    startup_state.push_event(GuardEvent {
                        id: Uuid::new_v4().to_string(),
                        ts: Utc::now(),
                        line_id: None,
                        line_name: "本地网关引擎".to_owned(),
                        kind: "gateway_bind_failed".to_owned(),
                        severity: "error".to_owned(),
                        message: format!("部分固定端口绑定失败，请检查端口冲突: {err}"),
                        detail: None,
                    });
                } else if synced_ports_via_pull {
                    let _ = startup_state.sync_smart_router().await;
                }
                tray::refresh_tray_if_changed(&startup_state);

                // Initial upstream, expiry, silent catalog hot-reload & baseline verification on startup
                {
                    let cat_bg = Arc::clone(&startup_state);
                    tokio::spawn(async move {
                        let _ = refresh_provider_catalog_inner(&cat_bg, false).await;
                    });
                }
                // Fire first-boot install heartbeat IMMEDIATELY in parallel so slow upstream witness
                // cascades (6–25s) never drop brand-new installs when users inspect & close quickly.
                maybe_spawn_telemetry_heartbeat(Arc::clone(&startup_state));
                let boot_upstream = run_upstream_check(&startup_state, false).await;
                if boot_upstream.reachable
                    && startup_state.telemetry.read().last_heartbeat_date.is_none()
                {
                    maybe_spawn_telemetry_heartbeat_inner(Arc::clone(&startup_state), true);
                }
                check_expiring_lines(&startup_state);
                if startup_state.config.read().guard_enabled || has_verifying_lines(&startup_state)
                {
                    let _ = probe_all_enabled_lines(&startup_state).await;
                }
                maybe_spawn_telemetry_heartbeat(Arc::clone(&startup_state));

                // Background continuous guard loop with 5s wake-jump detection & 30s lightweight sentinel
                let mut last_guard_run = Instant::now();
                let mut last_sentinel_run = Instant::now();
                let mut last_upstream_retry = Instant::now();
                let mut last_ephemeral_sweep = Instant::now();
                let mut pending_active_secs: u64 = 0;

                loop {
                    // Stamp wall & monotonic clock immediately BEFORE sleeping so slow network probes
                    // never inflate `wall_delta` and falsely trigger a wake-from-sleep gate lockdown.
                    let sleep_wall = Utc::now();
                    let sleep_mono = Instant::now();
                    tokio::time::sleep(Duration::from_secs(GUARD_TICK_SECS)).await;

                    let now_wall = Utc::now();
                    let now_mono = Instant::now();
                    let wall_delta = (now_wall - sleep_wall).num_seconds();
                    let mono_delta = now_mono.duration_since(sleep_mono).as_secs();

                    let (enabled, interval, sentinel_interval, reprobe_on_wake, has_chained_lines) = {
                        let cfg = startup_state.config.read();
                        (
                            cfg.guard_enabled,
                            cfg.guard_interval_secs.clamp(30, 3600),
                            if cfg.sentinel_interval_secs == 0 {
                                0
                            } else {
                                cfg.sentinel_interval_secs.clamp(15, 300)
                            },
                            cfg.reprobe_on_wake,
                            cfg.lines
                                .iter()
                                .any(|l| l.enabled && !l.standby && l.chain_mode != ChainMode::Direct),
                        )
                    };

                    let woke_from_sleep = reprobe_on_wake
                        && detect_wake_jump(
                            wall_delta,
                            mono_delta,
                            GUARD_TICK_SECS as i64,
                            WAKE_JUMP_THRESHOLD_SECS,
                        );

                    if woke_from_sleep {
                        // Stamp 90s wake grace period so auto-failover never burns standbys during Wi-Fi reconnect
                        *startup_state.wake_grace_until.write() =
                            Some(now_wall + chrono::Duration::seconds(90));
                        // Zero-vacuum wake protection: hold locked lines in Fail-Closed Verifying BEFORE probing!
                        begin_verifying_locked_lines(
                            &startup_state,
                            &startup_state.config.write(),
                            RecheckCause::Wake,
                            "休眠唤醒零真空复核中：确认固定出口一致后自动放行…",
                        );
                        startup_state.push_event(GuardEvent {
                            id: Uuid::new_v4().to_string(),
                            ts: now_wall,
                            line_id: None,
                            line_name: "系统休眠守护".to_owned(),
                            kind: "system_wake".to_owned(),
                            severity: "ok".to_owned(),
                            message: format!(
                                "检测到设备从休眠唤醒（跨度约 {}s），已先锁闸门并立即复检上游与全部固定专线",
                                wall_delta
                            ),
                            detail: None,
                        });
                        last_guard_run = Instant::now();
                        last_sentinel_run = Instant::now();
                        let _ = run_upstream_check(&startup_state, false).await;
                        let _ = probe_all_enabled_lines(&startup_state).await;
                        check_expiring_lines(&startup_state);
                        let cat_bg = Arc::clone(&startup_state);
                        tokio::spawn(async move {
                            let _ = refresh_provider_catalog_inner(&cat_bg, false).await;
                        });
                        continue;
                    }

                    // Enforce per-line daily & billing-cycle traffic budgets + persistent domain/process ledger every 5s tick
                    startup_state.harvest_traffic_ledger();
                    check_daily_traffic_budgets(&startup_state);
                    maybe_send_daily_digest(&startup_state);
                    tray::refresh_tray_if_changed(&startup_state);

                    // Fast 20s upstream self-heal when offline so connecting Wi-Fi / turning on local proxy/TUN turns green promptly
                    // without polling external witnesses every 20s for pure Direct-mode users who are already online.
                    let needs_fast_upstream_heal = {
                        let first_hb_pending =
                            startup_state.telemetry.read().last_heartbeat_date.is_none();
                        let up_guard = startup_state.upstream_health.read();
                        match up_guard.as_ref() {
                            None => true,
                            Some(h) => {
                                !h.reachable
                                    && (has_chained_lines || !h.direct_online || first_hb_pending)
                            }
                        }
                    };
                    if (enabled || has_verifying_lines(&startup_state))
                        && needs_fast_upstream_heal
                        && last_upstream_retry.elapsed().as_secs() >= UPSTREAM_OFFLINE_RETRY_SECS
                    {
                        last_upstream_retry = Instant::now();
                        let refreshed = run_upstream_check(&startup_state, false).await;
                        if refreshed.reachable {
                            if has_verifying_lines(&startup_state) {
                                last_sentinel_run = Instant::now();
                                run_sentinel_checks(&startup_state).await;
                            }
                            if startup_state.telemetry.read().last_heartbeat_date.is_none() {
                                maybe_spawn_telemetry_heartbeat_inner(
                                    Arc::clone(&startup_state),
                                    true,
                                );
                            }
                        }
                    }
                    if startup_state.telemetry.read().last_heartbeat_date.is_none() {
                        maybe_spawn_telemetry_heartbeat(Arc::clone(&startup_state));
                    }

                    // Accumulate genuine active usage time ONLY on non-sleep ticks (capped per 5s tick),
                    // flushing to telemetry.json once every 60s to keep disk I/O negligible.
                    let tick_active = mono_delta.clamp(1, GUARD_TICK_SECS * 3);
                    pending_active_secs = pending_active_secs.saturating_add(tick_active);
                    if pending_active_secs >= ACTIVE_USAGE_FLUSH_SECS {
                        let star_should_notify = {
                            let star_cfg = startup_state.catalog.read().catalog.star_prompt.clone();
                            let mut store = startup_state.telemetry.write();
                            let prev_show =
                                telemetry::evaluate_star_prompt(&store, &star_cfg, now_wall)
                                    .should_show;
                            store.active_usage_secs =
                                store.active_usage_secs.saturating_add(pending_active_secs);
                            telemetry::save_telemetry_store(&store);
                            let next_status =
                                telemetry::evaluate_star_prompt(&store, &star_cfg, now_wall);
                            (!prev_show && next_status.should_show).then_some(next_status)
                        };
                        pending_active_secs = 0;
                        if let Some(status) = star_should_notify
                            && let Some(app_h) = startup_state.app_handle.read().as_ref()
                        {
                            let _ = app_h.emit("anchorip://star-prompt-ready", &status);
                        }
                        maybe_spawn_telemetry_heartbeat(Arc::clone(&startup_state));
                    }

                    if startup_state.prune_expired_temp_routes() {
                        startup_state.sync_smart_router_rules_in_place();
                    }

                    let reaped_leases = startup_state
                        .agent_leases
                        .tick_reap(&startup_state.gateway, now_wall);
                    for lease in reaped_leases {
                        {
                            let mut tracked = startup_state.tracked_workspaces.write();
                            let matches_pid = tracked
                                .get(&lease.workspace_id)
                                .is_some_and(|e| lease.pid.is_none() || Some(e.0) == lease.pid);
                            if matches_pid {
                                tracked.remove(&lease.workspace_id);
                            }
                        }
                        if matches!(
                            lease.state,
                            agent_lease::AgentLeaseState::Expired
                                | agent_lease::AgentLeaseState::BudgetExceeded
                        ) {
                            let (kind, msg) =
                                if lease.state == agent_lease::AgentLeaseState::BudgetExceeded {
                                    (
                                        "agent_budget_exceeded",
                                        format!(
                                            "AI Agent 租借「{}」已触达流量预算上限，专属沙盒通道已硬切断",
                                            lease.workspace_name
                                        ),
                                    )
                                } else {
                                    (
                                        "agent_lease_expired",
                                        format!(
                                            "AI Agent 租借「{}」已到期并自动回收沙盒端口",
                                            lease.workspace_name
                                        ),
                                    )
                                };
                            let ev = GuardEvent {
                                id: Uuid::new_v4().to_string(),
                                ts: now_wall,
                                line_id: Some(lease.line_id.clone()),
                                line_name: lease.line_name.clone(),
                                kind: kind.to_owned(),
                                severity: "warn".to_owned(),
                                message: msg,
                                detail: Some(lease.lease_id.clone()),
                            };
                            startup_state.maybe_dispatch_alert(&ev);
                            startup_state.push_event(ev);
                        }
                    }

                    if last_ephemeral_sweep.elapsed().as_secs() >= 3600 {
                        last_ephemeral_sweep = Instant::now();
                        tokio::task::spawn_blocking(launcher::cleanup_stale_ephemeral_profiles);
                    }

                    if startup_state.catalog.read().is_stale() {
                        let cat_bg = Arc::clone(&startup_state);
                        tokio::spawn(async move {
                            let _ = refresh_provider_catalog_inner(&cat_bg, false).await;
                        });
                    }

                    if has_verifying_lines(&startup_state)
                        && last_sentinel_run.elapsed().as_secs() >= 10
                    {
                        last_sentinel_run = Instant::now();
                        run_sentinel_checks(&startup_state).await;
                        continue;
                    }

                    if !enabled {
                        continue;
                    }

                    if last_guard_run.elapsed().as_secs() >= interval {
                        last_guard_run = Instant::now();
                        last_sentinel_run = Instant::now();
                        let _ = run_upstream_check(&startup_state, false).await;
                        let _ = probe_all_enabled_lines(&startup_state).await;
                        check_expiring_lines(&startup_state);
                    } else if sentinel_interval > 0
                        && last_sentinel_run.elapsed().as_secs() >= sentinel_interval
                    {
                        last_sentinel_run = Instant::now();
                        run_sentinel_checks(&startup_state).await;
                    }
                }
            });

            // Native system tray with event-driven quick actions (fingerprint-diffed, zero menu flicker)
            tray::setup_tray(app, Arc::clone(&tray_state))?;

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_dashboard_state,
            tray_idle::suspend_hidden_window,
            dashboard_delta::get_dashboard_delta,
            save_studio_settings,
            check_upstream_health,
            upsert_line,
            replace_line_exit,
            toggle_line_lan_share,
            batch_import_lines,
            delete_line,
            probe_line,
            probe_all_lines,
            probe_line_sites,
            probe_adhoc_sites,
            set_line_lock_baseline,
            batch_set_lines_lock,
            confirm_exit_swap_and_resume,
            toggle_line_pause,
            upsert_workspace,
            delete_workspace,
            launch_workspace,
            create_workspace_shortcut,
            clear_workspace_cache,
            open_workspace_profile_dir,
            get_provider_catalog,
            get_local_routing_presets,
            save_local_routing_presets,
            open_local_routing_presets_file,
            upsert_pac_rule,
            batch_upsert_pac_rules,
            batch_delete_pac_rules,
            delete_pac_rule,
            get_pac_script,
            write_project_env,
            probe_adhoc_proxy,
            test_alert_webhook,
            export_backup_bundle,
            import_backup_bundle,
            generate_diagnostic_report,
            upsert_app_route,
            delete_app_route,
            clear_guard_events,
            clear_connection_records,
            close_active_connection,
            close_all_active_connections,
            reset_traffic_ledger,
            check_workspace_association_risk,
            export_workspace_bundle,
            import_workspace_bundle,
            export_rule_pack,
            import_rule_pack,
            add_bypass_domain,
            remove_bypass_domain,
            allow_domain_guard_host,
            block_domain_guard_host,
            panic_pause_all_lines,
            install_ide_mcp_config,
            preview_telemetry_payload,
            dismiss_star_prompt,
            record_partner_click,
            detect_antidetect_browsers,
            push_lines_to_antidetect_browser,
            audit_antidetect_browser_profiles,
            update_antidetect_browser_proxies,
            export_port_pool_template,
            batch_verify_proxies,
            promote_standby_to_line,
            save_sync_dir_settings,
            push_config_to_sync_dir,
            pull_config_from_sync_dir,
            reassign_pool_ports,
            diagnose_line_connectivity,
            poll_gateway_connections_since,
            clear_line_health_history,
            check_line_ip_families,
            save_smart_router_settings,
            get_smart_router_status,
            get_wsl_bridge_snippet,
            test_ssh_jump_connection,
            benchmark_line_quality,
            save_mcp_control_settings,
            list_workspace_snapshots,
            create_workspace_snapshot,
            restore_workspace_snapshot,
            delete_workspace_snapshot,
            launch_ephemeral_sandbox,
            export_workspace_cookies,
            import_workspace_cookies,
            list_agent_leases,
            complete_agent_handoff,
            release_agent_lease,
            upsert_scene_routine,
            delete_scene_routine,
            run_scene_routine,
            tidy_scene_routine,
            detect_sticky_template_cmd,
            roll_sticky_session,
            cancel_sticky_roll,
            query_asn_radar_cmd,
            query_provider_radar_cmd,
            get_portfolio_roi,
            run_deep_doctor,
            save_remote_panel_settings,
            generate_remote_panel_pair,
            revoke_remote_panel_sessions,
            set_temp_route,
            remove_temp_route,
            save_panic_hotkey,
            deploy_vps_jump_gost,
            verify_target_route,
            audit_process_bypasses,
            check_lan_firewall_status,
            download_and_install_update,
            create_browser_pairing_url,
            open_browser_extension_store,
            approve_extension_pairing,
            remove_direct_domains,
            reject_extension_pairing,
            launch_ai_client_fixed_ip,
            configure_ide_proxy_settings,
            refresh_running_app_radar,
            pick_ai_client_executable,
            inspect_ai_client_executable,
            list_running_process_candidates,
            save_custom_ai_client,
            delete_custom_ai_client,
            set_builtin_ai_client_path,
            add_direct_domains,
            remove_direct_domain,
            clear_direct_domains,
        ])
        .build(context)
        .expect("error while building AnchorIP Studio")
        .run(tray_idle::handle_run_event);
}

#[cfg(test)]
mod line_regressions;

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};
    use chrono::TimeZone;

    #[test]
    fn wake_jump_detection_triggers_on_sleep_and_ignores_normal_ticks() {
        // Normal 5s tick
        assert!(!detect_wake_jump(5, 5, 5, 25));
        assert!(!detect_wake_jump(7, 7, 5, 25));

        // Laptop slept for 4 minutes: wall clock jumped 245s while monotonic paused at 5s
        assert!(detect_wake_jump(245, 5, 5, 25));

        // Laptop Modern Standby where both wall and monotonic jumped 90s over a 5s sleep
        assert!(detect_wake_jump(90, 90, 5, 25));
    }

    #[test]
    fn expiry_alert_evaluates_thresholds_cleanly() {
        let now = Utc.with_ymd_and_hms(2026, 12, 25, 10, 0, 0).unwrap();
        let make_line = |exp: Option<&str>| FixedLineConfig {
            id: "l1".to_owned(),
            name: "US 01".to_owned(),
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
            provider_name: Some("IPDeep".to_owned()),
            expires_at: exp.map(str::to_owned),
            monthly_cost_usd: Some(3.5),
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

        // > 7 days away -> no alert
        assert!(evaluate_expiry_alert(&make_line(Some("2027-01-15")), now).is_none());

        // 5 days away -> warn
        let (d5, sev5, _) = evaluate_expiry_alert(&make_line(Some("2026-12-30")), now).unwrap();
        assert_eq!(d5, 5);
        assert_eq!(sev5, "warn");

        // 2 days away -> error
        let (d2, sev2, _) = evaluate_expiry_alert(&make_line(Some("2026-12-27")), now).unwrap();
        assert_eq!(d2, 2);
        assert_eq!(sev2, "error");

        // Expired -> error with negative days
        let (d_past, sev_past, msg_past) =
            evaluate_expiry_alert(&make_line(Some("2026-12-23")), now).unwrap();
        assert_eq!(d_past, -2);
        assert_eq!(sev_past, "error");
        assert!(msg_past.contains("过期"));
    }

    #[test]
    fn auto_lock_baseline_locks_first_verified_exit_without_overwriting_existing() {
        let mut line = FixedLineConfig {
            id: "l1".to_owned(),
            name: "US 01".to_owned(),
            region_tag: String::new(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::UpstreamChain,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.10".to_owned(),
                port: 12321,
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
        let make_report = |ip: &str, cc: &str| ProbeReport {
            line_id: "l1".to_owned(),
            ok: true,
            exit_ip: Some(ip.to_owned()),
            secondary_ip: Some(ip.to_owned()),
            dual_source_match: true,
            witness_count: 3,
            witness_ips: vec![ip.to_owned()],
            rotation_detected: false,
            sentinel_checked_at: Some(Utc::now()),
            latency_ms: Some(120),
            country: Some("United States".to_owned()),
            country_code: Some(cc.to_owned()),
            city: None,
            timezone: None,
            asn: None,
            asn_type: None,
            org: None,
            company_type: None,
            is_dual_isp: None,
            is_datacenter: None,
            is_proxy: None,
            is_vpn: None,
            is_tor: None,
            is_abuser: None,
            degraded_risk_signals: false,
            score: 100,
            grade: "A+".to_owned(),
            verdict: "OK".to_owned(),
            intel_provider: None,
            fraud_score: None,
            secondary_intel_source: None,
            lock_triggered: false,
            lock_message: None,
            probed_at: Utc::now(),
            error: None,
        };

        // First probe auto-populates baseline
        let msg = apply_auto_lock_baseline(&mut line, &make_report("203.0.113.10", "US"));
        assert!(msg.is_some());
        assert_eq!(line.locked_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(line.locked_country_code.as_deref(), Some("US"));

        // Subsequent probe with a different IP must NOT overwrite locked baseline!
        assert!(apply_auto_lock_baseline(&mut line, &make_report("198.51.100.99", "JP")).is_none());
        assert_eq!(line.locked_ip.as_deref(), Some("203.0.113.10"));

        // Drifted probe on disk MUST restore Fail-Closed PausedByLock state on app restart
        let drifted = make_report("198.51.100.99", "JP");
        let restored = should_restore_lock_pause(&line, Some(&drifted));
        assert_eq!(restored.as_ref().map(|(s, _)| *s), Some(LineGateState::PausedByLock));

        // Matching probe stays Active
        let matching = make_report("203.0.113.10", "US");
        assert!(should_restore_lock_pause(&line, Some(&matching)).is_none());

        // Manual pause also survives restart
        line.manual_paused = true;
        assert_eq!(
            should_restore_lock_pause(&line, Some(&matching)).map(|(s, _)| s),
            Some(LineGateState::PausedManual)
        );

        // Fail-Closed invariant: PausedByLock strictly outranks PausedManual when BOTH are present
        assert_eq!(
            should_restore_lock_pause(&line, Some(&drifted)).map(|(s, _)| s),
            Some(LineGateState::PausedByLock)
        );
        assert!(has_unconfirmed_drift_lock(&line, Some(&drifted)).is_some());

        // Anti-spoof / anti-rotation invariant: even if primary exit_ip equals locked_ip,
        // a split witness_ips or rotation_detected MUST trigger drift lock & refuse auto-lock!
        let mut spoofed = make_report("203.0.113.10", "US");
        spoofed.witness_ips = vec!["203.0.113.10".to_owned(), "198.51.100.77".to_owned()];
        spoofed.rotation_detected = true;
        line.manual_paused = false;
        assert_eq!(
            should_restore_lock_pause(&line, Some(&spoofed)).map(|(s, _)| s),
            Some(LineGateState::PausedByLock)
        );
        let mut fresh_unlocked_line = line.clone();
        fresh_unlocked_line.locked_ip = None;
        assert!(apply_auto_lock_baseline(&mut fresh_unlocked_line, &spoofed).is_none());
        assert!(fresh_unlocked_line.locked_ip.is_none());
        let mut single = matching;
        single.witness_count = 1;
        single.dual_source_match = false;
        single.secondary_ip = None;
        assert!(apply_auto_lock_baseline(&mut fresh_unlocked_line, &single).is_none());
        fresh_unlocked_line.protection_mode = ProtectionMode::RegionLock;
        fresh_unlocked_line.locked_country_code = None;
        assert!(apply_auto_lock_baseline(&mut fresh_unlocked_line, &single).is_none());
    }

    #[tokio::test]
    async fn gateway_gate_state_of_and_clear_persisted_pauses_track_fail_closed_states() {
        let gw = GatewayManager::new();
        assert_eq!(gw.gate_state_of("l1"), None);

        gw.pause_line("l1", LineGateState::PausedByLock, "drift".to_owned());
        assert_eq!(gw.gate_state_of("l1"), Some(LineGateState::PausedByLock));

        // Clearing persisted pauses resets stale pre-backup states cleanly
        gw.clear_persisted_pauses();
        assert_eq!(gw.gate_state_of("l1"), None);

        // Pre-seeded PausedManual applies immediately when listener binds
        gw.pause_line("l2", LineGateState::PausedManual, "manual".to_owned());
        let tmp = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let free_port = tmp.local_addr().unwrap().port();
        drop(tmp);

        gw.sync_lines(vec![LineSpec {
            id: "l2".to_owned(),
            name: "Manual Paused Line".to_owned(),
            local_port: free_port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".to_owned(),
                port: 9,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();

        assert_eq!(gw.gate_state_of("l2"), Some(LineGateState::PausedManual));

        // Zero-vacuum Verifying pre-seed binds listener in Verifying from microsecond 0,
        // unlocks to Active on complete_verifying_line, and never overrides PausedByLock.
        let tmp2 = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let free_port2 = tmp2.local_addr().unwrap().port();
        drop(tmp2);

        gw.begin_verifying_line("l3", "cold boot preflight".to_owned());
        gw.sync_lines(vec![LineSpec {
            id: "l3".to_owned(),
            name: "Verifying Line".to_owned(),
            local_port: free_port2,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".to_owned(),
                port: 9,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .unwrap();
        assert_eq!(gw.gate_state_of("l3"), Some(LineGateState::Verifying));
        gw.complete_verifying_line("l3");
        assert_eq!(gw.gate_state_of("l3"), Some(LineGateState::Active));

        gw.pause_line("l3", LineGateState::PausedByLock, "drift".to_owned());
        gw.begin_verifying_line("l3", "should not downgrade lock".to_owned());
        assert_eq!(gw.gate_state_of("l3"), Some(LineGateState::PausedByLock));
        gw.complete_verifying_line("l3");
        assert_eq!(gw.gate_state_of("l3"), Some(LineGateState::PausedByLock));
        gw.shutdown_all();
    }

    #[test]
    fn trusted_update_url_accepts_only_official_https_release_origins() {
        assert!(is_trusted_update_url(
            "https://dl.anchor-ip.cc/studio/AnchorIP.Studio_1.1.0_x64-setup.exe"
        ));
        assert!(is_trusted_update_url(
            "https://anchor-ip.cc/downloads/AnchorIP.Studio_1.1.0_x64-setup.exe"
        ));
        assert!(is_trusted_update_url(
            "https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.1.0/AnchorIP.Studio_1.1.0_x64-setup.exe"
        ));
        // Reject HTTP, embedded credentials, other GitHub repos, or third-party domains
        assert!(!is_trusted_update_url(
            "http://dl.anchor-ip.cc/studio/setup.exe"
        ));
        assert!(!is_trusted_update_url(
            "https://user:pass@dl.anchor-ip.cc/studio/setup.exe"
        ));
        assert!(!is_trusted_update_url(
            "https://github.com/someone-else/fork/releases/download/v1.1.0/setup.exe"
        ));
        assert!(!is_trusted_update_url(
            "https://github.com/caseyjie-create/anchorip-studio/files/99999/setup.exe"
        ));
        assert!(!is_trusted_update_url(
            "https://raw.githubusercontent.com/attacker/malware/main/setup.exe"
        ));
        assert!(!is_trusted_update_url("https://evil.example.com/setup.exe"));
    }

    #[test]
    fn daily_quota_delta_preserves_first_tick_midnight_rollover_and_listener_restarts() {
        let mut entry = telemetry::DailyLineTraffic::default();
        let mb = 1024u64 * 1024;

        // 1. Brand-new first tick (entry.day == "") with 12 MB already forwarded must NOT lose 12 MB!
        let (acc1, _, _, d1, _) = record_daily_gateway_bytes(&mut entry, "2026-12-25", 12 * mb);
        assert_eq!(d1, 12 * mb);
        assert_eq!(acc1, 12 * mb);
        assert_eq!(entry.last_gateway_bytes, 12 * mb);

        // 2. Normal same-day tick (+8 MB -> 20 MB total)
        let (acc2, _, _, d2, _) = record_daily_gateway_bytes(&mut entry, "2026-12-25", 20 * mb);
        assert_eq!(d2, 8 * mb);
        assert_eq!(acc2, 20 * mb);

        // 3. Listener restart mid-day (gateway counter reset to 3 MB -> +3 MB = 23 MB total)
        let (acc3, _, _, d3, _) = record_daily_gateway_bytes(&mut entry, "2026-12-25", 3 * mb);
        assert_eq!(d3, 3 * mb);
        assert_eq!(acc3, 23 * mb);
        assert_eq!(entry.last_gateway_bytes, 3 * mb);

        // 4. Midnight UTC rollover while active transfer added 5 MB (3 MB -> 8 MB):
        // new day must start at `delta = 5 MB` (zero midnight bytes lost!) and reset warn/pause flags
        entry.warned_80 = true;
        entry.paused_100 = true;
        let (acc4, w4, p4, d4, _) = record_daily_gateway_bytes(&mut entry, "2026-12-26", 8 * mb);
        assert_eq!(d4, 5 * mb);
        assert_eq!(acc4, 5 * mb);
        assert!(!w4 && !p4);
        assert_eq!(entry.last_gateway_bytes, 8 * mb);
    }

    #[test]
    fn quota_pause_blocks_manual_resume_until_raised_or_rolled_over_and_skips_standby() {
        let now = Utc.with_ymd_and_hms(2026, 12, 26, 12, 0, 0).unwrap();
        let mb = 1024u64 * 1024;
        let mut line = FixedLineConfig {
            id: "l_quota".to_owned(),
            name: "Metered US".to_owned(),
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
            quota_paused: true,
            protection_mode: ProtectionMode::AlertOnly,
            locked_ip: None,
            locked_country_code: None,
            provider_name: None,
            expires_at: None,
            monthly_cost_usd: None,
            daily_traffic_limit_mb: Some(100),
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

        // Restart persistence restores `quota_paused` as `PausedManual` (unless `standby` is true)
        assert_eq!(
            should_restore_lock_pause(&line, None).map(|(s, _)| s),
            Some(LineGateState::PausedManual)
        );
        line.standby = true;
        assert!(should_restore_lock_pause(&line, None).is_none());
        line.standby = false;

        let mut tele = telemetry::TelemetryStore::default();
        tele.daily_traffic_by_line.insert(
            "l_quota".to_owned(),
            telemetry::DailyLineTraffic {
                day: "2026-12-26".to_owned(),
                last_gateway_bytes: 120 * mb,
                accumulated_bytes: 120 * mb,
                warned_80: true,
                paused_100: true,
            },
        );

        // Still >= 100% -> violation present (toggle_line_pause refuses resume)
        assert!(active_quota_pause_violation(&line, &tele, now).is_some());

        // Raising daily limit above 120 MB clears violation
        line.daily_traffic_limit_mb = Some(200);
        assert!(active_quota_pause_violation(&line, &tele, now).is_none());

        // Next UTC day rollover also clears violation automatically
        line.daily_traffic_limit_mb = Some(100);
        let tomorrow = now + chrono::Duration::days(1);
        assert!(active_quota_pause_violation(&line, &tele, tomorrow).is_none());
    }

    #[test]
    fn standby_promotion_enforces_exact_lock_and_region_lock_policies() {
        let mut target = FixedLineConfig {
            id: "l_target".to_owned(),
            name: "US Shop".to_owned(),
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
            locked_ip: Some("203.0.113.10".to_owned()),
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

        let mut report = ProbeReport {
            line_id: "sb".to_owned(),
            ok: true,
            exit_ip: Some("198.51.100.20".to_owned()),
            secondary_ip: None,
            dual_source_match: false,
            witness_count: 1,
            witness_ips: vec!["198.51.100.20".to_owned()],
            rotation_detected: false,
            sentinel_checked_at: None,
            latency_ms: Some(100),
            country: Some("United States".to_owned()),
            country_code: Some("US".to_owned()),
            city: None,
            timezone: None,
            asn: None,
            asn_type: None,
            org: None,
            company_type: None,
            is_dual_isp: None,
            is_datacenter: None,
            is_proxy: None,
            is_vpn: None,
            is_tor: None,
            is_abuser: None,
            degraded_risk_signals: false,
            score: 85,
            grade: "A".to_owned(),
            verdict: "ok".to_owned(),
            intel_provider: None,
            fraud_score: None,
            secondary_intel_source: None,
            lock_triggered: false,
            lock_message: None,
            probed_at: Utc::now(),
            error: None,
        };

        // ExactIpLock MUST reject single-source / non-dual_source_match standby reports
        assert!(validate_standby_promotion_report(&target, "SB-1", &report).is_err());
        report.dual_source_match = true;
        assert!(validate_standby_promotion_report(&target, "SB-1", &report).is_ok());

        // RegionLock MUST reject missing country_code AND mismatched country_code
        target.protection_mode = ProtectionMode::RegionLock;
        report.country_code = None;
        assert!(validate_standby_promotion_report(&target, "SB-1", &report).is_err());
        report.country_code = Some("JP".to_owned());
        let mismatch_err = validate_standby_promotion_report(&target, "SB-1", &report).unwrap_err();
        assert!(mismatch_err.contains("JP") && mismatch_err.contains("US"));
        report.country_code = Some("us".to_owned());
        assert!(validate_standby_promotion_report(&target, "SB-1", &report).is_ok());
    }

    #[test]
    fn allow_domain_guard_host_unblocks_heavy_updaters_in_blacklist_and_materializes_embedded_mcp() {
        let mut line = FixedLineConfig {
            id: "l_dg".to_owned(),
            name: "DG".to_owned(),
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
            domain_guard: anchor_gateway::LineDomainGuard {
                mode: DomainGuardMode::Blacklist,
                rules: vec!["*.tiktok.com".to_owned()],
                block_heavy_updates: true,
            },
            sticky_session: None,
            auto_failover_standby: false,
            failover_consecutive_threshold: 3,
            created_at: None,
            note: String::new(),
        };

        apply_allow_domain_guard_host(&mut line, "dl.google.com");
        assert!(
            !line.domain_guard.block_heavy_updates,
            "1-click allow on heavy updater domain in Blacklist mode must clear block_heavy_updates"
        );
        let mut cfg = StudioConfig {
            domain_guard_enabled: true,
            ..StudioConfig::default()
        };
        cfg.lines.push(line);
        let policies = build_domain_guard_policies(&cfg);
        assert_eq!(
            policies.evaluate("l_dg", "dl.google.com"),
            anchor_gateway::DomainGuardDecision::Allow
        );

        // Embedded MCP materialization creates runnable `mcp/package.json` + `mcp/bin/mcp-server.mjs` + `mcp/lib/server.mjs`
        let tmp = std::env::temp_dir().join(format!("anchor_mcp_embed_{}", Uuid::new_v4().simple()));
        let bin_str = materialize_embedded_mcp_server_in(&tmp).expect("materialize embedded MCP");
        assert!(std::path::Path::new(&bin_str).is_file());
        assert!(tmp.join("mcp/package.json").is_file());
        assert!(tmp.join("mcp/lib/server.mjs").is_file());
        let _ = std::fs::remove_dir_all(&tmp);

        // `apply_block_domain_guard_host` MUST refuse nuking a broader parent rule or emptying `StrictWhitelist`
        let wl_line = &mut cfg.lines[0];
        wl_line.domain_guard.mode = DomainGuardMode::StrictWhitelist;
        wl_line.domain_guard.rules = vec!["claude.ai".to_owned()];
        assert!(
            apply_block_domain_guard_host(wl_line, "telemetry.claude.ai").is_err(),
            "blocking a subdomain covered by parent whitelist rule must return Err instead of deleting parent"
        );
        assert!(
            apply_block_domain_guard_host(wl_line, "claude.ai").is_err(),
            "blocking the last remaining StrictWhitelist rule must return Err instead of Fail-Opening"
        );
        wl_line.domain_guard.rules.push("anthropic.com".to_owned());
        apply_block_domain_guard_host(wl_line, "anthropic.com").expect("removing 1 of 2 exact whitelist rules succeeds");
        assert_eq!(wl_line.domain_guard.rules, vec!["claude.ai".to_owned()]);
    }

    #[tokio::test]
    async fn unpause_line_respecting_lock_enters_verifying_when_probe_missing() {
        let state = Arc::new(AppState::new().unwrap());
        let line = FixedLineConfig {
            id: "l_quota_lock".to_owned(),
            name: "US Locked".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18599,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".to_owned(),
                port: 9,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: Some("203.0.113.18".to_owned()),
            locked_country_code: Some("US".to_owned()),
            provider_name: None,
            expires_at: None,
            monthly_cost_usd: None,
            daily_traffic_limit_mb: Some(100),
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
        state
            .gateway
            .pause_line(&line.id, LineGateState::PausedManual, "quota".to_owned());
        state.config.write().lines.push(line.clone());
        unpause_line_respecting_lock(&state, &line, "verify before rollover");
        assert_eq!(
            state.gateway.gate_state_of(&line.id),
            Some(LineGateState::Verifying),
            "ExactIpLock line recovering from quota pause with missing/stale probe MUST enter Verifying, never Active"
        );
    }

    #[tokio::test]
    async fn lease_workspace_internal_enforces_mcp_dual_gate_fail_closed() {
        let state = Arc::new(AppState::new().unwrap());
        {
            let mut cfg = state.config.write();
            cfg.mcp_control.allow_browser_orchestration = false;
            cfg.mcp_control.allowed_workspace_ids.clear();
        }
        let err1 = lease_workspace_internal(
            &state,
            "ws_any",
            "test".to_owned(),
            None,
            Vec::new(),
            None,
            true,
        )
        .await
        .expect_err("MCP orchestration disabled must fail closed with 403");
        assert_eq!(err1.0, 403);
        assert!(err1.1.contains("MCP_CONTROL_DISABLED"));

        {
            let mut cfg = state.config.write();
            cfg.mcp_control.allow_browser_orchestration = true;
            cfg.mcp_control.allowed_workspace_ids = vec!["ws_allowed".to_owned()];
        }
        let err2 = lease_workspace_internal(
            &state,
            "ws_not_allowed",
            "test".to_owned(),
            None,
            Vec::new(),
            None,
            true,
        )
        .await
        .expect_err("Workspace outside allowlist must fail closed with 403");
        assert_eq!(err2.0, 403);
        assert!(err2.1.contains("MCP_WORKSPACE_NOT_ALLOWED"));
    }

    #[tokio::test]
    async fn collect_audit_targets_accepts_listening_smart_router_port_and_propagates_domestic_exempt() {
        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sr_port = probe_listener.local_addr().unwrap().port();
        drop(probe_listener);

        let state = Arc::new(AppState::new().unwrap());
        let line_id = "test_line_sr_audit".to_owned();
        {
            let mut cfg = state.config.write();
            cfg.smart_router.enabled = true;
            cfg.smart_router.listen_port = sr_port;
            cfg.smart_router.bypass_domestic_direct = true;
            cfg.lines.push(FixedLineConfig {
                id: line_id.clone(),
                name: "US Test".to_owned(),
                region_tag: "US".to_owned(),
                local_port: 18991,
                enabled: true,
                chain_mode: ChainMode::Direct,
                jump: None,
                ssh_jump: None,
                exit: ProxyEndpoint {
                    protocol: anchor_gateway::ProxyProtocol::Socks5,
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
                pause_on_traffic_limit: false,
                billing_cycle_limit_gb: None,
                billing_cycle_reset_day: None,
                pause_on_cycle_limit: false,
                tags: Vec::new(),
                standby: false,
                domain_guard: Default::default(),
                sticky_session: None,
                auto_failover_standby: false,
                failover_consecutive_threshold: 3,
                created_at: None,
                note: String::new(),
            });
        }
        state.sync_smart_router().await.unwrap();
        let ws_id = "ai_client_codex_test".to_owned();
        state.tracked_workspaces.write().insert(
            ws_id.clone(),
            (
                std::process::id(),
                "Codex".to_owned(),
                line_id.clone(),
                "US Test".to_owned(),
                sr_port,
                None,
                Utc::now(),
            ),
        );

        let cfg = state.config.read().clone();
        let targets = collect_audit_targets(&state, &cfg);
        let hit = targets
            .iter()
            .find(|t| t.target_id.as_deref() == Some(ws_id.as_str()))
            .expect("tracked smart-router workspace must be audited");
        assert_eq!(hit.expected_port, sr_port);
        assert!(!hit.disallowed_local_ports.contains(&sr_port));
        assert!(!hit.exempt_domestic_direct);

        state.config.write().smart_router.bypass_domestic_direct = false;
        let cfg2 = state.config.read().clone();
        let hit2 = collect_audit_targets(&state, &cfg2)
            .into_iter()
            .find(|t| t.target_id.as_deref() == Some(ws_id.as_str()))
            .unwrap();
        assert!(!hit2.exempt_domestic_direct);

        state.config.write().smart_router.enabled = false;
        let _ = state.sync_smart_router().await;
    }

    #[test]
    fn merge_pac_rules_protects_manual_owner_and_skips_disabled_when_only_missing() {
        let mut rules = vec![
            PacRule {
                id: "r_manual".to_owned(),
                domain: "manual.example.com".to_owned(),
                line_id: "line_a".to_owned(),
                enabled: true,
                note: "manual".to_owned(),
                preset_id: None,
            },
            PacRule {
                id: "r_disabled".to_owned(),
                domain: "disabled.example.com".to_owned(),
                line_id: "line_a".to_owned(),
                enabled: false,
                note: "user disabled".to_owned(),
                preset_id: None,
            },
        ];

        // #4: Custom group must never steal preset_id from manual rules
        merge_pac_rules(
            &mut rules,
            vec!["manual.example.com".to_owned(), "owned.example.com".to_owned()],
            "line_b".to_owned(),
            Some("Custom".to_owned()),
            false,
            Some("site-custom-42".to_owned()),
        );
        let manual = rules.iter().find(|r| r.domain == "manual.example.com").unwrap();
        let owned = rules.iter().find(|r| r.domain == "owned.example.com").unwrap();
        assert_eq!(manual.preset_id, None);
        assert_eq!(owned.preset_id.as_deref(), Some("site-custom-42"));

        // #8: only_missing=true must leave user-disabled rules disabled on their original line
        merge_pac_rules(
            &mut rules,
            vec!["disabled.example.com".to_owned()],
            "line_b".to_owned(),
            Some("AI Seed".to_owned()),
            true,
            None,
        );
        let disabled = rules.iter().find(|r| r.domain == "disabled.example.com").unwrap();
        assert!(!disabled.enabled);
        assert_eq!(disabled.line_id, "line_a");
    }
}
