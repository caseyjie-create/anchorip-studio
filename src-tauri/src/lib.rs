mod alerts;
mod antidetect;
mod app_router;
mod autostart;
mod backup;
mod batch_verify;
mod health;
mod launcher;
mod local_api;
mod mcp_installer;
mod model;
mod probe;
mod project;
mod providers;
mod secrets;
mod site_probe;
mod storage;
mod sync_dir;
mod telemetry;
mod tray;
mod upstream;

use anchor_gateway::{
    AuditTarget, ChainMode, ConnectionRecord, DomainGuardMode, DomainGuardPolicies, GatewayManager,
    LineGateState, LineRuntimeSnapshot, LineSpec, ProcessBypassAudit, ProxyEndpoint,
    audit_processes_for_bypasses, is_pid_alive,
};
use app_router::AppRouterStatus;
use chrono::{DateTime, Local, NaiveDate, Utc};
use health::{HealthSample, HealthStore, LineHealthSummary};
use model::{
    AlertSettings, AppRouteBinding, FixedLineConfig, GuardEvent, InstalledBrowser, PacRule,
    PreverifiedBatchImportItem, ProbeReport, ProtectionMode, RuntimePaths, SiteCheckResult,
    StudioConfig, UpstreamHealth, UpstreamSettings, WorkspaceConfig, WorkspaceRuntimeInfo,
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
const ACTIVE_USAGE_FLUSH_SECS: u64 = 60;

type ProfileFootprintEntry = (Instant, bool, u64, Option<String>);
type TrackedWorkspaceEntry = (u32, String, String, String, u16, Option<u16>, DateTime<Utc>);

pub(crate) struct AppState {
    pub(crate) app_handle: RwLock<Option<tauri::AppHandle>>,
    pub(crate) config: RwLock<StudioConfig>,
    pub(crate) gateway: Arc<GatewayManager>,
    pub(crate) upstream_health: RwLock<Option<UpstreamHealth>>,
    pub(crate) probes: RwLock<HashMap<String, ProbeReport>>,
    pub(crate) site_probes: RwLock<HashMap<String, Vec<SiteCheckResult>>>,
    pub(crate) health: RwLock<HealthStore>,
    pub(crate) events: RwLock<Vec<GuardEvent>>,
    pub(crate) quitting: AtomicBool,
    pub(crate) last_upstream_down_alert: RwLock<Option<DateTime<Utc>>>,
    pub(crate) expiry_alerts_sent: RwLock<HashMap<String, String>>,
    pub(crate) cached_runtime_paths: RuntimePaths,
    pub(crate) cached_app_router: RwLock<Option<AppRouterStatus>>,
    pub(crate) cached_browsers: RwLock<Option<(Instant, Vec<InstalledBrowser>)>>,
    pub(crate) cached_lan_ip: RwLock<Option<(Instant, Option<String>)>>,
    pub(crate) cached_profile_footprints: RwLock<HashMap<String, ProfileFootprintEntry>>,
    pub(crate) tracked_workspaces: RwLock<HashMap<String, TrackedWorkspaceEntry>>,
    pub(crate) cached_bypass_audits: RwLock<Option<(Instant, Vec<ProcessBypassAudit>)>>,
    pub(crate) catalog: RwLock<providers::CatalogRuntimeState>,
    pub(crate) catalog_refresh_lock: tokio::sync::Mutex<()>,
    pub(crate) telemetry: RwLock<telemetry::TelemetryStore>,
    pub(crate) telemetry_flushing: AtomicBool,
    pub(crate) last_telemetry_attempt: RwLock<Option<Instant>>,
    pub(crate) digest_sending: AtomicBool,
    pub(crate) last_digest_attempt: RwLock<Option<Instant>>,
    pub(crate) sync_push_lock: parking_lot::Mutex<()>,
    pub(crate) update_installing: AtomicBool,
    pub(crate) last_tray_fingerprint: AtomicU64,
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

pub(crate) fn should_restore_lock_pause(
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
    fn new() -> Self {
        let config = storage::load_config();
        let probes = storage::load_probes();
        let health = health::load_health_store();
        let events = storage::load_events();
        let gateway = Arc::new(GatewayManager::new());
        let (_, effective_up) = upstream::resolve_effective_upstream(&config.upstream);
        gateway.set_upstream(effective_up);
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

        let mut initial_telemetry = telemetry::load_telemetry_store();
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

        Self {
            app_handle: RwLock::new(None),
            config: RwLock::new(config),
            gateway,
            upstream_health: RwLock::new(None),
            probes: RwLock::new(probes),
            site_probes: RwLock::new(HashMap::new()),
            health: RwLock::new(health),
            events: RwLock::new(events),
            quitting: AtomicBool::new(false),
            last_upstream_down_alert: RwLock::new(None),
            expiry_alerts_sent: RwLock::new(HashMap::new()),
            cached_runtime_paths: resolve_runtime_paths(),
            cached_app_router: RwLock::new(initial_app_router),
            cached_browsers: RwLock::new(None),
            cached_lan_ip: RwLock::new(None),
            cached_profile_footprints: RwLock::new(HashMap::new()),
            tracked_workspaces: RwLock::new(HashMap::new()),
            cached_bypass_audits: RwLock::new(None),
            catalog: RwLock::new(providers::load_initial_state()),
            catalog_refresh_lock: tokio::sync::Mutex::new(()),
            telemetry: RwLock::new(initial_telemetry),
            telemetry_flushing: AtomicBool::new(false),
            last_telemetry_attempt: RwLock::new(None),
            digest_sending: AtomicBool::new(false),
            last_digest_attempt: RwLock::new(None),
            sync_push_lock: parking_lot::Mutex::new(()),
            update_installing: AtomicBool::new(false),
            last_tray_fingerprint: AtomicU64::new(0),
        }
    }

    pub(crate) fn sync_domain_guard_to_gateway(&self, cfg: &StudioConfig) {
        self.gateway
            .set_domain_guard(build_domain_guard_policies(cfg));
    }

    pub(crate) fn focus_main_window(&self) {
        if let Some(app) = self.app_handle.read().as_ref()
            && let Some(w) = app.get_webview_window("main")
        {
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.set_focus();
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
            "traffic_budget_exceeded" | "traffic_budget_warn" => true,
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

    fn line_specs(&self) -> Vec<LineSpec> {
        self.config
            .read()
            .lines
            .iter()
            .filter(|l| !l.standby && l.local_port > 0)
            .map(|l| LineSpec {
                id: l.id.clone(),
                name: l.name.clone(),
                local_port: l.local_port,
                enabled: l.enabled,
                chain_mode: l.chain_mode,
                jump: l.jump.clone(),
                exit: l.exit.clone(),
                lan_share: l.lan_share,
                lan_username: l.lan_username.clone(),
                lan_password: l.lan_password.clone(),
            })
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

    /// Auto-locks verified exit IP / country on the very first successful probe whenever the user
    /// enabled Exact IP Lock or Region Lock without an initial baseline yet.
    fn maybe_auto_lock_baseline(&self, line_id: &str, report: &ProbeReport) {
        if !report.ok || report.exit_ip.is_none() {
            return;
        }
        let locked_msg = {
            let mut guard = self.config.write();
            let result = if let Some(line) = guard.lines.iter_mut().find(|l| l.id == line_id) {
                apply_auto_lock_baseline(line, report).map(|m| (line.name.clone(), m))
            } else {
                None
            };
            if result.is_some() {
                let _ = storage::save_config(&guard);
            }
            result
        };
        if let Some((line_name, message)) = locked_msg {
            self.push_event(GuardEvent {
                id: Uuid::new_v4().to_string(),
                ts: Utc::now(),
                line_id: Some(line_id.to_owned()),
                line_name,
                kind: "baseline_locked".to_owned(),
                severity: "ok".to_owned(),
                message,
                detail: report.exit_ip.clone(),
            });
        }
    }
}

pub(crate) fn apply_auto_lock_baseline(
    line: &mut FixedLineConfig,
    report: &ProbeReport,
) -> Option<String> {
    if !report.ok || report.rotation_detected || report.lock_triggered {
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
    let settings = state.config.read().upstream.clone();
    let (prev_reachable, prev_cc) = {
        let prev = state.upstream_health.read();
        (
            prev.as_ref().map(|h| h.reachable),
            prev.as_ref().and_then(|h| h.country_code.clone()),
        )
    };
    let prev_effective = state.gateway.upstream();
    let (_, effective) = upstream::resolve_effective_upstream(&settings);
    let upstream_changed = prev_effective != effective;
    state.gateway.set_upstream(effective);
    if upstream_changed {
        begin_verifying_locked_lines(
            state,
            "本地上游网关变动，正在复核固定出口一致性…",
        );
    }

    let health = upstream::probe_upstream(&settings, prev_cc).await;
    let has_chained = state
        .config
        .read()
        .lines
        .iter()
        .any(|l| l.enabled && !l.standby && l.chain_mode != ChainMode::Direct);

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
    let lines: Vec<FixedLineConfig> = state
        .config
        .read()
        .lines
        .iter()
        .filter(|l| l.enabled && !l.standby)
        .cloned()
        .collect();

    let mut handles = Vec::new();
    for line in lines {
        let gw = Arc::clone(&state.gateway);
        handles.push(tokio::spawn(async move {
            let id = line.id.clone();
            let res = probe::probe_line_and_enforce(&line, &gw, false).await;
            (id, res)
        }));
    }

    for h in handles {
        if let Ok((id, (mut report, ev))) = h.await {
            state.enrich_probe_report(&mut report).await;
            state.maybe_auto_lock_baseline(&id, &report);
            state.record_probe_health(&report);
            state.probes.write().insert(id, report);
            if let Some(e) = ev {
                state.maybe_dispatch_alert(&e);
                state.push_event(e);
            }
        }
    }

    let snapshot = state.probes.read().clone();
    let _ = storage::save_probes(&snapshot);
    snapshot
}

/// Shared Fail-Closed workspace launcher used by both the desktop UI and the authenticated
/// local API (`/api/v1/workspaces/launch`) invoked by Desktop Shortcuts.
pub(crate) async fn launch_workspace_internal(
    state: &Arc<AppState>,
    workspace_id: &str,
) -> Result<String, String> {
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
    if let Some(snap) = state
        .gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == line.id)
    {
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

    let fresh = !is_verifying
        && state
            .probes
            .read()
            .get(&line.id)
            .is_some_and(|p| {
                p.ok && (Utc::now() - p.sentinel_checked_at.unwrap_or(p.probed_at)).num_seconds() < 120
            });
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

    let latest_probe = state.probes.read().get(&line.id).cloned();
    state.cached_profile_footprints.write().remove(&ws.id);
    let (spawned_pid, msg) = launcher::launch_workspace(&ws, &line, latest_probe.as_ref())
        .map_err(|e| e.to_string())?;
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
            .then(|| ws.cdp_port.filter(|&p| p >= 1024).unwrap_or(9222));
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
    bypass_audits: Vec<ProcessBypassAudit>,
}

fn has_verifying_lines(state: &Arc<AppState>) -> bool {
    state
        .gateway
        .snapshots()
        .iter()
        .any(|s| s.listening && s.gate_state == LineGateState::Verifying)
}

fn begin_verifying_locked_lines(state: &Arc<AppState>, reason: &str) {
    let lines: Vec<FixedLineConfig> = state.config.read().lines.clone();
    for line in lines {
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
}

async fn probe_single_line_internal(
    state: &Arc<AppState>,
    line_id: &str,
) -> Result<ProbeReport, String> {
    let line = state
        .config
        .read()
        .lines
        .iter()
        .find(|l| l.id == line_id)
        .cloned()
        .ok_or_else(|| "未找到指定专线".to_owned())?;

    let (mut report, ev) = probe::probe_line_and_enforce(&line, &state.gateway, false).await;
    state.enrich_probe_report(&mut report).await;
    state.maybe_auto_lock_baseline(line_id, &report);
    state.record_probe_health(&report);
    {
        let mut probes = state.probes.write();
        probes.insert(line_id.to_owned(), report.clone());
        let _ = storage::save_probes(&probes);
    }
    if let Some(e) = ev {
        state.maybe_dispatch_alert(&e);
        state.push_event(e);
    }
    Ok(report)
}

/// Runs lightweight 30s sentinel checks across all enabled lines to shrink
/// IP drift detection latency from 5 minutes down to 30 seconds and keep freshness live.
async fn run_sentinel_checks(state: &Arc<AppState>) {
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

    let mut handles = Vec::new();
    let mut full_probe_ids = Vec::new();
    for (line, prev_ip, needs_full_probe, is_verifying) in candidates {
        if needs_full_probe {
            full_probe_ids.push(line.id);
            continue;
        }
        let st = Arc::clone(state);
        handles.push(tokio::spawn(async move {
            let prot = line.protection_mode;
            let outcome =
                probe::sentinel_check_line(&line, &st.gateway, prev_ip.as_deref()).await;
            (line.id, prot, is_verifying, outcome)
        }));
    }

    for line_id in full_probe_ids {
        let _ = probe_single_line_internal(state, &line_id).await;
    }

    let mut dirty_probes = false;
    let mut dirty_health = false;
    let mut recovered_ids = Vec::new();
    for h in handles {
        if let Ok((line_id, prot, was_verifying, outcome)) = h.await {
            if let Some(ev) = outcome.event {
                state.maybe_dispatch_alert(&ev);
                state.push_event(ev);
            }
            if !outcome.ok {
                let mut h_guard = state.health.write();
                health::record_sample(
                    &mut h_guard,
                    &line_id,
                    HealthSample {
                        ts: outcome.checked_at,
                        ok: false,
                        latency_ms: outcome.latency_ms,
                        exit_ip: None,
                        drifted: false,
                    },
                );
                dirty_health = true;
            } else {
                if outcome.drifted {
                    let mut h_guard = state.health.write();
                    health::record_sample(
                        &mut h_guard,
                        &line_id,
                        HealthSample {
                            ts: outcome.checked_at,
                            ok: true,
                            latency_ms: outcome.latency_ms,
                            exit_ip: outcome.exit_ip.clone(),
                            drifted: true,
                        },
                    );
                    dirty_health = true;
                }
                let need_region_escalation = was_verifying
                    && prot == ProtectionMode::RegionLock
                    && !outcome.lock_triggered
                    && outcome.country_code.is_none();
                let mut guard = state.probes.write();
                if let Some(existing) = guard.get_mut(&line_id) {
                    let was_failed = !existing.ok;
                    existing.sentinel_checked_at = Some(outcome.checked_at);
                    if existing.country_code.is_none() && outcome.country_code.is_some() {
                        existing.country_code = outcome.country_code;
                    }
                    if outcome.drifted {
                        if outcome.lock_triggered {
                            existing.lock_triggered = true;
                        }
                        existing.lock_message = outcome.lock_message;
                        if let Some(ip) = outcome.exit_ip {
                            existing.exit_ip = Some(ip);
                        }
                    } else {
                        if let Some(lat) = outcome.latency_ms {
                            existing.latency_ms = Some(lat);
                        }
                        if (was_failed && !outcome.lock_triggered) || need_region_escalation {
                            recovered_ids.push(line_id.clone());
                        }
                    }
                    dirty_probes = true;
                } else if need_region_escalation {
                    recovered_ids.push(line_id.clone());
                }
            }
        }
    }
    if dirty_health {
        let _ = health::save_health_store(&state.health.read());
    }
    if dirty_probes {
        let _ = storage::save_probes(&state.probes.read());
    }
    for line_id in recovered_ids {
        let _ = probe_single_line_internal(state, &line_id).await;
    }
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

    {
        let tracked = state.tracked_workspaces.read();
        for (ws_id, (pid, ws_name, line_id, line_name, launched_port, cdp_port, _)) in tracked.iter() {
            if is_pid_alive(*pid) {
                let current_line = cfg
                    .lines
                    .iter()
                    .find(|l| l.id == *line_id && l.enabled && !l.standby && l.local_port > 0);
                // If the bound line's port was reassigned or disabled after the workspace launched,
                // set expected_port = 0 and blacklist `launched_port` so cross-line traffic immediately alerts!
                let current_expected_port = current_line
                    .map(|l| l.local_port)
                    .filter(|&p| p == *launched_port)
                    .unwrap_or(0);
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
    let recent_conns = state.gateway.recent_connections(120);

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

    Ok(DashboardState {
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        config: cfg,
        snapshots: state.gateway.snapshots(),
        upstream_health: state.upstream_health.read().clone(),
        probes,
        site_probes: state.site_probes.read().clone(),
        health_summaries: health::summarize_all(&state.health.read(), Utc::now()),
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
        bypass_audits,
    })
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
    let (cfg, autostart_sync, upstream_changed) = {
        let mut guard = state.config.write();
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
        let mut upstream_changed = false;
        if let Some(u) = upstream {
            guard.upstream = u;
            let prev_effective = state.gateway.upstream();
            let (_, effective) = upstream::resolve_effective_upstream(&guard.upstream);
            if prev_effective != effective {
                state.gateway.set_upstream(effective);
                upstream_changed = true;
            }
        }
        if let Some(a) = alerts {
            guard.alerts = a;
        }

        let need_autostart_sync =
            guard.launch_at_login != prev_login || (guard.launch_at_login && guard.start_minimized != prev_min);
        let sync_tuple = if need_autostart_sync {
            Some((guard.launch_at_login, guard.start_minimized))
        } else {
            None
        };

        storage::save_config(&guard).map_err(|e| e.to_string())?;
        (guard.clone(), sync_tuple, upstream_changed)
    };

    // Hot-update Domain Guard master toggle without restarting listeners or dropping tunnels
    state.sync_domain_guard_to_gateway(&cfg);
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);

    if let Some((enabled, minimized)) = autostart_sync {
        autostart::apply_launch_at_login(enabled, minimized).map_err(|e| e.to_string())?;
    }

    if upstream_changed {
        begin_verifying_locked_lines(
            &state,
            "本地上游网关配置已更新，正在复核固定出口一致性…",
        );
        let bg = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            run_sentinel_checks(&bg).await;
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
    mut line: FixedLineConfig,
) -> Result<StudioConfig, String> {
    let tele_snapshot = state.telemetry.read().clone();
    let (
        cfg,
        saved_id,
        saved_standby,
        saved_manual_paused,
        saved_quota_reason,
        saved_limit_mb,
        saved_cycle_limit_gb,
        verify_before_open,
        spawn_edit_probe,
    ) = {
        let mut guard = state.config.write();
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
            if line.local_port == 0 {
                line.local_port = storage::next_free_port(&guard.lines);
            }
            if guard.lines.iter().any(|existing| {
                existing.id != line.id
                    && !existing.standby
                    && existing.local_port == line.local_port
            }) {
                return Err(format!("本地端口 :{} 已被其他专线占用", line.local_port));
            }
        }
        if line.chain_mode == ChainMode::JumpChain && line.jump.is_none() {
            return Err("三跳白名单模式必须填写跳板代理（Jump VPS）地址与端口".to_owned());
        }
        // Preserve existing `quota_paused` flag if UI roundtripped or check whether raised/cleared limits unpause it
        if !line.standby
            && let Some(prev) = guard.lines.iter().find(|l| l.id == line.id)
            && prev.quota_paused
        {
            line.quota_paused = true;
        }
        let active_quota_err = active_quota_pause_violation(&line, &tele_snapshot, Utc::now());
        if line.quota_paused && active_quota_err.is_none() {
            line.quota_paused = false;
        }
        let saved_quota_reason = if line.quota_paused {
            active_quota_err
        } else {
            None
        };
        let saved_id = line.id.clone();
        let saved_standby = line.standby;
        let saved_manual_paused = line.manual_paused;
        let saved_limit_mb = line.daily_traffic_limit_mb;
        let saved_cycle_limit_gb = line.billing_cycle_limit_gb;
        let is_locked = line.enabled
            && !line.standby
            && !line.manual_paused
            && !line.quota_paused
            && matches!(
                line.protection_mode,
                ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
            );
        let (is_brand_new, routing_changed) =
            if let Some(slot) = guard.lines.iter_mut().find(|l| l.id == line.id) {
                let changed = slot.exit != line.exit
                    || slot.jump != line.jump
                    || slot.chain_mode != line.chain_mode
                    || (!slot.enabled && line.enabled)
                    || (slot.standby && !line.standby);
                *slot = line;
                (false, changed)
            } else {
                guard.lines.push(line);
                (true, true)
            };
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        (
            guard.clone(),
            saved_id,
            saved_standby,
            saved_manual_paused,
            saved_quota_reason,
            saved_limit_mb,
            saved_cycle_limit_gb,
            is_locked && (is_brand_new || routing_changed),
            is_locked && !is_brand_new && routing_changed,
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

    // Hot-update Domain Guard before syncing listeners (never restarts unaffected lines)
    state.sync_domain_guard_to_gateway(&cfg);

    if saved_standby {
        state.gateway.resume_line(&saved_id);
    }

    let was_locked =
        !saved_standby && state.gateway.gate_state_of(&saved_id) == Some(LineGateState::PausedByLock);
    if !saved_standby && !was_locked && verify_before_open {
        state.gateway.begin_verifying_line(
            &saved_id,
            "专线配置已更新，正在实测核验固定出口…".to_owned(),
        );
    }

    state.refresh_app_router_cache(&cfg);
    state
        .gateway
        .sync_lines(state.line_specs())
        .await
        .map_err(|e| e.to_string())?;

    if !saved_standby && !was_locked {
        if saved_manual_paused {
            state.gateway.pause_line(
                &saved_id,
                LineGateState::PausedManual,
                "已手动暂停该专线转发".to_owned(),
            );
        } else if let Some(q_reason) = saved_quota_reason {
            state
                .gateway
                .pause_line(&saved_id, LineGateState::PausedManual, q_reason);
        } else if verify_before_open {
            state.gateway.begin_verifying_line(
                &saved_id,
                "专线配置已更新，正在实测核验固定出口…".to_owned(),
            );
            if spawn_edit_probe {
                let bg = Arc::clone(&state);
                let probe_id = saved_id.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = probe_single_line_internal(&bg, &probe_id).await;
                });
            }
        } else if state.gateway.gate_state_of(&saved_id) == Some(LineGateState::PausedManual) {
            state.gateway.resume_line(&saved_id);
        }
    }
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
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
    let target_jump = jump.or_else(|| existing.jump.clone());
    if target_chain == ChainMode::JumpChain && target_jump.is_none() {
        return Err("三跳白名单模式缺少跳板代理配置".to_owned());
    }

    // Step 1: Isolate-probe the candidate exit on an ephemeral port before touching live line
    let temp_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| e.to_string())?;
    let temp_port = temp_listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(temp_listener);

    let temp_gw = GatewayManager::new();
    let up_settings = state.config.read().upstream.clone();
    let (_, effective_up) = upstream::resolve_effective_upstream(&up_settings);
    temp_gw.set_upstream(effective_up);

    let mut temp_line = existing.clone();
    temp_line.local_port = temp_port;
    temp_line.chain_mode = target_chain;
    temp_line.jump = target_jump.clone();
    temp_line.exit = new_exit.clone();

    temp_gw
        .sync_lines(vec![LineSpec {
            id: temp_line.id.clone(),
            name: temp_line.name.clone(),
            local_port: temp_port,
            enabled: true,
            chain_mode: target_chain,
            jump: target_jump.clone(),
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
    if existing.protection_mode == ProtectionMode::ExactIpLock && !report.dual_source_match {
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

    // Step 2: Atomically commit new exit on the exact same line_id & local_port
    let cfg = {
        let mut guard = state.config.write();
        let target = guard
            .lines
            .iter_mut()
            .find(|l| l.id == line_id)
            .ok_or_else(|| "专线已被移除".to_owned())?;
        target.exit = new_exit;
        target.chain_mode = target_chain;
        target.jump = target_jump;
        target.manual_paused = false;
        if target.protection_mode != ProtectionMode::AlertOnly || target.locked_ip.is_some() {
            target.locked_ip = Some(new_ip.clone());
        }
        if report.country_code.is_some() {
            target.locked_country_code = report.country_code.clone();
        }
        if let Some(p) = provider_name.filter(|s| !s.trim().is_empty()) {
            target.provider_name = Some(p);
        }
        if let Some(exp) = expires_at.filter(|s| !s.trim().is_empty()) {
            target.expires_at = Some(exp);
        }
        if let Some(cost) = monthly_cost_usd {
            target.monthly_cost_usd = Some(cost);
        }
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };

    state
        .gateway
        .sync_lines(state.line_specs())
        .await
        .map_err(|e| e.to_string())?;
    state.gateway.resume_line(&line_id);
    state.record_probe_health(&report);
    {
        let mut probes = state.probes.write();
        probes.insert(line_id.clone(), report.clone());
        let _ = storage::save_probes(&probes);
    }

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
    let now_utc = Utc::now();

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
                if rep.ok && rep.dual_source_match && !rep.rotation_detected {
                    line.protection_mode = ProtectionMode::ExactIpLock;
                    line.locked_ip = rep.exit_ip.clone();
                    line.locked_country_code = rep.country_code.clone();
                    let age_secs = (now_utc - rep.sentinel_checked_at.unwrap_or(rep.probed_at))
                        .num_seconds();
                    freshly_verified = age_secs < 300;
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
        guard.lines.extend(parsed);
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        (count, verify_ids, seeded_probes, guard.clone())
    };

    if !seeded_probes.is_empty() {
        for (_, rep) in &seeded_probes {
            state.record_probe_health(rep);
        }
        let mut p_guard = state.probes.write();
        for (id, rep) in seeded_probes {
            p_guard.insert(id, rep);
        }
        let _ = storage::save_probes(&p_guard);
    }

    for id in &verify_ids {
        state.gateway.begin_verifying_line(
            id,
            "新导入专线正在执行首次出口核验…".to_owned(),
        );
    }
    state
        .gateway
        .sync_lines(state.line_specs())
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

#[tauri::command]
async fn delete_line(
    state: State<'_, Arc<AppState>>,
    line_id: String,
) -> Result<StudioConfig, String> {
    let cfg = {
        let mut guard = state.config.write();
        guard.lines.retain(|l| l.id != line_id);
        guard.pac_rules.retain(|r| r.line_id != line_id);
        guard.app_routes.retain(|r| r.line_id != line_id);
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    state.gateway.resume_line(&line_id);
    state.probes.write().remove(&line_id);
    let _ = storage::save_probes(&state.probes.read());
    state.site_probes.write().remove(&line_id);
    {
        let mut health_guard = state.health.write();
        if health_guard.remove(&line_id).is_some() {
            let _ = health::save_health_store(&health_guard);
        }
    }
    state.refresh_app_router_cache(&cfg);
    state
        .gateway
        .sync_lines(state.line_specs())
        .await
        .map_err(|e| e.to_string())?;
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
        .gateway
        .sync_lines(state.line_specs())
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
    let probes = state.probes.read().clone();
    let mut to_resume = Vec::new();
    let mut to_lock: Vec<(String, String)> = Vec::new();
    let mut to_verify: Vec<String> = Vec::new();
    let mut guard = state.config.write();
    let mut updated = 0usize;
    for line in guard.lines.iter_mut().filter(|l| l.enabled && !l.standby) {
        line.protection_mode = protection_mode;
        let last_p = probes.get(&line.id);
        if let Some(p) = last_p
            && p.ok
            && !p.rotation_detected
            && !p.lock_triggered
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
            let fresh = last_p.is_some_and(|p| {
                p.ok && (Utc::now() - p.sentinel_checked_at.unwrap_or(p.probed_at)).num_seconds() < 300
            });
            if !fresh {
                to_verify.push(line.id.clone());
            }
        }
        updated += 1;
    }
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    let cfg = guard.clone();
    drop(guard);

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
            state.gateway.resume_line(id);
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
    if state.gateway.has_active_domain_guard(&line.id) {
        for r in &mut results {
            if r.status == "unreachable"
                && state
                    .gateway
                    .domain_guard_blocks(&line.id, &local_api::normalize_domain(&r.url))
            {
                r.status = "blocked".to_owned();
                r.http_status = Some(403);
                r.detail = "HTTP 403 · 本机专线域名防火墙已拦截".to_owned();
            }
        }
    }
    state
        .site_probes
        .write()
        .insert(line_id, results.clone());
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
    let up_settings = state.config.read().upstream.clone();
    let (_, effective_up) = upstream::resolve_effective_upstream(&up_settings);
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

#[tauri::command]
fn batch_upsert_pac_rules(
    state: State<'_, Arc<AppState>>,
    domains: Vec<String>,
    line_id: String,
    note: Option<String>,
) -> Result<(usize, StudioConfig), String> {
    let cleaned: Vec<String> = domains
        .into_iter()
        .map(|d| local_api::normalize_domain(&d))
        .filter(|d| !d.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Err("请至少提供一个有效域名".to_owned());
    }
    let mut guard = state.config.write();
    let mut count = 0usize;
    let note_str = note.unwrap_or_default();
    for domain in cleaned {
        count += 1;
        if let Some(existing) = guard
            .pac_rules
            .iter_mut()
            .find(|r| r.domain.eq_ignore_ascii_case(&domain))
        {
            existing.line_id = line_id.clone();
            existing.enabled = true;
            if !note_str.is_empty() {
                existing.note = note_str.clone();
            }
        } else {
            guard.pac_rules.push(PacRule {
                id: format!("pac_{}", &Uuid::new_v4().simple().to_string()[..8]),
                domain,
                line_id: line_id.clone(),
                enabled: true,
                note: note_str.clone(),
            });
        }
    }
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    let next_cfg = guard.clone();
    drop(guard);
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
    let last_probe = state.probes.read().get(&line_id).cloned();
    let (cfg, should_resume, drift_lock_reason, should_verify) = {
        let mut guard = state.config.write();
        let line = guard
            .lines
            .iter_mut()
            .find(|l| l.id == line_id)
            .ok_or_else(|| "未找到指定专线".to_owned())?;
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
        let fresh = last_probe.as_ref().is_some_and(|p| {
            p.ok && (Utc::now() - p.sentinel_checked_at.unwrap_or(p.probed_at)).num_seconds() < 300
        });
        let verify = line.enabled
            && !line.standby
            && !line.manual_paused
            && !line.quota_paused
            && protection_mode != ProtectionMode::AlertOnly
            && lock_reason.is_none()
            && !fresh;
        storage::save_config(&guard).map_err(|e| e.to_string())?;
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
        state.gateway.resume_line(&line_id);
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
    let up_settings = state.config.read().upstream.clone();
    let (_, effective_up) = upstream::resolve_effective_upstream(&up_settings);
    temp_gw.set_upstream(effective_up);

    let mut temp_line = line.clone();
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

    if !report.ok || report.exit_ip.is_none() || !report.dual_source_match || report.rotation_detected
    {
        state.gateway.pause_line(
            &line_id,
            LineGateState::PausedByLock,
            "复测多源不一致或检出轮换伪装，保持熔断保护".to_owned(),
        );
        return Err("重新实测未通过多源一致防轮换核验，已保持熔断保护（正式端口未放行任何流量）".to_owned());
    }

    let new_ip = report.exit_ip.clone().unwrap();
    {
        let mut guard = state.config.write();
        if let Some(target) = guard.lines.iter_mut().find(|l| l.id == line_id) {
            target.locked_ip = Some(new_ip.clone());
            target.manual_paused = false;
            if report.country_code.is_some() {
                target.locked_country_code = report.country_code.clone();
            }
        }
        if let Err(err) = storage::save_config(&guard) {
            state.gateway.pause_line(
                &line_id,
                LineGateState::PausedByLock,
                format!("保存新基准失败，保持熔断: {err}"),
            );
            return Err(format!("保存新基准失败: {err}"));
        }
    }

    // Lift live Kill-Switch ONLY after isolated dual-source verification and disk commit succeeded
    state.gateway.resume_line(&line_id);
    state.record_probe_health(&report);
    state.probes.write().insert(line_id.clone(), report.clone());
    let _ = storage::save_probes(&state.probes.read());
    state.push_event(GuardEvent {
        id: Uuid::new_v4().to_string(),
        ts: Utc::now(),
        line_id: Some(line_id),
        line_name: line.name,
        kind: "resumed".to_owned(),
        severity: "ok".to_owned(),
        message: format!("已在隔离端口核验通过新固定出口 {} 并恢复正式通道放行", new_ip),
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
    if state.gateway.gate_state_of(&line_id) == Some(LineGateState::PausedByLock) {
        return Err(
            "该专线已触发防漂移熔断保护，请先点击「复测并确认更换出口」解除锁定，不可直接手动切换"
                .to_owned(),
        );
    }
    let last_probe = state.probes.read().get(&line_id).cloned();
    let tele_snapshot = state.telemetry.read().clone();
    let needs_resume_verify = {
        let mut guard = state.config.write();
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
                .pause_line(&line_id, LineGateState::PausedByLock, reason);
            return Err(
                "该专线处于未解除的防漂移锁定状态，请先点击「复测并确认更换出口」后再恢复"
                    .to_owned(),
            );
        }
        if !paused && line.quota_paused {
            if let Some(quota_err) = active_quota_pause_violation(line, &tele_snapshot, Utc::now()) {
                return Err(quota_err);
            }
            line.quota_paused = false;
        }
        line.manual_paused = paused;
        let is_locked = line.enabled
            && matches!(
                line.protection_mode,
                ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
            );
        let probe_fresh = last_probe.as_ref().is_some_and(|p| {
            p.ok && (Utc::now() - p.sentinel_checked_at.unwrap_or(p.probed_at)).num_seconds() < 300
        });
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        !paused && is_locked && !probe_fresh
    };
    if paused {
        state.gateway.pause_line(
            &line_id,
            LineGateState::PausedManual,
            "已手动暂停该专线转发".to_owned(),
        );
    } else if needs_resume_verify {
        state.gateway.begin_verifying_line(
            &line_id,
            "恢复转发前正在复核固定出口一致性…".to_owned(),
        );
        let bg = Arc::clone(&state);
        let verify_id = line_id.clone();
        tauri::async_runtime::spawn(async move {
            let _ = probe_single_line_internal(&bg, &verify_id).await;
        });
    } else {
        state.gateway.resume_line(&line_id);
    }
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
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
        if let Some(slot) = guard.workspaces.iter_mut().find(|w| w.id == ws.id) {
            *slot = ws;
        } else {
            guard.workspaces.push(ws);
        }
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    Ok(cfg)
}

#[tauri::command]
fn delete_workspace(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
) -> Result<StudioConfig, String> {
    let cfg = {
        let mut guard = state.config.write();
        guard.workspaces.retain(|w| w.id != workspace_id);
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    state.cached_profile_footprints.write().remove(&workspace_id);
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
fn clear_workspace_cache(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
) -> Result<u64, String> {
    let freed = launcher::clear_workspace_cache(&workspace_id).map_err(|e| e.to_string())?;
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
    if let Some(existing) = guard
        .pac_rules
        .iter_mut()
        .find(|r| r.domain.eq_ignore_ascii_case(&clean))
    {
        existing.line_id = line_id;
        existing.enabled = true;
        if let Some(n) = note {
            existing.note = n;
        }
    } else {
        guard.pac_rules.push(PacRule {
            id: format!("pac_{}", &Uuid::new_v4().simple().to_string()[..8]),
            domain: clean,
            line_id,
            enabled: true,
            note: note.unwrap_or_default(),
        });
    }
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    let next_cfg = guard.clone();
    drop(guard);
    maybe_auto_push_sync_dir(&state);
    Ok(next_cfg)
}

#[tauri::command]
fn batch_delete_pac_rules(
    state: State<'_, Arc<AppState>>,
    domains: Vec<String>,
) -> Result<(usize, StudioConfig), String> {
    let targets: std::collections::HashSet<String> = domains
        .into_iter()
        .map(|d| local_api::normalize_domain(&d))
        .filter(|d| !d.is_empty())
        .collect();
    if targets.is_empty() {
        return Ok((0, state.config.read().clone()));
    }
    let mut guard = state.config.write();
    let before = guard.pac_rules.len();
    guard
        .pac_rules
        .retain(|r| !targets.contains(&local_api::normalize_domain(&r.domain)));
    let removed = before.saturating_sub(guard.pac_rules.len());
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    let next_cfg = guard.clone();
    drop(guard);
    if removed > 0 {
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
    guard.pac_rules.retain(|r| r.id != rule_id);
    storage::save_config(&guard).map_err(|e| e.to_string())?;
    let next_cfg = guard.clone();
    drop(guard);
    maybe_auto_push_sync_dir(&state);
    Ok(next_cfg)
}

#[tauri::command]
fn get_pac_script(state: State<'_, Arc<AppState>>) -> String {
    local_api::render_pac_script(&state.config.read())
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

#[tauri::command]
async fn import_backup_bundle(
    state: State<'_, Arc<AppState>>,
    bundle_json: String,
    passphrase: String,
) -> Result<StudioConfig, String> {
    let mut restored =
        backup::import_encrypted_backup(&bundle_json, &passphrase).map_err(|e| e.to_string())?;
    if restored.api_token.trim().is_empty() {
        restored.api_token = format!("ast_{}", Uuid::new_v4().simple());
    }
    let valid_ids: std::collections::HashSet<String> =
        restored.lines.iter().map(|l| l.id.clone()).collect();
    {
        let mut probes = state.probes.write();
        probes.retain(|id, _| valid_ids.contains(id));
        let _ = storage::save_probes(&probes);
    }
    state
        .site_probes
        .write()
        .retain(|id, _| valid_ids.contains(id));
    {
        let mut guard = state.config.write();
        *guard = restored.clone();
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        let (_, effective) = upstream::resolve_effective_upstream(&guard.upstream);
        state.gateway.set_upstream(effective);
    }
    state.sync_domain_guard_to_gateway(&restored);

    // Reset runtime pause table and pre-seed restored PausedByLock / PausedManual / Verifying states
    // BEFORE and AFTER `sync_lines` so restored lines never leak unverified traffic on a new machine.
    let probes_snapshot = state.probes.read().clone();
    state.gateway.clear_persisted_pauses();
    let mut needs_verify_probe = false;
    for line in &restored.lines {
        if line.standby {
            continue;
        }
        if let Some((gate_state, reason)) =
            should_restore_lock_pause(line, probes_snapshot.get(&line.id))
        {
            state.gateway.pause_line(&line.id, gate_state, reason);
        } else if line.enabled
            && matches!(
                line.protection_mode,
                ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
            )
        {
            state.gateway.begin_verifying_line(
                &line.id,
                "导入备份后正在实测复核固定出口一致性…".to_owned(),
            );
            needs_verify_probe = true;
        }
    }

    state.refresh_app_router_cache(&restored);
    state
        .gateway
        .sync_lines(state.line_specs())
        .await
        .map_err(|e| e.to_string())?;

    for line in &restored.lines {
        if line.standby {
            state.gateway.resume_line(&line.id);
            continue;
        }
        match should_restore_lock_pause(line, probes_snapshot.get(&line.id)) {
            Some((gate_state, reason)) => {
                state.gateway.pause_line(&line.id, gate_state, reason);
            }
            None if line.enabled
                && matches!(
                    line.protection_mode,
                    ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
                ) =>
            {
                state.gateway.begin_verifying_line(
                    &line.id,
                    "导入备份后正在实测复核固定出口一致性…".to_owned(),
                );
            }
            None => {
                state.gateway.resume_line(&line.id);
            }
        }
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
    state.gateway.clear_closed_connections();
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
fn export_workspace_bundle(
    state: State<'_, Arc<AppState>>,
    workspace_id: String,
    passphrase: String,
) -> Result<String, String> {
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
    backup::export_encrypted_workspace_bundle(&ws, line_name, &profile_dir, &passphrase)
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

    let (ws, file_count) = backup::import_encrypted_workspace_bundle(
        &bundle_json,
        &passphrase,
        &profiles_root,
        &resolved_line_id,
    )
    .map_err(|e| e.to_string())?;

    let next_cfg = {
        let mut guard = state.config.write();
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
            guard.bypass_domains.push(clean);
            storage::save_config(&guard).map_err(|e| e.to_string())?;
            added = true;
        }
        (guard.clone(), added)
    };
    if changed {
        maybe_auto_push_sync_dir(&state);
    }
    Ok(next_cfg)
}

#[tauri::command]
fn remove_bypass_domain(
    state: State<'_, Arc<AppState>>,
    domain: String,
) -> Result<StudioConfig, String> {
    let clean = local_api::normalize_domain(&domain);
    let next_cfg = {
        let mut guard = state.config.write();
        guard
            .bypass_domains
            .retain(|d| !d.eq_ignore_ascii_case(&clean));
        storage::save_config(&guard).map_err(|e| e.to_string())?;
        guard.clone()
    };
    maybe_auto_push_sync_dir(&state);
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
    let mut pause_targets: Vec<(String, String)> = Vec::new();
    let mut rollover_unpause_ids: Vec<String> = Vec::new();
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
                        if line.pause_on_traffic_limit {
                            pause_targets.push((line.id.clone(), msg.clone()));
                        }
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
                        if line.pause_on_cycle_limit {
                            pause_targets.push((line.id.clone(), msg.clone()));
                        }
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

        // Check if any quota-paused line rolled over into a fresh UTC day / billing cycle (< 100% of both active pause limits)
        for line in &lines {
            if line.quota_paused
                && !pause_targets.iter().any(|(pid, _)| pid == &line.id)
                && active_quota_pause_violation(line, &tele, now_utc).is_none()
            {
                rollover_unpause_ids.push(line.id.clone());
            }
        }

        if dirty {
            telemetry::save_telemetry_store(&tele);
        }
    }

    if !rollover_unpause_ids.is_empty() {
        let mut resume_gateway_ids = Vec::new();
        {
            let mut cfg_guard = state.config.write();
            let mut cfg_dirty = false;
            for line_id in &rollover_unpause_ids {
                if let Some(line) = cfg_guard.lines.iter_mut().find(|l| &l.id == line_id)
                    && line.quota_paused
                {
                    line.quota_paused = false;
                    cfg_dirty = true;
                    if !line.manual_paused && !line.standby && line.enabled {
                        resume_gateway_ids.push(line.id.clone());
                    }
                }
            }
            if cfg_dirty {
                let _ = storage::save_config(&cfg_guard);
            }
        }
        for line_id in resume_gateway_ids {
            if state.gateway.gate_state_of(&line_id) == Some(LineGateState::PausedManual) {
                state.gateway.resume_line(&line_id);
            }
        }
    }

    if !pause_targets.is_empty() {
        let mut cfg_guard = state.config.write();
        let mut cfg_dirty = false;
        for (line_id, _) in &pause_targets {
            if let Some(line) = cfg_guard.lines.iter_mut().find(|l| &l.id == line_id)
                && !line.quota_paused
            {
                line.quota_paused = true;
                cfg_dirty = true;
            }
        }
        if cfg_dirty {
            let _ = storage::save_config(&cfg_guard);
        }
    }
    for (line_id, reason) in pause_targets {
        if state.gateway.gate_state_of(&line_id) != Some(LineGateState::PausedByLock) {
            state
                .gateway
                .pause_line(&line_id, LineGateState::PausedManual, reason);
        }
    }
    for ev in events_to_fire {
        state.maybe_dispatch_alert(&ev);
        state.push_event(ev);
    }
}

fn maybe_send_daily_digest(state: &Arc<AppState>) {
    let cfg = state.config.read().clone();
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
    let today_utc = Utc::now().format("%Y-%m-%d").to_string();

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

    let (total_today_mb, top_line) = {
        let tele = state.telemetry.read();
        let mut total_bytes: u64 = 0;
        let mut top: Option<(String, u64)> = None;
        for (lid, d) in &tele.daily_traffic_by_line {
            if d.day != today_utc {
                continue;
            }
            total_bytes = total_bytes.saturating_add(d.accumulated_bytes);
            if top.as_ref().is_none_or(|(_, b)| d.accumulated_bytes > *b)
                && let Some(line) = cfg.lines.iter().find(|l| l.id == *lid)
            {
                top = Some((line.name.clone(), d.accumulated_bytes));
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
    let standby_lines = cfg.lines.iter().filter(|l| l.standby).count();
    let now_utc = Utc::now();
    let expiring: Vec<String> = cfg
        .lines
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
    let alerts_cfg = cfg.alerts;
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

pub(crate) fn panic_pause_all_lines_inner(state: &Arc<AppState>) -> StudioConfig {
    let (cfg, targets) = {
        let mut guard = state.config.write();
        let mut targets = Vec::new();
        for line in &mut guard.lines {
            if line.enabled && !line.standby {
                line.manual_paused = true;
                targets.push(line.id.clone());
            }
        }
        let _ = storage::save_config(&guard);
        (guard.clone(), targets)
    };
    for id in targets {
        if state.gateway.gate_state_of(&id) != Some(LineGateState::PausedByLock) {
            state.gateway.pause_line(
                &id,
                LineGateState::PausedManual,
                "已通过紧急全部暂停开关停止转发".to_owned(),
            );
        }
    }
    tray::refresh_tray_if_changed(state);
    cfg
}

pub(crate) async fn resume_manual_paused_lines_inner(state: &Arc<AppState>) -> StudioConfig {
    let tele_snapshot = state.telemetry.read().clone();
    let now_utc = Utc::now();
    let (cfg, to_resume, to_verify, keep_quota_paused) = {
        let mut guard = state.config.write();
        let mut to_resume = Vec::new();
        let mut to_verify = Vec::new();
        let mut keep_quota_paused: Vec<(String, String)> = Vec::new();
        for line in &mut guard.lines {
            if line.enabled && !line.standby && line.manual_paused {
                if state.gateway.gate_state_of(&line.id) == Some(LineGateState::PausedByLock) {
                    // Never clear a Fail-Closed drift lock via manual resume!
                    continue;
                }
                if line.quota_paused {
                    if let Some(q_err) =
                        active_quota_pause_violation(line, &tele_snapshot, now_utc)
                    {
                        line.manual_paused = false;
                        keep_quota_paused.push((line.id.clone(), q_err));
                        continue;
                    }
                    line.quota_paused = false;
                }
                line.manual_paused = false;
                if matches!(
                    line.protection_mode,
                    ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
                ) {
                    to_verify.push(line.id.clone());
                } else {
                    to_resume.push(line.id.clone());
                }
            }
        }
        let _ = storage::save_config(&guard);
        (guard.clone(), to_resume, to_verify, keep_quota_paused)
    };
    for (id, reason) in keep_quota_paused {
        if state.gateway.gate_state_of(&id) != Some(LineGateState::PausedByLock) {
            state
                .gateway
                .pause_line(&id, LineGateState::PausedManual, reason);
        }
    }
    for id in to_resume {
        state.gateway.resume_line(&id);
    }
    for id in &to_verify {
        state.gateway.begin_verifying_line(
            id,
            "恢复转发前正在复核固定出口一致性…".to_owned(),
        );
    }
    if !to_verify.is_empty() {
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
    if target_line.protection_mode == ProtectionMode::ExactIpLock && !report.dual_source_match {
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
    if target_line_id == standby_line_id {
        return Err("目标专线与热备 IP 不能为同一条".to_owned());
    }
    let (target_line, standby_line, upstream_settings) = {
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
        (target, standby, cfg.upstream.clone())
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
    let (_, effective_up) = upstream::resolve_effective_upstream(&upstream_settings);
    temp_gw.set_upstream(effective_up);
    let mut probe_line_cfg = standby_line.clone();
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

    // 2. Atomically promote standby exit onto target line while preserving target id & local_port
    let cfg = {
        let mut guard = state.config.write();
        let Some(slot) = guard.lines.iter_mut().find(|l| l.id == target_line.id) else {
            return Err("目标专线已不存在".to_owned());
        };
        let old_slot = slot.clone();
        slot.exit = standby_line.exit.clone();
        slot.jump = standby_line.jump.clone();
        slot.chain_mode = standby_line.chain_mode;
        slot.manual_paused = false;
        slot.enabled = true;
        if (slot.protection_mode != ProtectionMode::AlertOnly || slot.locked_ip.is_some())
            && let Some(ip) = report.exit_ip.clone()
        {
            slot.locked_ip = Some(ip);
        }
        if report.country_code.is_some() {
            slot.locked_country_code = report.country_code.clone();
        }
        if standby_line.provider_name.is_some() {
            slot.provider_name = standby_line.provider_name.clone();
        }
        if standby_line.expires_at.is_some() {
            slot.expires_at = standby_line.expires_at.clone();
        }
        if standby_line.monthly_cost_usd.is_some() {
            slot.monthly_cost_usd = standby_line.monthly_cost_usd;
        }

        // Remove consumed standby entry
        let backup_lines = guard.lines.clone();
        guard.lines.retain(|l| l.id != standby_line.id);

        if let Err(err) = storage::save_config(&guard) {
            // Rollback in memory & keep Fail-Closed lock on disk write failure
            guard.lines = backup_lines;
            if let Some(s) = guard.lines.iter_mut().find(|l| l.id == target_line.id) {
                *s = old_slot;
            }
            state.gateway.pause_line(
                &target_line.id,
                LineGateState::PausedByLock,
                format!("热备顶替写盘失败，保持熔断保护：{err}"),
            );
            return Err(format!("写入配置失败：{err}"));
        }
        guard.clone()
    };

    state.gateway.resume_line(&standby_line.id);
    state.record_probe_health(&report);
    {
        let mut probes_guard = state.probes.write();
        probes_guard.remove(&standby_line.id);
        probes_guard.insert(target_line.id.clone(), report.clone());
        let _ = storage::save_probes(&probes_guard);
    }
    state.site_probes.write().remove(&standby_line.id);
    {
        let mut health_guard = state.health.write();
        if health_guard.remove(&standby_line.id).is_some() {
            let _ = health::save_health_store(&health_guard);
        }
    }

    state.sync_domain_guard_to_gateway(&cfg);
    state.refresh_app_router_cache(&cfg);
    state
        .gateway
        .sync_lines(state.line_specs())
        .await
        .map_err(|e| e.to_string())?;
    if !cfg
        .lines
        .iter()
        .find(|l| l.id == target_line.id)
        .is_some_and(|l| l.quota_paused)
    {
        state.gateway.resume_line(&target_line.id);
    }
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);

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

async fn apply_pulled_sync_config(
    state: &Arc<AppState>,
    merged_cfg: StudioConfig,
    needs_verify: &[String],
) -> Result<bool, String> {
    let valid_ids: std::collections::HashSet<String> =
        merged_cfg.lines.iter().map(|l| l.id.clone()).collect();
    let old_ids: Vec<String> = state
        .config
        .read()
        .lines
        .iter()
        .map(|l| l.id.clone())
        .collect();
    for old_id in old_ids {
        if !valid_ids.contains(&old_id) {
            state.gateway.resume_line(&old_id);
        }
    }

    {
        let mut probes = state.probes.write();
        let before = probes.len();
        probes.retain(|id, _| valid_ids.contains(id));
        if probes.len() != before {
            let _ = storage::save_probes(&probes);
        }
    }
    state
        .site_probes
        .write()
        .retain(|id, _| valid_ids.contains(id));

    let verify_set: std::collections::HashSet<&str> =
        needs_verify.iter().map(String::as_str).collect();
    let probes_snapshot = state.probes.read().clone();

    // Pre-seed pause / verifying gates BEFORE saving & opening listeners so newly synced ports never leak
    for line in &merged_cfg.lines {
        if line.standby {
            state.gateway.resume_line(&line.id);
            continue;
        }
        if let Some((gate_state, reason)) =
            should_restore_lock_pause(line, probes_snapshot.get(&line.id))
        {
            state.gateway.pause_line(&line.id, gate_state, reason);
        } else if line.enabled
            && matches!(
                line.protection_mode,
                ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
            )
            && (verify_set.contains(line.id.as_str())
                || probes_snapshot.get(&line.id).is_none_or(|p| !p.ok))
        {
            state.gateway.begin_verifying_line(
                &line.id,
                "跨机同步拉取完成，正在实测核验固定出口…".to_owned(),
            );
        }
    }

    {
        let mut guard = state.config.write();
        *guard = merged_cfg.clone();
        storage::save_config(&guard).map_err(|e| e.to_string())?;
    }

    state.sync_domain_guard_to_gateway(&merged_cfg);
    state.refresh_app_router_cache(&merged_cfg);
    state
        .gateway
        .sync_lines(state.line_specs())
        .await
        .map_err(|e| e.to_string())?;

    // Reconcile gates AFTER `sync_lines` so already-running listeners also reflect paused/resumed/verifying transitions
    let mut any_verifying = false;
    for line in &merged_cfg.lines {
        if line.standby {
            state.gateway.resume_line(&line.id);
            continue;
        }
        if let Some((gate_state, reason)) =
            should_restore_lock_pause(line, probes_snapshot.get(&line.id))
        {
            state.gateway.pause_line(&line.id, gate_state, reason);
        } else if line.enabled
            && matches!(
                line.protection_mode,
                ProtectionMode::ExactIpLock | ProtectionMode::RegionLock
            )
            && (verify_set.contains(line.id.as_str())
                || state.gateway.gate_state_of(&line.id) == Some(LineGateState::Verifying)
                || probes_snapshot.get(&line.id).is_none_or(|p| !p.ok))
        {
            state.gateway.begin_verifying_line(
                &line.id,
                "跨机同步拉取完成，正在实测核验固定出口…".to_owned(),
            );
            any_verifying = true;
        } else if state.gateway.gate_state_of(&line.id) != Some(LineGateState::PausedByLock)
            || line.protection_mode == ProtectionMode::AlertOnly
            || verify_set.contains(line.id.as_str())
        {
            state.gateway.resume_line(&line.id);
        }
    }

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

    let should_spawn_verify = apply_pulled_sync_config(&state, merged_cfg.clone(), &needs_verify).await?;

    if should_spawn_verify {
        let bg = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            run_sentinel_checks(&bg).await;
        });
    }

    Ok((merged_cfg, res))
}

#[tauri::command]
async fn reassign_pool_ports(
    state: State<'_, Arc<AppState>>,
    start_port: u16,
) -> Result<StudioConfig, String> {
    if !(1024..=60000).contains(&start_port) {
        return Err("起始端口需在 1024 ~ 60000 之间（建议 18101 或 20001）".to_owned());
    }
    let raw_api_port = state.config.read().local_api_port;
    let api_port = if raw_api_port == 0 { 18199 } else { raw_api_port };
    let next_cfg = {
        let mut guard = state.config.write();
        let mut cur = start_port;
        for line in &mut guard.lines {
            if line.standby {
                line.local_port = 0;
                continue;
            }
            if cur == api_port {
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
        .gateway
        .sync_lines(state.line_specs())
        .await
        .map_err(|e| e.to_string())?;
    tray::refresh_tray_if_changed(&state);
    maybe_auto_push_sync_dir(&state);
    Ok(next_cfg)
}

#[tauri::command]
async fn diagnose_line_connectivity(
    state: State<'_, Arc<AppState>>,
    line_id: String,
) -> Result<probe::LineDiagnosisReport, String> {
    let (line, upstream_cfg) = {
        let cfg = state.config.read();
        let line = cfg
            .lines
            .iter()
            .find(|l| l.id == line_id)
            .cloned()
            .ok_or_else(|| "未找到该固定专线".to_owned())?;
        (line, cfg.upstream.clone())
    };
    let (_, upstream_pair) = upstream::resolve_effective_upstream(&upstream_cfg);
    let upstream_reachable = state
        .upstream_health
        .read()
        .as_ref()
        .is_some_and(|h| h.reachable);
    Ok(probe::diagnose_line_connectivity(&line, upstream_pair, upstream_reachable).await)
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

    let (cfg, probes) = {
        let c = state.config.read().clone();
        let p = state.probes.read().clone();
        (c, p)
    };

    let bypassed_by = local_api::find_matching_bypass_domain(&cfg, &host);
    let underlying_pac_rule = cfg
        .pac_rules
        .iter()
        .find(|r| r.enabled && local_api::domain_matches(&host, &r.domain))
        .cloned();
    // PAC emits bypass `DIRECT` rules ahead of proxy rules, so an active bypass overrides PAC binding.
    let matched_rule = if bypassed_by.is_some() {
        None
    } else {
        underlying_pac_rule.clone()
    };

    let chosen_line = line_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|id| {
            cfg.lines
                .iter()
                .find(|l| l.id == id && !l.standby && l.local_port > 0)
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
        .recent_connections(160)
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

        let ephem = GatewayManager::new();
        ephem.set_upstream(state.gateway.upstream());
        ephem
            .sync_lines(vec![LineSpec {
                id: format!("verify_witness_{}", line.id),
                name: line.name.clone(),
                local_port: witness_port,
                enabled: true,
                chain_mode: line.chain_mode,
                jump: line.jump.clone(),
                exit: line.exit.clone(),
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
    if observed_exit_ip.is_some()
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
                observed_exit_ip.as_deref().unwrap_or("—")
            )
        };
        state.gateway.pause_line(
            &line.id,
            LineGateState::PausedByLock,
            mismatch_desc.clone(),
        );
        gate_state = "pausedByLock".to_owned();
        {
            let mut p_guard = state.probes.write();
            if let Some(rep) = p_guard.get_mut(&line.id) {
                rep.lock_triggered = true;
                rep.lock_message = Some(mismatch_desc.clone());
                if !witness_consistent {
                    rep.rotation_detected = true;
                }
                if let Some(obs) = &observed_exit_ip {
                    rep.exit_ip = Some(obs.clone());
                }
                let _ = storage::save_probes(&p_guard);
            }
        }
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
    let verdict = if let Some(ref bd) = bypassed_by {
        if underlying_pac_rule.is_some() {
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
    } else {
        match (&observed_exit_ip, matches_expected_exit, pac_matched) {
            (Some(obs), true, true) => format!(
                "✅ 核验通过：日常浏览器 PAC 已绑定「{}」，实测经由 :{} 走出固定 IP {}（目标站 {}）！",
                host,
                line.local_port,
                obs,
                target_http_status
                    .map(|c| format!("HTTP {c}"))
                    .unwrap_or_else(|| "连接超时".to_owned())
            ),
            (Some(obs), true, false) => format!(
                "⚠️ 专线实测正常（经 :{} 走出固定 IP {}），但「{}」尚未勾选进日常浏览器分流名单！建议点右侧一键绑定，或通过隔离浏览器访问。",
                line.local_port, obs, host
            ),
            (Some(obs), false, _) => {
                if !witness_consistent {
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
            (None, _, _) => format!(
                "❌ 专线「{} (:{})」当前未能连出公网，请使用「一键排障」检查前置通道或代理账密。",
                line.name, line.local_port
            ),
        }
    };

    Ok(RouteVerifyResult {
        target_host: host,
        pac_matched,
        matched_rule_domain: matched_rule.map(|r| r.domain),
        bypassed: bypassed_by.is_some(),
        matched_bypass_domain: bypassed_by,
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
    if !state.config.read().telemetry_enabled {
        return;
    }
    let today_utc = Utc::now().format("%Y-%m-%d").to_string();
    let backoff = {
        let store = state.telemetry.read();
        if !telemetry::needs_heartbeat_flush(&store, &today_utc) {
            return;
        }
        telemetry::heartbeat_retry_backoff(&store)
    };
    if state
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
        return;
    }
    *state.last_telemetry_attempt.write() = Some(Instant::now());

    tokio::spawn(async move {
        let (cfg, probes, snapshot_store, upstream_fallbacks) = {
            let c = state.config.read().clone();
            let p = state.probes.read().clone();
            let s = state.telemetry.read().clone();
            let fallbacks = alerts::collect_upstream_fallbacks(&state.gateway.upstream());
            (c, p, s, fallbacks)
        };
        if cfg.telemetry_enabled {
            let payload = telemetry::build_l2_payload(&cfg, &probes, &snapshot_store);
            let sent_clicks = payload.partner_clicks.clone();
            if telemetry::send_l2_heartbeat(&payload, &upstream_fallbacks).await {
                let mut store = state.telemetry.write();
                store.last_heartbeat_date = Some(today_utc);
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
    let cfg = storage::load_config();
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

    let cfg = storage::load_config();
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

        let escaped = message.replace('\'', "''");
        let ps = format!(
            "$ws = New-Object -ComObject WScript.Shell; \
             $ws.Popup('{escaped}', 0, 'AnchorIP Studio · 防漂移启动拦截', 48) | Out-Null"
        );
        let _ = std::process::Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .status();
    }
    #[cfg(not(windows))]
    {
        eprintln!("[AnchorIP Studio] {message}");
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = Arc::new(AppState::new());
    let start_hidden_flag = std::env::args().any(|a| a == "--minimized");

    let close_state = Arc::clone(&app_state);
    let tray_state = Arc::clone(&app_state);

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(Arc::clone(&app_state))
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event
                && !close_state.quitting.load(Ordering::Acquire)
                && close_state.config.read().minimize_to_tray
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(move |app| {
            *app_state.app_handle.write() = Some(app.handle().clone());
            let hide_on_boot = start_hidden_flag || app_state.config.read().start_minimized;
            if hide_on_boot
                && let Some(w) = app.get_webview_window("main")
            {
                let _ = w.hide();
            }

            // Ensure OS autostart entry matches default/saved `launch_at_login = true` on official builds
            // without touching developer PC registry during `cargo test` or `tauri dev`.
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

                if !synced_ports_via_pull
                    && let Err(err) = startup_state
                        .gateway
                        .sync_lines(startup_state.line_specs())
                        .await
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
                }
                tray::refresh_tray_if_changed(&startup_state);

                // Initial upstream, expiry, silent catalog hot-reload & baseline verification on startup
                {
                    let cat_bg = Arc::clone(&startup_state);
                    tokio::spawn(async move {
                        let _ = refresh_provider_catalog_inner(&cat_bg, false).await;
                    });
                }
                let _ = run_upstream_check(&startup_state, false).await;
                // Send first-boot install heartbeat right after local upstream detection (no waiting for slow probes)
                maybe_spawn_telemetry_heartbeat(Arc::clone(&startup_state));
                check_expiring_lines(&startup_state);
                if startup_state.config.read().guard_enabled || has_verifying_lines(&startup_state)
                {
                    let _ = probe_all_enabled_lines(&startup_state).await;
                }
                maybe_spawn_telemetry_heartbeat(Arc::clone(&startup_state));

                // Background continuous guard loop with 5s wake-jump detection & 30s lightweight sentinel
                let mut last_guard_run = Instant::now();
                let mut last_sentinel_run = Instant::now();
                let mut last_tick_wall = Utc::now();
                let mut last_tick_mono = Instant::now();
                let mut pending_active_secs: u64 = 0;

                loop {
                    tokio::time::sleep(Duration::from_secs(GUARD_TICK_SECS)).await;

                    let now_wall = Utc::now();
                    let now_mono = Instant::now();
                    let wall_delta = (now_wall - last_tick_wall).num_seconds();
                    let mono_delta = now_mono.duration_since(last_tick_mono).as_secs();
                    last_tick_wall = now_wall;
                    last_tick_mono = now_mono;

                    let (enabled, interval, sentinel_interval, reprobe_on_wake) = {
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
                        // Zero-vacuum wake protection: hold locked lines in Fail-Closed Verifying BEFORE probing!
                        begin_verifying_locked_lines(
                            &startup_state,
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

                    // Enforce per-line daily & billing-cycle traffic budgets every 5s tick
                    check_daily_traffic_budgets(&startup_state);
                    maybe_send_daily_digest(&startup_state);
                    tray::refresh_tray_if_changed(&startup_state);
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
            check_workspace_association_risk,
            export_workspace_bundle,
            import_workspace_bundle,
            export_rule_pack,
            import_rule_pack,
            add_bypass_domain,
            remove_bypass_domain,
            allow_domain_guard_host,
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
            verify_target_route,
            audit_process_bypasses,
            check_lan_firewall_status,
            download_and_install_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running AnchorIP Studio");
}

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

        // Embedded MCP materialization creates runnable `mcp/bin/mcp-server.mjs` + `mcp/lib/server.mjs`
        let tmp = std::env::temp_dir().join(format!("anchor_mcp_embed_{}", Uuid::new_v4().simple()));
        let bin_str = materialize_embedded_mcp_server_in(&tmp).expect("materialize embedded MCP");
        assert!(std::path::Path::new(&bin_str).is_file());
        assert!(tmp.join("mcp/lib/server.mjs").is_file());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
