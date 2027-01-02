use crate::domain_guard::DomainGuardPolicies;
use crate::protocol::handle_inbound_client;
use crate::types::{
    ConnectionRecord, LineGateState, LineRuntimeSnapshot, LineSpec, UpstreamConfig,
};
use anyhow::{Context, Result};
use chrono::Utc;
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const MAX_RECENT_CONNECTIONS: usize = 800;

pub(crate) struct ActiveTunnelSample {
    pub at: Instant,
    pub prev_up: u64,
    pub prev_down: u64,
    pub up_bps: u64,
    pub down_bps: u64,
}

pub(crate) struct ActiveTunnelControl {
    pub line_id: String,
    pub target_host: String,
    pub target_port: u16,
    pub via_smart_router: bool,
    pub up_counter: Arc<AtomicU64>,
    pub down_counter: Arc<AtomicU64>,
    pub cancel: CancellationToken,
    pub rate_sample: Mutex<ActiveTunnelSample>,
}

pub struct LineRuntime {
    pub line_id: String,
    pub line_name: RwLock<String>,
    pub local_port: u16,
    pub listening: AtomicBool,
    pub gate: AtomicU8,
    pub pause_reason: RwLock<Option<String>>,
    pub active_connections: AtomicU64,
    pub total_connections: AtomicU64,
    pub blocked_connections: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub active_upstream: RwLock<Option<String>>,
    pub last_error: RwLock<Option<String>>,
    /// Cancelled on pause to terminate every active tunnel in microseconds.
    pub tunnel_cancel: RwLock<CancellationToken>,
    /// Shared hot-reloaded domain guard policies (kept outside `LineSpec` so updating rules
    /// never restarts the TCP listener or drops active tunnels).
    pub domain_guard: Arc<RwLock<DomainGuardPolicies>>,
    connections: Arc<RwLock<VecDeque<ConnectionRecord>>>,
    active_tunnels: Arc<RwLock<HashMap<String, ActiveTunnelControl>>>,
}

impl LineRuntime {
    pub(crate) fn new(
        spec: &LineSpec,
        connections: Arc<RwLock<VecDeque<ConnectionRecord>>>,
        domain_guard: Arc<RwLock<DomainGuardPolicies>>,
        active_tunnels: Arc<RwLock<HashMap<String, ActiveTunnelControl>>>,
    ) -> Self {
        Self {
            line_id: spec.id.clone(),
            line_name: RwLock::new(spec.name.clone()),
            local_port: spec.local_port,
            listening: AtomicBool::new(false),
            gate: AtomicU8::new(LineGateState::Active.as_u8()),
            pause_reason: RwLock::new(None),
            active_connections: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            blocked_connections: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            active_upstream: RwLock::new(None),
            last_error: RwLock::new(None),
            tunnel_cancel: RwLock::new(CancellationToken::new()),
            domain_guard,
            connections,
            active_tunnels,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        spec: &LineSpec,
        connections: Arc<RwLock<VecDeque<ConnectionRecord>>>,
    ) -> Self {
        Self::new(
            spec,
            connections,
            Arc::new(RwLock::new(DomainGuardPolicies::default())),
            Arc::new(RwLock::new(HashMap::new())),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_active_tunnel(
        &self,
        conn_id: &str,
        target_host: &str,
        target_port: u16,
        via_smart_router: bool,
        up_counter: Arc<AtomicU64>,
        down_counter: Arc<AtomicU64>,
        cancel: CancellationToken,
    ) {
        self.active_tunnels.write().insert(
            conn_id.to_owned(),
            ActiveTunnelControl {
                line_id: self.line_id.clone(),
                target_host: target_host.to_owned(),
                target_port,
                via_smart_router,
                up_counter,
                down_counter,
                cancel,
                rate_sample: Mutex::new(ActiveTunnelSample {
                    at: Instant::now(),
                    prev_up: 0,
                    prev_down: 0,
                    up_bps: 0,
                    down_bps: 0,
                }),
            },
        );
    }

    pub fn unregister_active_tunnel(&self, conn_id: &str) {
        self.active_tunnels.write().remove(conn_id);
    }

    pub fn gate_state(&self) -> LineGateState {
        LineGateState::from_u8(self.gate.load(Ordering::Acquire))
    }

    pub fn push_connection(&self, record: ConnectionRecord) {
        let mut guard = self.connections.write();
        guard.push_front(record);
        while guard.len() > MAX_RECENT_CONNECTIONS {
            if let Some(pos) = guard.iter().rposition(|c| !c.active) {
                guard.remove(pos);
            } else {
                guard.pop_back();
            }
        }
    }

    pub fn record_blocked(
        &self,
        spec: &LineSpec,
        client_pid: Option<u32>,
        client_process: Option<String>,
        reason: String,
    ) {
        self.record_blocked_target(
            spec,
            "(blocked-by-lock)".to_owned(),
            0,
            client_pid,
            client_process,
            reason,
        );
    }

    pub fn record_blocked_target(
        &self,
        spec: &LineSpec,
        target_host: String,
        target_port: u16,
        client_pid: Option<u32>,
        client_process: Option<String>,
        reason: String,
    ) {
        self.push_connection(ConnectionRecord {
            id: Uuid::new_v4().to_string(),
            line_id: spec.id.clone(),
            line_name: spec.name.clone(),
            target_host,
            target_port,
            inbound_protocol: "blocked".to_owned(),
            client_pid,
            client_process,
            bytes_up: 0,
            bytes_down: 0,
            up_bps: 0,
            down_bps: 0,
            started_at: Utc::now(),
            closed_at: Some(Utc::now()),
            active: false,
            via_upstream: None,
            error: Some(reason),
        });
    }

    pub fn record_guard_blocked(
        &self,
        spec: &LineSpec,
        target_host: String,
        target_port: u16,
        client_pid: Option<u32>,
        client_process: Option<String>,
        reason: String,
    ) {
        self.push_connection(ConnectionRecord {
            id: Uuid::new_v4().to_string(),
            line_id: spec.id.clone(),
            line_name: spec.name.clone(),
            target_host,
            target_port,
            inbound_protocol: "guard-blocked".to_owned(),
            client_pid,
            client_process,
            bytes_up: 0,
            bytes_down: 0,
            up_bps: 0,
            down_bps: 0,
            started_at: Utc::now(),
            closed_at: Some(Utc::now()),
            active: false,
            via_upstream: None,
            error: Some(reason),
        });
    }

    pub fn finish_connection(
        &self,
        conn_id: &str,
        bytes_up: u64,
        bytes_down: u64,
        error: Option<String>,
    ) {
        {
            let mut guard = self.connections.write();
            if let Some(rec) = guard.iter_mut().find(|r| r.id == conn_id) {
                rec.bytes_up = bytes_up;
                rec.bytes_down = bytes_down;
                rec.up_bps = 0;
                rec.down_bps = 0;
                rec.active = false;
                rec.closed_at = Some(Utc::now());
                if error.is_some() {
                    rec.error = error;
                }
            }
        }
        self.unregister_active_tunnel(conn_id);
    }

    pub fn snapshot(&self) -> LineRuntimeSnapshot {
        LineRuntimeSnapshot {
            line_id: self.line_id.clone(),
            line_name: self.line_name.read().clone(),
            local_port: self.local_port,
            listening: self.listening.load(Ordering::Relaxed),
            gate_state: self.gate_state(),
            pause_reason: self.pause_reason.read().clone(),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            blocked_connections: self.blocked_connections.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
            active_upstream: self.active_upstream.read().clone(),
            last_error: self.last_error.read().clone(),
        }
    }
}

pub(crate) struct RunningLine {
    pub(crate) spec: LineSpec,
    pub(crate) runtime: Arc<LineRuntime>,
    listener_cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningLine {
    fn stop(&self) {
        self.runtime.listening.store(false, Ordering::Relaxed);
        self.runtime.gate.store(LineGateState::Stopped.as_u8(), Ordering::Release);
        self.runtime.tunnel_cancel.read().cancel();
        self.listener_cancel.cancel();
        self.task.abort();
    }
}

pub struct GatewayManager {
    sync_lock: tokio::sync::Mutex<()>,
    upstream: Arc<RwLock<UpstreamConfig>>,
    domain_guard: Arc<RwLock<DomainGuardPolicies>>,
    smart_router_policy: Arc<RwLock<crate::smart_router::SmartRouterPolicy>>,
    smart_router: Arc<crate::smart_router::SmartRouterState>,
    leases: RwLock<HashMap<String, crate::lease_proxy::RunningLeaseProxy>>,
    lines: Arc<RwLock<HashMap<String, RunningLine>>>,
    connections: Arc<RwLock<VecDeque<ConnectionRecord>>>,
    active_tunnels: Arc<RwLock<HashMap<String, ActiveTunnelControl>>>,
    persisted_pauses: RwLock<HashMap<String, (LineGateState, String)>>,
}

impl Default for GatewayManager {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewayManager {
    pub fn new() -> Self {
        let connections = Arc::new(RwLock::new(VecDeque::with_capacity(MAX_RECENT_CONNECTIONS)));
        let domain_guard = Arc::new(RwLock::new(DomainGuardPolicies::default()));
        let active_tunnels = Arc::new(RwLock::new(HashMap::new()));
        let smart_router = Arc::new(crate::smart_router::SmartRouterState::new(
            Arc::clone(&connections),
            Arc::clone(&domain_guard),
            Arc::clone(&active_tunnels),
        ));
        Self {
            sync_lock: tokio::sync::Mutex::new(()),
            upstream: Arc::new(RwLock::new(UpstreamConfig::default())),
            domain_guard,
            smart_router_policy: Arc::new(RwLock::new(
                crate::smart_router::SmartRouterPolicy::default(),
            )),
            smart_router,
            leases: RwLock::new(HashMap::new()),
            lines: Arc::new(RwLock::new(HashMap::new())),
            connections,
            active_tunnels,
            persisted_pauses: RwLock::new(HashMap::new()),
        }
    }

    /// Hot-updates Smart Router routing rules/overrides/fallback policy without restarting the listener
    /// (unless enabled state, listen port, LAN share, or WSL bridge binding changed).
    pub async fn sync_smart_router(
        &self,
        policy: crate::smart_router::SmartRouterPolicy,
    ) -> Result<()> {
        {
            let mut current = self.smart_router_policy.write();
            if current.fallback_mode != policy.fallback_mode
                && policy.fallback_mode == crate::smart_router::SmartFallbackMode::FailClosedBlock
            {
                // Revoke the old generation before publishing strict mode, even if a second
                // settings change arrives while listener reconciliation is waiting.
                self.smart_router.rotate_fallback_cancel();
            }
            *current = policy;
        }
        self.reconcile_active_smart_tunnels();
        crate::smart_router::spawn_or_reconcile_smart_router(
            Arc::clone(&self.smart_router),
            Arc::clone(&self.smart_router_policy),
            Arc::clone(&self.lines),
            Arc::clone(&self.upstream),
        )
        .await
    }

    /// Severs active Smart Router tunnels whose current routing decision no longer matches
    /// the channel they were originally dialed on (e.g., Fallback -> Fixed Line, Line A -> Line B,
    /// or Domestic Direct -> Fixed Line).
    pub fn reconcile_active_smart_tunnels(&self) -> usize {
        let policy = self.smart_router_policy.read().clone();
        let now = Utc::now();
        let mut cancelled = 0usize;
        let map = self.active_tunnels.read();
        for ctrl in map.values() {
            if !ctrl.via_smart_router {
                continue;
            }
            let mismatch = if !policy.enabled {
                true
            } else {
                crate::smart_router::expected_smart_channel(
                    &policy,
                    &ctrl.target_host,
                    ctrl.target_port,
                    now,
                )
                .as_deref()
                    != Some(ctrl.line_id.as_str())
            };
            if mismatch {
                ctrl.cancel.cancel();
                cancelled += 1;
            }
        }
        cancelled
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_smart_router_rules_in_place(
        &self,
        routes: Vec<crate::smart_router::SmartRouteRule>,
        temp_overrides: Vec<crate::smart_router::SmartRouteRule>,
        bypass_heavy_domains: bool,
        bypass_domains: Vec<String>,
        bypass_domestic_direct: bool,
        direct_domains: Vec<String>,
        reserved_local_ports: Vec<u16>,
    ) {
        {
            let mut guard = self.smart_router_policy.write();
            guard.routes = routes;
            guard.temp_overrides = temp_overrides;
            guard.bypass_heavy_domains = bypass_heavy_domains;
            guard.bypass_domains = bypass_domains;
            guard.bypass_domestic_direct = bypass_domestic_direct;
            guard.direct_domains = direct_domains;
            guard.reserved_local_ports = reserved_local_ports;
        }
        self.reconcile_active_smart_tunnels();
    }

    pub fn smart_router_snapshot(&self) -> crate::smart_router::SmartRouterSnapshot {
        let policy = self.smart_router_policy.read().clone();
        self.smart_router.snapshot(&policy)
    }

    pub async fn open_lease_proxy(
        &self,
        lease_id: String,
        workspace_id: String,
        line_id: String,
        budget_bytes: u64,
        allowed_domains: Vec<String>,
    ) -> Result<crate::lease_proxy::LeaseProxySnapshot> {
        let running = crate::lease_proxy::spawn_lease_proxy(
            lease_id.clone(),
            workspace_id,
            line_id,
            budget_bytes,
            allowed_domains,
            Arc::clone(&self.lines),
            Arc::clone(&self.upstream),
        )
        .await?;
        let snap = running.snapshot();
        if let Some(prev) = self.leases.write().insert(lease_id, running) {
            prev.stop();
        }
        Ok(snap)
    }

    pub fn close_lease_proxy(&self, lease_id: &str) -> Option<crate::lease_proxy::LeaseProxySnapshot> {
        let prev = self.leases.write().remove(lease_id)?;
        let snap = prev.snapshot();
        prev.stop();
        Some(snap)
    }

    pub fn close_all_lease_proxies(&self) -> usize {
        let mut guard = self.leases.write();
        let count = guard.len();
        for (_, lease) in guard.drain() {
            lease.stop();
        }
        count
    }

    pub fn lease_proxy_snapshot(&self, lease_id: &str) -> Option<crate::lease_proxy::LeaseProxySnapshot> {
        self.leases.read().get(lease_id).map(|l| l.snapshot())
    }

    pub fn all_lease_proxy_snapshots(&self) -> Vec<crate::lease_proxy::LeaseProxySnapshot> {
        self.leases.read().values().map(|l| l.snapshot()).collect()
    }

    pub fn all_listening_ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = self
            .lines
            .read()
            .values()
            .filter(|r| r.runtime.listening.load(Ordering::Relaxed))
            .map(|r| r.spec.local_port)
            .collect();
        let sr = self.smart_router_policy.read();
        if self.smart_router.listening.load(Ordering::Relaxed) && sr.listen_port > 0 {
            ports.push(sr.listen_port);
        }
        drop(sr);
        for lease in self.leases.read().values() {
            if lease.listen_port > 0 {
                ports.push(lease.listen_port);
            }
        }
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    pub fn set_upstream(&self, config: UpstreamConfig) {
        *self.upstream.write() = config;
    }

    pub fn upstream(&self) -> UpstreamConfig {
        self.upstream.read().clone()
    }

    /// Hot-updates per-line domain guard policies without restarting TCP listeners or dropping active tunnels.
    pub fn set_domain_guard(&self, policies: DomainGuardPolicies) {
        *self.domain_guard.write() = policies;
    }

    pub fn domain_guard(&self) -> DomainGuardPolicies {
        self.domain_guard.read().clone()
    }

    pub fn has_active_domain_guard(&self, line_id: &str) -> bool {
        self.domain_guard.read().is_active_for_line(line_id)
    }

    pub fn domain_guard_blocks(&self, line_id: &str, target_host: &str) -> bool {
        matches!(
            self.domain_guard.read().evaluate(line_id, target_host),
            crate::domain_guard::DomainGuardDecision::Block { .. }
        )
    }

    /// Reconciles active listeners against the desired `LineSpec` list.
    /// Existing lines whose port/config did not change stay alive without dropping tunnels.
    pub async fn sync_lines(&self, desired: Vec<LineSpec>) -> Result<()> {
        let _sync_guard = self.sync_lock.lock().await;
        let mut to_stop = Vec::new();
        let mut to_start = Vec::new();

        {
            let mut guard = self.lines.write();
            let desired_map: HashMap<String, LineSpec> = desired
                .into_iter()
                .filter(|s| s.enabled && s.local_port > 0)
                .map(|s| (s.id.clone(), s))
                .collect();

            let existing_ids: Vec<String> = guard.keys().cloned().collect();
            for id in existing_ids {
                match desired_map.get(&id) {
                    Some(next) if guard.get(&id).is_some_and(|r| r.spec == *next) => {}
                    _ => {
                        if let Some(removed) = guard.remove(&id) {
                            // Revoke every removed listener before the first await. Dropping
                            // a pending reconciliation would otherwise detach the remaining tasks.
                            removed.stop();
                            to_stop.push(removed);
                        }
                    }
                }
            }

            for (id, spec) in desired_map {
                if !guard.contains_key(&id) {
                    to_start.push(spec);
                }
            }
        }

        for old in to_stop {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), old.task).await;
            self.cleanup_stopped_line_tunnels(&old.spec.id);
        }

        let mut start_errors = Vec::new();
        for spec in to_start {
            if let Err(err) = self.start_line(spec).await {
                start_errors.push(err.to_string());
            }
        }
        if !start_errors.is_empty() {
            return Err(anyhow::anyhow!(start_errors.join("; ")));
        }

        Ok(())
    }

    async fn start_line(&self, spec: LineSpec) -> Result<()> {
        let bind_host = if spec.lan_share { "0.0.0.0" } else { "127.0.0.1" };
        let listener = TcpListener::bind((bind_host, spec.local_port))
            .await
            .with_context(|| format!("无法监听端口 {bind_host}:{}", spec.local_port))?;

        let runtime = Arc::new(LineRuntime::new(
            &spec,
            Arc::clone(&self.connections),
            Arc::clone(&self.domain_guard),
            Arc::clone(&self.active_tunnels),
        ));
        runtime.listening.store(true, Ordering::Relaxed);

        // Hold `persisted_pauses` read lock across initial gate hydration, listener spawn, and map
        // insertion (strictly maintaining `persisted_pauses -> lines` lock order) so Fail-Closed
        // pause states (`PausedByLock` / `Verifying` / `PausedManual`) are active BEFORE the very
        // first `accept()` call can observe `gate`.
        let persisted_guard = self.persisted_pauses.read();
        if let Some((state, reason)) = persisted_guard.get(&spec.id).cloned() {
            runtime.gate.store(state.as_u8(), Ordering::Release);
            *runtime.pause_reason.write() = Some(reason);
        }

        let listener_cancel = CancellationToken::new();
        let l_cancel = listener_cancel.clone();
        let rt = Arc::clone(&runtime);
        let upstream_ref = Arc::clone(&self.upstream);
        let spec_clone = spec.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = l_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (socket, peer_addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                if !matches!(
                                    err.kind(),
                                    std::io::ErrorKind::ConnectionReset
                                        | std::io::ErrorKind::ConnectionAborted
                                        | std::io::ErrorKind::Interrupted
                                ) {
                                    tokio::select! {
                                        _ = l_cancel.cancelled() => break,
                                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                                    }
                                }
                                continue;
                            }
                        };
                        let line_rt = Arc::clone(&rt);
                        let line_spec = spec_clone.clone();
                        let up = upstream_ref.read().clone();
                        let tunnel_cancel = line_rt.tunnel_cancel.read().clone();
                        tokio::spawn(async move {
                            handle_inbound_client(
                                socket,
                                peer_addr,
                                line_rt,
                                line_spec,
                                up,
                                tunnel_cancel,
                            )
                            .await;
                        });
                    }
                }
            }
            rt.listening.store(false, Ordering::Relaxed);
        });

        self.lines.write().insert(
            spec.id.clone(),
            RunningLine {
                spec,
                runtime,
                listener_cancel,
                task,
            },
        );
        drop(persisted_guard);
        Ok(())
    }

    /// Instant Fail-Closed Kill-Switch: flips gate atomically and cancels all active tunnels on the line.
    pub fn pause_line(&self, line_id: &str, state: LineGateState, reason: String) {
        let mut persisted = self.persisted_pauses.write();
        persisted.insert(line_id.to_owned(), (state, reason.clone()));
        if let Some(running) = self.lines.read().get(line_id) {
            running.runtime.gate.store(state.as_u8(), Ordering::Release);
            *running.runtime.pause_reason.write() = Some(reason);
            let old_token = {
                let mut guard = running.runtime.tunnel_cancel.write();
                std::mem::replace(&mut *guard, CancellationToken::new())
            };
            old_token.cancel();
        }
        drop(persisted);
        let _ = self.close_all_active_connections(Some(line_id));
    }

    /// Resumes traffic forwarding on a paused line.
    /// SECURITY INVARIANT: Only replaces `tunnel_cancel` when it was actually cancelled so
    /// already-active tunnels never have their cancellation token orphaned.
    pub fn resume_line(&self, line_id: &str) {
        let mut persisted = self.persisted_pauses.write();
        persisted.remove(line_id);
        if let Some(running) = self.lines.read().get(line_id) {
            {
                let mut guard = running.runtime.tunnel_cancel.write();
                if guard.is_cancelled() {
                    *guard = CancellationToken::new();
                }
            }
            *running.runtime.pause_reason.write() = None;
            running
                .runtime
                .gate
                .store(LineGateState::Active.as_u8(), Ordering::Release);
        }
    }

    /// Atomically transitions a manually paused line (`PausedManual`) into Fail-Closed `Verifying`
    /// so resume-with-preflight can verify the exit before unlatching to `Active`.
    /// SECURITY INVARIANT: NEVER weakens `PausedByLock` and NEVER touches an `Active` line without tunnel severing.
    pub fn transition_manual_pause_to_verifying(&self, line_id: &str, reason: String) {
        let mut persisted = self.persisted_pauses.write();
        if matches!(persisted.get(line_id), Some((LineGateState::PausedByLock, _))) {
            return;
        }
        let lines = self.lines.read();
        if let Some(running) = lines.get(line_id) {
            if running
                .runtime
                .gate
                .compare_exchange(
                    LineGateState::PausedManual.as_u8(),
                    LineGateState::Verifying.as_u8(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                persisted.insert(line_id.to_owned(), (LineGateState::Verifying, reason.clone()));
                *running.runtime.pause_reason.write() = Some(reason);
            }
        } else if matches!(persisted.get(line_id), Some((LineGateState::PausedManual, _))) {
            persisted.insert(line_id.to_owned(), (LineGateState::Verifying, reason));
        }
    }

    /// Places a line into Fail-Closed `Verifying` preflight state (e.g. cold boot, wake from sleep,
    /// or upstream switch) without ever weakening an existing `PausedByLock` or `PausedManual` latch.
    pub fn begin_verifying_line(&self, line_id: &str, reason: String) {
        let mut did_enter_verifying = false;
        {
            let mut persisted = self.persisted_pauses.write();
            if matches!(
                persisted.get(line_id),
                Some((LineGateState::PausedByLock | LineGateState::PausedManual, _))
            ) {
                return;
            }
            let lines = self.lines.read();
            if let Some(running) = lines.get(line_id) {
                match running.runtime.gate.compare_exchange(
                    LineGateState::Active.as_u8(),
                    LineGateState::Verifying.as_u8(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        persisted.insert(line_id.to_owned(), (LineGateState::Verifying, reason.clone()));
                        *running.runtime.pause_reason.write() = Some(reason);
                        let old_token = {
                            let mut guard = running.runtime.tunnel_cancel.write();
                            std::mem::replace(&mut *guard, CancellationToken::new())
                        };
                        old_token.cancel();
                        did_enter_verifying = true;
                    }
                    Err(cur) if cur == LineGateState::Verifying.as_u8() => {
                        persisted.insert(line_id.to_owned(), (LineGateState::Verifying, reason.clone()));
                        *running.runtime.pause_reason.write() = Some(reason);
                    }
                    Err(_) => {}
                }
            } else {
                persisted.insert(line_id.to_owned(), (LineGateState::Verifying, reason));
            }
        }
        if did_enter_verifying {
            let _ = self.close_all_active_connections(Some(line_id));
        }
    }

    /// Releases a `Verifying` line back to `Active` after live exit verification succeeds.
    /// SECURITY INVARIANT: Never unlatches `PausedByLock` or `PausedManual`.
    pub fn complete_verifying_line(&self, line_id: &str) {
        let mut persisted = self.persisted_pauses.write();
        if matches!(
            persisted.get(line_id),
            Some((LineGateState::PausedByLock | LineGateState::PausedManual, _))
        ) {
            return;
        }
        let lines = self.lines.read();
        if let Some(running) = lines.get(line_id) {
            if running
                .runtime
                .gate
                .compare_exchange(
                    LineGateState::Verifying.as_u8(),
                    LineGateState::Active.as_u8(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                if matches!(persisted.get(line_id), Some((LineGateState::Verifying, _))) {
                    persisted.remove(line_id);
                }
                {
                    let mut guard = running.runtime.tunnel_cancel.write();
                    if guard.is_cancelled() {
                        *guard = CancellationToken::new();
                    }
                }
                *running.runtime.pause_reason.write() = None;
            }
        } else if matches!(persisted.get(line_id), Some((LineGateState::Verifying, _))) {
            persisted.remove(line_id);
        }
    }

    /// Check the bound route independently of its gate, including while verifying a replacement.
    pub fn listener_matches(&self, expected: &LineSpec) -> bool {
        expected.enabled && self.lines.read().get(&expected.id).is_some_and(|running| {
            running.runtime.listening.load(Ordering::Acquire)
                && !running.task.is_finished()
                && running.spec.local_port == expected.local_port
                && running.spec.exit == expected.exit
                && running.spec.chain_mode == expected.chain_mode
                && running.spec.jump == expected.jump
        })
    }

    pub fn gate_state_of(&self, line_id: &str) -> Option<LineGateState> {
        {
            let lines = self.lines.read();
            if let Some(running) = lines.get(line_id) {
                return Some(running.runtime.gate_state());
            }
        }
        self.persisted_pauses.read().get(line_id).map(|(st, _)| *st)
    }

    pub fn clear_persisted_pauses(&self) {
        self.persisted_pauses.write().clear();
    }

    pub fn snapshots(&self) -> Vec<LineRuntimeSnapshot> {
        let mut out: Vec<_> = self
            .lines
            .read()
            .values()
            .map(|r| r.runtime.snapshot())
            .collect();
        out.sort_by_key(|s| s.local_port);
        out
    }

    pub fn recent_connections(&self, limit: usize) -> Vec<ConnectionRecord> {
        let mut list: Vec<ConnectionRecord> = self
            .connections
            .read()
            .iter()
            .take(limit)
            .cloned()
            .collect();
        if list.iter().any(|c| c.active) {
            let active_map = self.active_tunnels.read();
            let now = Instant::now();
            for rec in &mut list {
                if !rec.active {
                    continue;
                }
                if let Some(ctrl) = active_map.get(&rec.id) {
                    let cur_up = ctrl.up_counter.load(Ordering::Relaxed);
                    let cur_down = ctrl.down_counter.load(Ordering::Relaxed);
                    rec.bytes_up = cur_up;
                    rec.bytes_down = cur_down;
                    let mut sample = ctrl.rate_sample.lock();
                    let dt = now.duration_since(sample.at).as_secs_f64();
                    if dt >= 0.45 {
                        sample.up_bps =
                            ((cur_up.saturating_sub(sample.prev_up)) as f64 / dt).round() as u64;
                        sample.down_bps = ((cur_down.saturating_sub(sample.prev_down)) as f64
                            / dt)
                            .round() as u64;
                        sample.prev_up = cur_up;
                        sample.prev_down = cur_down;
                        sample.at = now;
                    }
                    rec.up_bps = sample.up_bps;
                    rec.down_bps = sample.down_bps;
                }
            }
        }
        list
    }

    /// Terminates a single active connection by ID without pausing the line listener.
    pub fn close_connection(&self, conn_id: &str) -> bool {
        if let Some(ctrl) = self.active_tunnels.read().get(conn_id) {
            ctrl.cancel.cancel();
            true
        } else {
            false
        }
    }

    /// Terminates all active connections (optionally scoped to a single `line_id`) without pausing listeners.
    pub fn close_all_active_connections(&self, line_id: Option<&str>) -> usize {
        let map = self.active_tunnels.read();
        let mut count = 0usize;
        for ctrl in map.values() {
            if line_id.is_none_or(|target| ctrl.line_id == target) {
                ctrl.cancel.cancel();
                count += 1;
            }
        }
        count
    }

    pub(crate) fn cleanup_stopped_line_tunnels(&self, line_id: &str) {
        let mut finalized: HashMap<String, (u64, u64)> = HashMap::new();
        {
            let active = self.active_tunnels.read();
            for (conn_id, ctrl) in active.iter() {
                if ctrl.line_id == line_id {
                    ctrl.cancel.cancel();
                    finalized.insert(
                        conn_id.clone(),
                        (
                            ctrl.up_counter.load(Ordering::Relaxed),
                            ctrl.down_counter.load(Ordering::Relaxed),
                        ),
                    );
                }
            }
        }
        {
            let now = Utc::now();
            let mut conns = self.connections.write();
            for rec in conns.iter_mut() {
                if rec.line_id == line_id && rec.active {
                    if let Some((up, down)) = finalized.get(&rec.id) {
                        rec.bytes_up = *up;
                        rec.bytes_down = *down;
                    }
                    rec.up_bps = 0;
                    rec.down_bps = 0;
                    rec.active = false;
                    rec.closed_at = Some(now);
                }
            }
        }
        self.active_tunnels
            .write()
            .retain(|_, ctrl| ctrl.line_id != line_id);
    }

    pub fn clear_closed_connections(&self) {
        self.connections.write().retain(|c| c.active);
    }

    pub fn shutdown_all(&self) {
        self.smart_router.stop();
        self.close_all_lease_proxies();
        let mut stopped_ids = Vec::new();
        {
            let mut guard = self.lines.write();
            for (id, running) in guard.drain() {
                running.stop();
                stopped_ids.push(id);
            }
        }
        for id in stopped_ids {
            self.cleanup_stopped_line_tunnels(&id);
        }
        self.cleanup_stopped_line_tunnels(crate::smart_router::SMART_FALLBACK_LINE_ID);
        self.cleanup_stopped_line_tunnels(crate::smart_router::SMART_DIRECT_DOMESTIC_LINE_ID);
    }
}

impl Drop for GatewayManager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ChainMode, ProxyEndpoint, ProxyProtocol};

    fn test_line(id: &str, port: u16) -> LineSpec {
        LineSpec {
            id: id.to_owned(),
            name: "Gate Test".to_owned(),
            local_port: port,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".to_owned(),
                port: 1080,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }
    }

    #[tokio::test]
    async fn listener_matches_checks_bound_route_through_a_paused_replacement() {
        let manager = GatewayManager::new();
        let port = TcpListener::bind(("127.0.0.1", 0)).await.unwrap().local_addr().unwrap().port();
        let original = test_line("route", port);
        assert!(!manager.listener_matches(&original));
        manager.sync_lines(vec![original.clone()]).await.unwrap();
        manager.pause_line("route", LineGateState::PausedManual, "paused".into());
        let mut next = original.clone();
        next.name = "renamed".into();
        assert!(manager.listener_matches(&next));
        next.local_port = 0;
        assert!(!manager.listener_matches(&next));
        next.local_port = port;
        next.chain_mode = ChainMode::UpstreamChain;
        assert!(!manager.listener_matches(&next));
        next.chain_mode = original.chain_mode;
        next.jump = Some(original.exit.clone());
        assert!(!manager.listener_matches(&next));
        next.jump = None;
        next.exit.port += 1;
        assert!(!manager.listener_matches(&next));
        manager.sync_lines(vec![next.clone()]).await.unwrap();
        assert!(!manager.listener_matches(&original));
        assert!(manager.listener_matches(&next));
        assert_eq!(manager.gate_state_of("route"), Some(LineGateState::PausedManual));
        manager.shutdown_all();
        assert!(!manager.listener_matches(&next));
    }

    #[tokio::test]
    async fn cancelling_rebind_cannot_leave_removed_listeners_forwarding() {
        let manager = GatewayManager::new();
        let first = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let second = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let lines = vec![
            test_line("first", first.local_addr().unwrap().port()),
            test_line("second", second.local_addr().unwrap().port()),
        ];
        drop((first, second));
        manager.sync_lines(lines.clone()).await.unwrap();
        let old: Vec<_> = manager.lines.read().values().map(|r| Arc::clone(&r.runtime)).collect();
        // Drop the reconciliation at its first await, before the old listeners can run.
        tokio::select! {
            biased;
            res = manager.sync_lines(Vec::new()) => res.unwrap(),
            _ = std::future::ready(()) => {}
        }
        assert!(manager.snapshots().is_empty());
        for runtime in old {
            assert_eq!(runtime.gate_state(), LineGateState::Stopped);
            assert!(runtime.tunnel_cancel.read().is_cancelled());
        }
        tokio::task::yield_now().await;
        manager.pause_line("second", LineGateState::PausedByLock, "drift".into());
        manager.sync_lines(lines).await.unwrap();
        assert_eq!(manager.gate_state_of("second"), Some(LineGateState::PausedByLock));
    }

    #[tokio::test]
    async fn transition_manual_pause_unlatches_manual_without_weakening_lock() {
        let mgr = GatewayManager::new();
        let port = {
            let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            l.local_addr().unwrap().port()
        };
        let spec = test_line("line-gate-test", port);
        mgr.sync_lines(vec![spec]).await.unwrap();

        // 1. PausedManual -> Verifying succeeds
        mgr.pause_line("line-gate-test", LineGateState::PausedManual, "manual".to_owned());
        assert_eq!(mgr.gate_state_of("line-gate-test"), Some(LineGateState::PausedManual));
        mgr.transition_manual_pause_to_verifying("line-gate-test", "preflight".to_owned());
        assert_eq!(mgr.gate_state_of("line-gate-test"), Some(LineGateState::Verifying));

        // 2. PausedByLock MUST NEVER be weakened by transition_manual_pause_to_verifying
        mgr.pause_line("line-gate-test", LineGateState::PausedByLock, "drift".to_owned());
        assert_eq!(mgr.gate_state_of("line-gate-test"), Some(LineGateState::PausedByLock));
        mgr.transition_manual_pause_to_verifying("line-gate-test", "preflight".to_owned());
        assert_eq!(mgr.gate_state_of("line-gate-test"), Some(LineGateState::PausedByLock));

        mgr.shutdown_all();
    }
}
