use crate::domain_guard::DomainGuardPolicies;
use crate::protocol::handle_inbound_client;
use crate::types::{
    ConnectionRecord, LineGateState, LineRuntimeSnapshot, LineSpec, UpstreamConfig,
};
use anyhow::{Context, Result};
use chrono::Utc;
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const MAX_RECENT_CONNECTIONS: usize = 240;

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
}

impl LineRuntime {
    fn new(
        spec: &LineSpec,
        connections: Arc<RwLock<VecDeque<ConnectionRecord>>>,
        domain_guard: Arc<RwLock<DomainGuardPolicies>>,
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
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        spec: &LineSpec,
        connections: Arc<RwLock<VecDeque<ConnectionRecord>>>,
    ) -> Self {
        Self::new(spec, connections, Arc::new(RwLock::new(DomainGuardPolicies::default())))
    }

    pub fn gate_state(&self) -> LineGateState {
        LineGateState::from_u8(self.gate.load(Ordering::Acquire))
    }

    pub fn push_connection(&self, record: ConnectionRecord) {
        let mut guard = self.connections.write();
        guard.push_front(record);
        while guard.len() > MAX_RECENT_CONNECTIONS {
            guard.pop_back();
        }
    }

    pub fn record_blocked(
        &self,
        spec: &LineSpec,
        client_pid: Option<u32>,
        client_process: Option<String>,
        reason: String,
    ) {
        self.push_connection(ConnectionRecord {
            id: Uuid::new_v4().to_string(),
            line_id: spec.id.clone(),
            line_name: spec.name.clone(),
            target_host: "(blocked-by-lock)".to_owned(),
            target_port: 0,
            inbound_protocol: "blocked".to_owned(),
            client_pid,
            client_process,
            bytes_up: 0,
            bytes_down: 0,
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
        let mut guard = self.connections.write();
        if let Some(rec) = guard.iter_mut().find(|r| r.id == conn_id) {
            rec.bytes_up = bytes_up;
            rec.bytes_down = bytes_down;
            rec.active = false;
            rec.closed_at = Some(Utc::now());
            if error.is_some() {
                rec.error = error;
            }
        }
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

struct RunningLine {
    spec: LineSpec,
    runtime: Arc<LineRuntime>,
    listener_cancel: CancellationToken,
    task: JoinHandle<()>,
}

pub struct GatewayManager {
    upstream: Arc<RwLock<UpstreamConfig>>,
    domain_guard: Arc<RwLock<DomainGuardPolicies>>,
    lines: RwLock<HashMap<String, RunningLine>>,
    connections: Arc<RwLock<VecDeque<ConnectionRecord>>>,
    persisted_pauses: RwLock<HashMap<String, (LineGateState, String)>>,
}

impl Default for GatewayManager {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewayManager {
    pub fn new() -> Self {
        Self {
            upstream: Arc::new(RwLock::new(UpstreamConfig::default())),
            domain_guard: Arc::new(RwLock::new(DomainGuardPolicies::default())),
            lines: RwLock::new(HashMap::new()),
            connections: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_RECENT_CONNECTIONS))),
            persisted_pauses: RwLock::new(HashMap::new()),
        }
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
            old.runtime.listening.store(false, Ordering::Relaxed);
            old.runtime.gate.store(LineGateState::Stopped.as_u8(), Ordering::Release);
            old.runtime.tunnel_cancel.read().cancel();
            old.listener_cancel.cancel();
            old.task.abort();
        }

        for spec in to_start {
            self.start_line(spec).await?;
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
        ));
        runtime.listening.store(true, Ordering::Relaxed);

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
                        let Ok((socket, peer_addr)) = accepted else {
                            continue;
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

        // Hold `persisted_pauses` read lock across initial gate hydration and map insertion
        // (strictly maintaining `persisted_pauses -> lines` lock order) so concurrent `pause_line`
        // calls can never slip into a window between reading persisted state and registering the line.
        let persisted_guard = self.persisted_pauses.read();
        if let Some((state, reason)) = persisted_guard.get(&spec.id).cloned() {
            runtime.gate.store(state.as_u8(), Ordering::Release);
            *runtime.pause_reason.write() = Some(reason);
        }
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
    }

    /// Resumes traffic forwarding on a paused line.
    pub fn resume_line(&self, line_id: &str) {
        let mut persisted = self.persisted_pauses.write();
        persisted.remove(line_id);
        if let Some(running) = self.lines.read().get(line_id) {
            *running.runtime.tunnel_cancel.write() = CancellationToken::new();
            *running.runtime.pause_reason.write() = None;
            running
                .runtime
                .gate
                .store(LineGateState::Active.as_u8(), Ordering::Release);
        }
    }

    /// Places a line into Fail-Closed `Verifying` preflight state (e.g. cold boot, wake from sleep,
    /// or upstream switch) without ever weakening an existing `PausedByLock` or `PausedManual` latch.
    pub fn begin_verifying_line(&self, line_id: &str, reason: String) {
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
                *running.runtime.tunnel_cancel.write() = CancellationToken::new();
                *running.runtime.pause_reason.write() = None;
            }
        } else if matches!(persisted.get(line_id), Some((LineGateState::Verifying, _))) {
            persisted.remove(line_id);
        }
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
        self.connections
            .read()
            .iter()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn clear_closed_connections(&self) {
        self.connections.write().retain(|c| c.active);
    }

    pub fn shutdown_all(&self) {
        let mut guard = self.lines.write();
        for (_, running) in guard.drain() {
            running.runtime.listening.store(false, Ordering::Relaxed);
            running
                .runtime
                .gate
                .store(LineGateState::Stopped.as_u8(), Ordering::Release);
            running.runtime.tunnel_cancel.read().cancel();
            running.listener_cancel.cancel();
            running.task.abort();
        }
    }
}

impl Drop for GatewayManager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}
