//! AI Agent Workspace Lease Orchestrator & Human-in-the-Loop Handoff State Machine.
//!
//! Tracks active leased agent workspaces, synchronizes live byte consumption / budget cutoffs
//! with `GatewayManager`'s per-lease loopback proxy ports, enforces TTL auto-expiration so crashed
//! agents never leak proxy ports, and coordinates CAPTCHA / 2FA Human-in-the-Loop handoffs.

use anchor_gateway::GatewayManager;
use chrono::{DateTime, Duration, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AgentLeaseState {
    Active,
    WaitingHuman,
    Resumed,
    BudgetExceeded,
    Expired,
    Released,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentLeaseRecord {
    pub lease_id: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub line_id: String,
    pub line_name: String,
    pub lease_proxy_port: u16,
    pub cdp_port: u16,
    pub cdp_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub purpose: String,
    pub budget_bytes: u64,
    pub used_bytes: u64,
    pub allowed_domains: Vec<String>,
    pub state: AgentLeaseState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub struct AgentLeaseManager {
    leases: RwLock<HashMap<String, AgentLeaseRecord>>,
}

impl Default for AgentLeaseManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentLeaseManager {
    pub fn new() -> Self {
        Self {
            leases: RwLock::new(HashMap::new()),
        }
    }

    pub fn has_active_lease_for_workspace(&self, workspace_id: &str) -> Option<AgentLeaseRecord> {
        let now = Utc::now();
        self.leases
            .read()
            .values()
            .find(|l| {
                l.workspace_id == workspace_id
                    && matches!(
                        l.state,
                        AgentLeaseState::Active
                            | AgentLeaseState::WaitingHuman
                            | AgentLeaseState::Resumed
                    )
                    && l.expires_at > now
            })
            .cloned()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_lease(
        &self,
        lease_id: Option<String>,
        workspace_id: String,
        workspace_name: String,
        line_id: String,
        line_name: String,
        lease_proxy_port: u16,
        cdp_port: u16,
        pid: Option<u32>,
        purpose: String,
        budget_bytes: u64,
        allowed_domains: Vec<String>,
        exit_country: Option<String>,
        timezone: Option<String>,
        ttl_mins: u64,
    ) -> AgentLeaseRecord {
        let now = Utc::now();
        let id = lease_id.unwrap_or_else(|| format!("lease_{}", &Uuid::new_v4().simple().to_string()[..10]));
        let rec = AgentLeaseRecord {
            lease_id: id.clone(),
            workspace_id,
            workspace_name,
            line_id,
            line_name,
            lease_proxy_port,
            cdp_port,
            cdp_url: format!("http://127.0.0.1:{cdp_port}"),
            pid,
            purpose,
            budget_bytes,
            used_bytes: 0,
            allowed_domains,
            state: AgentLeaseState::Active,
            handoff_reason: None,
            exit_country,
            timezone,
            created_at: now,
            expires_at: now + Duration::minutes(ttl_mins.clamp(5, 720) as i64),
        };
        self.leases.write().insert(id, rec.clone());
        rec
    }

    pub fn request_handoff(&self, lease_id: &str, reason: String) -> Option<AgentLeaseRecord> {
        let mut guard = self.leases.write();
        let rec = guard.get_mut(lease_id)?;
        if !matches!(
            rec.state,
            AgentLeaseState::Active | AgentLeaseState::Resumed | AgentLeaseState::WaitingHuman
        ) {
            return None;
        }
        rec.state = AgentLeaseState::WaitingHuman;
        rec.handoff_reason = Some(reason);
        Some(rec.clone())
    }

    pub fn complete_handoff(&self, lease_id: &str) -> Option<AgentLeaseRecord> {
        let mut guard = self.leases.write();
        let rec = guard.get_mut(lease_id)?;
        if rec.state == AgentLeaseState::WaitingHuman {
            rec.state = AgentLeaseState::Resumed;
            rec.handoff_reason = None;
        }
        Some(rec.clone())
    }

    pub fn active_cdp_ports(&self) -> Vec<u16> {
        let now = Utc::now();
        self.leases
            .read()
            .values()
            .filter(|l| {
                matches!(
                    l.state,
                    AgentLeaseState::Active
                        | AgentLeaseState::WaitingHuman
                        | AgentLeaseState::Resumed
                ) && l.expires_at > now
            })
            .map(|l| l.cdp_port)
            .collect()
    }

    /// Returns an active lease for `workspace_id` ONLY if it has not expired, its live proxy
    /// budget has not been exceeded, and its tracked browser PID (if any) is still alive.
    /// Automatically reaps dead or budget-exceeded stale leases before returning `None`.
    pub fn get_healthy_active_lease_for_workspace(
        &self,
        workspace_id: &str,
        gateway: &GatewayManager,
    ) -> Option<AgentLeaseRecord> {
        let candidate = self.has_active_lease_for_workspace(workspace_id)?;
        let snap = gateway.lease_proxy_snapshot(&candidate.lease_id);
        let budget_exceeded = snap.as_ref().is_some_and(|s| s.budget_exceeded);
        let pid_dead = candidate
            .pid
            .filter(|&p| p > 0)
            .is_some_and(|p| !anchor_gateway::is_pid_alive(p));
        if budget_exceeded || pid_dead {
            let _ = gateway.close_lease_proxy(&candidate.lease_id);
            {
                let mut guard = self.leases.write();
                if let Some(rec) = guard.get_mut(&candidate.lease_id) {
                    if let Some(s) = snap {
                        rec.used_bytes = s.used_bytes;
                    }
                    rec.state = if budget_exceeded {
                        AgentLeaseState::BudgetExceeded
                    } else {
                        AgentLeaseState::Released
                    };
                    rec.pid = None;
                }
            }
            if budget_exceeded {
                terminate_leased_browser(candidate.pid, candidate.created_at);
            }
            return None;
        }
        let mut fresh = candidate;
        if let Some(s) = snap {
            fresh.used_bytes = s.used_bytes;
        }
        Some(fresh)
    }

    pub fn release_for_line(
        &self,
        line_id: &str,
        gateway: &GatewayManager,
    ) -> Vec<AgentLeaseRecord> {
        let matching_ids: Vec<String> = self
            .leases
            .read()
            .values()
            .filter(|l| {
                l.line_id == line_id
                    && matches!(
                        l.state,
                        AgentLeaseState::Active
                            | AgentLeaseState::WaitingHuman
                            | AgentLeaseState::Resumed
                    )
            })
            .map(|l| l.lease_id.clone())
            .collect();
        let mut out = Vec::new();
        for id in matching_ids {
            if let Some(rec) = self.release(&id, gateway) {
                out.push(rec);
            }
        }
        out
    }

    pub fn active_lease_port_for_workspace(&self, workspace_id: &str) -> Option<u16> {
        self.has_active_lease_for_workspace(workspace_id)
            .map(|l| l.lease_proxy_port)
    }

    fn prune_terminal_leases(guard: &mut HashMap<String, AgentLeaseRecord>) {
        const MAX_TERMINAL_LEASES: usize = 50;
        let mut terminal: Vec<(String, DateTime<Utc>)> = guard
            .iter()
            .filter(|(_, r)| {
                !matches!(
                    r.state,
                    AgentLeaseState::Active
                        | AgentLeaseState::WaitingHuman
                        | AgentLeaseState::Resumed
                )
            })
            .map(|(k, r)| (k.clone(), r.created_at))
            .collect();
        if terminal.len() <= MAX_TERMINAL_LEASES {
            return;
        }
        terminal.sort_by_key(|(_, ts)| *ts);
        let remove_count = terminal.len() - MAX_TERMINAL_LEASES;
        for (id, _) in terminal.into_iter().take(remove_count) {
            guard.remove(&id);
        }
    }

    pub fn release(&self, lease_id: &str, gateway: &GatewayManager) -> Option<AgentLeaseRecord> {
        let rec = {
            let mut guard = self.leases.write();
            let rec = guard.get_mut(lease_id)?;
            if !matches!(
                rec.state,
                AgentLeaseState::Active | AgentLeaseState::WaitingHuman | AgentLeaseState::Resumed
            ) {
                return None;
            }
            let snap = gateway.close_lease_proxy(lease_id);
            if let Some(s) = snap {
                rec.used_bytes = s.used_bytes;
            }
            rec.state = AgentLeaseState::Released;
            let cloned = rec.clone();
            rec.pid = None;
            Self::prune_terminal_leases(&mut guard);
            cloned
        };
        terminate_leased_browser(rec.pid, rec.created_at);
        Some(rec)
    }

    pub fn release_all(&self, gateway: &GatewayManager) -> usize {
        gateway.close_all_lease_proxies();
        let to_kill: Vec<(Option<u32>, DateTime<Utc>)> = {
            let mut guard = self.leases.write();
            let mut pids = Vec::new();
            for rec in guard.values_mut() {
                if matches!(
                    rec.state,
                    AgentLeaseState::Active | AgentLeaseState::WaitingHuman | AgentLeaseState::Resumed
                ) {
                    rec.state = AgentLeaseState::Released;
                    pids.push((rec.pid, rec.created_at));
                    rec.pid = None;
                }
            }
            Self::prune_terminal_leases(&mut guard);
            pids
        };
        for (pid, created_at) in &to_kill {
            terminate_leased_browser(*pid, *created_at);
        }
        to_kill.len()
    }

    /// Refreshes live byte usage & auto-reaps expired, budget-exceeded, or dead-PID leases.
    /// Returns list of lease records that just transitioned to a terminal state.
    pub fn tick_reap(&self, gateway: &GatewayManager, now: DateTime<Utc>) -> Vec<AgentLeaseRecord> {
        let snaps = gateway.all_lease_proxy_snapshots();
        let snap_map: HashMap<String, anchor_gateway::LeaseProxySnapshot> = snaps
            .into_iter()
            .map(|s| (s.lease_id.clone(), s))
            .collect();

        let mut to_close = Vec::new();
        let mut transitioned = Vec::new();
        {
            let mut guard = self.leases.write();
            for rec in guard.values_mut() {
                if !matches!(
                    rec.state,
                    AgentLeaseState::Active
                        | AgentLeaseState::WaitingHuman
                        | AgentLeaseState::Resumed
                ) {
                    continue;
                }
                if let Some(s) = snap_map.get(&rec.lease_id) {
                    rec.used_bytes = s.used_bytes;
                    if s.budget_exceeded {
                        rec.state = AgentLeaseState::BudgetExceeded;
                        to_close.push(rec.lease_id.clone());
                        transitioned.push(rec.clone());
                        rec.pid = None;
                        continue;
                    }
                }
                if rec.expires_at <= now {
                    rec.state = AgentLeaseState::Expired;
                    to_close.push(rec.lease_id.clone());
                    transitioned.push(rec.clone());
                    rec.pid = None;
                    continue;
                }
                if (now - rec.created_at).num_seconds() >= 5
                    && rec
                        .pid
                        .filter(|&p| p > 0)
                        .is_some_and(|p| !anchor_gateway::is_pid_alive(p))
                {
                    rec.state = AgentLeaseState::Released;
                    to_close.push(rec.lease_id.clone());
                    transitioned.push(rec.clone());
                    rec.pid = None;
                }
            }
            Self::prune_terminal_leases(&mut guard);
        }
        for id in to_close {
            let _ = gateway.close_lease_proxy(&id);
        }
        for rec in &transitioned {
            if rec.state != AgentLeaseState::Released {
                terminate_leased_browser(rec.pid, rec.created_at);
            }
        }
        transitioned
    }

    pub fn get(&self, lease_id: &str, gateway: &GatewayManager) -> Option<AgentLeaseRecord> {
        let live_used = gateway
            .lease_proxy_snapshot(lease_id)
            .map(|s| (s.used_bytes, s.budget_exceeded));
        let mut guard = self.leases.write();
        let rec = guard.get_mut(lease_id)?;
        let mut out = rec.clone();
        if let Some((used, exceeded)) = live_used {
            rec.used_bytes = used;
            out.used_bytes = used;
            // Reflect `BudgetExceeded` immediately in the returned snapshot WITHOUT mutating
            // `rec.state` in-place, so `tick_reap()` still executes proxy close, browser
            // termination, `tracked_workspaces` cleanup, and webhook alerts cleanly.
            if exceeded
                && matches!(
                    out.state,
                    AgentLeaseState::Active | AgentLeaseState::WaitingHuman | AgentLeaseState::Resumed
                )
            {
                out.state = AgentLeaseState::BudgetExceeded;
            }
        }
        Some(out)
    }

    pub fn list(&self, gateway: &GatewayManager) -> Vec<AgentLeaseRecord> {
        let snaps: HashMap<String, (u64, bool)> = gateway
            .all_lease_proxy_snapshots()
            .into_iter()
            .map(|s| (s.lease_id, (s.used_bytes, s.budget_exceeded)))
            .collect();
        let mut out: Vec<AgentLeaseRecord> = self
            .leases
            .read()
            .values()
            .cloned()
            .map(|mut rec| {
                if let Some(&(used, exceeded)) = snaps.get(&rec.lease_id) {
                    rec.used_bytes = used;
                    if exceeded
                        && matches!(
                            rec.state,
                            AgentLeaseState::Active
                                | AgentLeaseState::WaitingHuman
                                | AgentLeaseState::Resumed
                        )
                    {
                        rec.state = AgentLeaseState::BudgetExceeded;
                    }
                }
                rec
            })
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        out.truncate(30);
        out
    }
}

/// Best-effort termination of a leased AI Agent browser process tree so releasing, expiring,
/// or cutting off a lease never leaves an orphaned Chromium holding `SingletonLock`.
/// Verifies Windows process creation time against `lease_created_at` so a recycled PID is never killed.
#[cfg(not(test))]
fn terminate_leased_browser(pid: Option<u32>, lease_created_at: DateTime<Utc>) {
    let Some(p) = pid.filter(|&v| v > 0) else {
        return;
    };
    if !anchor_gateway::is_pid_alive(p) {
        return;
    }
    std::thread::spawn(move || {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
            use windows_sys::Win32::System::Threading::{
                GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            };
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            // Verify PID was not recycled after this lease started (+60s clock skew buffer)
            unsafe {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, p);
                if h.is_null() {
                    return;
                }
                let mut creation = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
                let mut exit = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
                let mut kernel = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
                let mut user = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
                let ok = GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user);
                CloseHandle(h);
                if ok != 0 {
                    let ft_u64 = ((creation.dwHighDateTime as u64) << 32)
                        | (creation.dwLowDateTime as u64);
                    let unix_secs = (ft_u64 / 10_000_000).saturating_sub(11_644_473_600);
                    if unix_secs > (lease_created_at.timestamp().max(0) as u64).saturating_add(60) {
                        return;
                    }
                }
            }
            let _ = std::process::Command::new("taskkill")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["/F", "/T", "/PID", &p.to_string()])
                .output();
        }
        #[cfg(not(windows))]
        {
            let _ = lease_created_at;
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &p.to_string()])
                .output();
        }
    });
}

#[cfg(test)]
fn terminate_leased_browser(_pid: Option<u32>, _lease_created_at: DateTime<Utc>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_lifecycle_handles_handoff_and_ttl_expiry() {
        let gw = GatewayManager::new();
        let mgr = AgentLeaseManager::new();
        let rec = mgr.register_lease(
            Some("lease_test".to_owned()),
            "ws_claude".to_owned(),
            "Claude Store".to_owned(),
            "line_us".to_owned(),
            "US-01".to_owned(),
            54321,
            19222,
            Some(9999),
            "checkout verify".to_owned(),
            50 * 1024 * 1024,
            vec!["claude.ai".to_owned()],
            Some("US".to_owned()),
            Some("America/Los_Angeles".to_owned()),
            10,
        );
        assert_eq!(rec.state, AgentLeaseState::Active);
        assert!(mgr.has_active_lease_for_workspace("ws_claude").is_some());

        let waiting = mgr
            .request_handoff("lease_test", "Cloudflare Turnstile 需要人工点击".to_owned())
            .unwrap();
        assert_eq!(waiting.state, AgentLeaseState::WaitingHuman);

        let resumed = mgr.complete_handoff("lease_test").unwrap();
        assert_eq!(resumed.state, AgentLeaseState::Resumed);

        let future = Utc::now() + Duration::minutes(20);
        let reaped = mgr.tick_reap(&gw, future);
        assert_eq!(reaped.len(), 1);
        assert_eq!(reaped[0].state, AgentLeaseState::Expired);
        assert!(mgr.has_active_lease_for_workspace("ws_claude").is_none());

        // Calling release() or request_handoff() on an already-terminal lease MUST return None
        // so stale lease IDs never wipe active tracked_workspaces or fire false alerts!
        assert!(mgr.release("lease_test", &gw).is_none());
        assert!(mgr.request_handoff("lease_test", "stale".to_owned()).is_none());

        // Dead-PID lease is reaped as `Released` (never left open until TTL) & terminal history is bounded.
        mgr.register_lease(
            Some("lease_dead_pid".to_owned()),
            "ws_claude".to_owned(),
            "Claude Store".to_owned(),
            "line_us".to_owned(),
            "US-01".to_owned(),
            54322,
            19223,
            Some(999_999_999),
            "dead pid".to_owned(),
            10 * 1024 * 1024,
            vec![],
            None,
            None,
            60,
        );
        let dead_reaped = mgr.tick_reap(&gw, Utc::now() + Duration::seconds(10));
        assert_eq!(dead_reaped.len(), 1);
        assert_eq!(dead_reaped[0].lease_id, "lease_dead_pid");
        assert_eq!(dead_reaped[0].state, AgentLeaseState::Released);
        for i in 0..65 {
            let id = format!("lease_hist_{i}");
            mgr.register_lease(
                Some(id.clone()),
                "ws_claude".to_owned(),
                "Claude".to_owned(),
                "line_us".to_owned(),
                "US-01".to_owned(),
                54400 + (i as u16),
                19224,
                None,
                "hist".to_owned(),
                1024,
                vec![],
                None,
                None,
                10,
            );
            mgr.release(&id, &gw);
        }
        assert!(mgr.leases.read().len() <= 50, "terminal leases must be bounded");
    }
}
