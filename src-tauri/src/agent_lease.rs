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
                }
            }
            if budget_exceeded {
                terminate_leased_browser(candidate.pid);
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
            rec.clone()
        };
        terminate_leased_browser(rec.pid);
        Some(rec)
    }

    pub fn release_all(&self, gateway: &GatewayManager) -> usize {
        gateway.close_all_lease_proxies();
        let pids_to_kill: Vec<Option<u32>> = {
            let mut guard = self.leases.write();
            let mut pids = Vec::new();
            for rec in guard.values_mut() {
                if matches!(
                    rec.state,
                    AgentLeaseState::Active | AgentLeaseState::WaitingHuman | AgentLeaseState::Resumed
                ) {
                    rec.state = AgentLeaseState::Released;
                    pids.push(rec.pid);
                }
            }
            pids
        };
        for pid in &pids_to_kill {
            terminate_leased_browser(*pid);
        }
        pids_to_kill.len()
    }

    /// Refreshes live byte usage & auto-reaps expired or budget-exceeded leases.
    /// Returns list of lease IDs that just transitioned to `BudgetExceeded` or `Expired`.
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
                        continue;
                    }
                }
                if rec.expires_at <= now {
                    rec.state = AgentLeaseState::Expired;
                    to_close.push(rec.lease_id.clone());
                    transitioned.push(rec.clone());
                }
            }
        }
        for id in to_close {
            let _ = gateway.close_lease_proxy(&id);
        }
        for rec in &transitioned {
            terminate_leased_browser(rec.pid);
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
#[cfg(not(test))]
fn terminate_leased_browser(pid: Option<u32>) {
    let Some(p) = pid.filter(|&v| v > 0) else {
        return;
    };
    std::thread::spawn(move || {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let _ = std::process::Command::new("taskkill")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["/F", "/T", "/PID", &p.to_string()])
                .output();
        }
        #[cfg(not(windows))]
        {
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &p.to_string()])
                .output();
        }
    });
}

#[cfg(test)]
fn terminate_leased_browser(_pid: Option<u32>) {}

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
    }
}
