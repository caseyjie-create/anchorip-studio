//! Optional Standby Pool Auto-Failover with 6 Anti-Avalanche Guardrail Gates.
//!
//! Design invariant:
//! - Globally OPT-IN per line (`line.auto_failover_standby == false` by default) so account-locked
//!   lines never silently swap exit IPs.
//! - When local Wi-Fi or the upstream gateway drops (causing multiple lines to fail together),
//!   Gate 2 halts failover immediately so ZERO standby IPs are burned by a local outage.

use crate::model::{FixedLineConfig, ProbeReport, UpstreamHealth};
use crate::sticky::detect_pool_collision;
use chrono::{DateTime, Duration, Utc};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use tokio::sync::Mutex as TokioMutex;

pub const AUTO_FAILOVER_COOLDOWN_MINS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailoverGateDecision {
    Skip(&'static str),
    Candidates(Vec<String>),
}

pub struct AutoFailoverCoordinator {
    /// Serializes standby promotions across the entire app so two failing lines never grab the same standby.
    pub global_lock: TokioMutex<()>,
    last_promoted_at: RwLock<HashMap<String, DateTime<Utc>>>,
}

impl Default for AutoFailoverCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl AutoFailoverCoordinator {
    pub fn new() -> Self {
        Self {
            global_lock: TokioMutex::new(()),
            last_promoted_at: RwLock::new(HashMap::new()),
        }
    }

    pub fn last_promoted(&self, line_id: &str) -> Option<DateTime<Utc>> {
        self.last_promoted_at.read().get(line_id).copied()
    }

    pub fn record_promoted(&self, line_id: &str, now: DateTime<Utc>) {
        self.last_promoted_at
            .write()
            .insert(line_id.to_owned(), now);
    }
}

pub(crate) fn required_country(target_line: &FixedLineConfig) -> Option<String> {
    target_line
        .locked_country_code
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let tag = target_line.region_tag.trim();
            (tag.len() == 2 && tag.chars().all(|c| c.is_ascii_alphabetic())).then_some(tag)
        })
        .map(|s| s.trim().to_ascii_uppercase())
}

/// Evaluates Gates 1–5 synchronously (pure function, exhaustively unit-tested).
/// Gate 6 (live unguarded re-probe >= A grade + atomic `promote_standby_to_line`) runs async in `lib.rs`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_failover_gates(
    target_line: &FixedLineConfig,
    all_lines: &[FixedLineConfig],
    probes: &HashMap<String, ProbeReport>,
    upstream_health: Option<&UpstreamHealth>,
    enabled_active_line_count: usize,
    concurrent_failed_active_count: usize,
    consecutive_failures: u32,
    last_promoted_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> FailoverGateDecision {
    // Gate 1: Explicit opt-in + active non-standby + not manually/quota paused + latest probe actually failed
    if !target_line.auto_failover_standby
        || target_line.standby
        || !target_line.enabled
        || target_line.manual_paused
        || target_line.quota_paused
    {
        return FailoverGateDecision::Skip("not_eligible_or_disabled");
    }
    let Some(report) = probes.get(&target_line.id) else {
        return FailoverGateDecision::Skip("missing_probe");
    };
    if report.lock_triggered {
        return FailoverGateDecision::Skip("drift_locked");
    }
    if report.ok {
        return FailoverGateDecision::Skip("line_is_reachable");
    }

    // Gate 2: Local outage / avalanche shield!
    // UpstreamChain, viaLocalProxy SSH-Jump, and non-SSH JumpChain lines (when a local upstream
    // is configured, since `dial_for_line` chains `upstream -> jump -> exit`) all require upstream
    // reachability — turning off the local upstream must NOT burn standby IPs!
    let has_configured_upstream =
        upstream_health.is_some_and(|u| u.effective_primary.is_some() || u.effective_backup.is_some());
    let needs_upstream = target_line.chain_mode == anchor_gateway::ChainMode::UpstreamChain
        || (target_line.chain_mode == anchor_gateway::ChainMode::JumpChain
            && match target_line.ssh_jump.as_ref() {
                Some(s) => s.via_local_proxy,
                None => has_configured_upstream,
            });
    let net_alive = if needs_upstream {
        upstream_health.is_some_and(|u| u.reachable)
    } else {
        upstream_health.is_some_and(|u| u.reachable || u.direct_online)
    };
    if !net_alive {
        return FailoverGateDecision::Skip("local_network_or_upstream_offline");
    }
    if enabled_active_line_count >= 2
        && concurrent_failed_active_count.saturating_mul(2) >= enabled_active_line_count
    {
        return FailoverGateDecision::Skip("avalanche_guard_half_or_more_lines_down");
    }

    // Gate 3: Consecutive failure threshold (clamped 2..=10)
    let threshold = target_line.failover_consecutive_threshold.clamp(2, 10) as u32;
    if consecutive_failures < threshold {
        return FailoverGateDecision::Skip("below_consecutive_failure_threshold");
    }

    // Gate 4: 30-minute per-line cooldown
    if let Some(prev) = last_promoted_at
        && (now - prev) < Duration::minutes(AUTO_FAILOVER_COOLDOWN_MINS)
    {
        return FailoverGateDecision::Skip("cooldown_active");
    }

    // Gate 5: Select same-country, non-colliding standby candidate
    let required_country = required_country(target_line);

    let other_active_ips: HashSet<String> = all_lines
        .iter()
        .filter(|l| !l.standby && l.enabled && l.id != target_line.id)
        .filter_map(|l| {
            probes
                .get(&l.id)
                .and_then(|p| p.exit_ip.clone())
                .or_else(|| l.locked_ip.clone())
        })
        .collect();

    let mut candidates = Vec::new();
    for cand in all_lines.iter().filter(|l| l.standby && l.id != target_line.id) {
        let cand_probe = probes.get(&cand.id);
        let cand_cc = cand_probe
            .and_then(|p| p.country_code.as_deref())
            .or(cand.locked_country_code.as_deref())
            .or_else(|| {
                let tag = cand.region_tag.trim();
                (tag.len() == 2 && tag.chars().all(|c| c.is_ascii_alphabetic())).then_some(tag)
            })
            .map(|s| s.trim().to_ascii_uppercase());

        if let Some(ref req_cc) = required_country
            && cand_cc.as_deref() != Some(req_cc.as_str())
        {
            continue;
        }
        if let Some(ip) = cand_probe
            .and_then(|p| p.exit_ip.as_deref())
            .or(cand.locked_ip.as_deref())
            && detect_pool_collision(ip, &other_active_ips).is_some()
        {
            continue;
        }
        candidates.push(cand.id.clone());
    }

    if candidates.is_empty() {
        FailoverGateDecision::Skip("no_matching_standby_candidate")
    } else {
        FailoverGateDecision::Candidates(candidates)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DetectedOsProxy, ProtectionMode};
    use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};

    fn dummy_line(id: &str, standby: bool, cc: &str, auto_failover: bool) -> FixedLineConfig {
        FixedLineConfig {
            id: id.to_owned(),
            name: id.to_owned(),
            region_tag: cc.to_owned(),
            local_port: if standby { 0 } else { 18101 },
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
            protection_mode: ProtectionMode::RegionLock,
            locked_ip: None,
            locked_country_code: Some(cc.to_owned()),
            provider_name: None,
            expires_at: None,
            monthly_cost_usd: None,
            daily_traffic_limit_mb: None,
            pause_on_traffic_limit: true,
            billing_cycle_limit_gb: None,
            billing_cycle_reset_day: None,
            pause_on_cycle_limit: true,
            tags: Vec::new(),
            standby,
            domain_guard: anchor_gateway::LineDomainGuard::default(),
            sticky_session: None,
            auto_failover_standby: auto_failover,
            failover_consecutive_threshold: 3,
            created_at: None,
            note: String::new(),
        }
    }

    fn online_upstream() -> UpstreamHealth {
        UpstreamHealth {
            detected_os_proxy: DetectedOsProxy {
                enabled: false,
                endpoint: None,
                raw: None,
                source: "none".to_owned(),
            },
            effective_primary: None,
            effective_backup: None,
            active_slot: None,
            reachable: false,
            direct_online: true,
            direct_country_code: Some("US".to_owned()),
            direct_latency_ms: Some(40),
            probe_source: None,
            exit_ip: None,
            country: None,
            country_code: None,
            city: None,
            latency_ms: None,
            region_drifted: false,
            previous_country_code: None,
            checked_at: Utc::now(),
            error: None,
        }
    }

    #[test]
    fn required_country_prefers_the_lock_then_a_two_letter_region_tag() {
        let mut line = dummy_line("target", false, " jp ", true);
        line.locked_country_code = Some(" us ".into());
        assert_eq!(required_country(&line).as_deref(), Some("US"));
        line.locked_country_code = None;
        assert_eq!(required_country(&line).as_deref(), Some("JP"));
        line.region_tag = "Tokyo".into();
        assert_eq!(required_country(&line), None);
    }

    #[test]
    fn historical_failures_require_a_current_unlocked_failure_before_auto_failover() {
        let target = dummy_line("target", false, "US", true);
        let all = vec![target.clone(), dummy_line("standby", true, "US", false)];
        let up = online_upstream();
        let now = Utc::now();
        let decide = |probes: &HashMap<String, ProbeReport>| {
            evaluate_failover_gates(&target, &all, probes, Some(&up), 1, 1, 3, None, now)
        };

        let mut probes = HashMap::new();
        assert_eq!(decide(&probes), FailoverGateDecision::Skip("missing_probe"));
        let mut report = crate::probe::failed_report(&target, "offline".into(), now).0;
        report.lock_triggered = true;
        probes.insert(target.id.clone(), report.clone());
        assert_eq!(decide(&probes), FailoverGateDecision::Skip("drift_locked"));

        report.lock_triggered = false;
        probes.insert(target.id.clone(), report.clone());
        assert_eq!(
            decide(&probes),
            FailoverGateDecision::Candidates(vec!["standby".into()])
        );
        report.ok = true;
        report.error = None;
        probes.insert(target.id.clone(), report);
        assert_eq!(
            decide(&probes),
            FailoverGateDecision::Skip("line_is_reachable")
        );
    }

    #[test]
    fn anti_avalanche_blocks_local_outage_and_mass_failure_and_picks_clean_same_country_standby() {
        let target = dummy_line("l1", false, "US", true);
        let peer = dummy_line("l2", false, "US", false);
        let sb_jp = dummy_line("sb_jp", true, "JP", false);
        let sb_us = dummy_line("sb_us", true, "US", false);
        let all = vec![target.clone(), peer, sb_jp, sb_us];
        let now = Utc::now();
        let failed = crate::probe::failed_report(&target, "offline".into(), now).0;
        let probes = HashMap::from([(target.id.clone(), failed)]);

        // 1. Local network completely offline -> MUST skip (0 standbys burned!)
        let mut offline_up = online_upstream();
        offline_up.direct_online = false;
        assert_eq!(
            evaluate_failover_gates(&target, &all, &probes, Some(&offline_up), 3, 1, 5, None, now),
            FailoverGateDecision::Skip("local_network_or_upstream_offline")
        );

        // 2. 2 out of 3 active lines failing simultaneously (>= 50%) -> avalanche guard blocks!
        let up = online_upstream();
        assert_eq!(
            evaluate_failover_gates(&target, &all, &probes, Some(&up), 3, 2, 5, None, now),
            FailoverGateDecision::Skip("avalanche_guard_half_or_more_lines_down")
        );

        // 3. Below threshold (2 < 3) -> skip
        assert_eq!(
            evaluate_failover_gates(&target, &all, &probes, Some(&up), 3, 1, 2, None, now),
            FailoverGateDecision::Skip("below_consecutive_failure_threshold")
        );

        // 4. Within 30m cooldown -> skip
        assert_eq!(
            evaluate_failover_gates(
                &target,
                &all,
                &probes,
                Some(&up),
                3,
                1,
                3,
                Some(now - Duration::minutes(10)),
                now,
            ),
            FailoverGateDecision::Skip("cooldown_active")
        );

        // 5. All gates pass -> picks US standby (`sb_us`), ignoring JP standby (`sb_jp`)!
        assert_eq!(
            evaluate_failover_gates(&target, &all, &probes, Some(&up), 3, 1, 3, None, now),
            FailoverGateDecision::Candidates(vec!["sb_us".to_owned()])
        );

        // 6. UpstreamChain line requires upstream.reachable (direct_online alone MUST NOT trigger failover!)
        let mut up_chain_line = target.clone();
        up_chain_line.chain_mode = ChainMode::UpstreamChain;
        assert_eq!(
            evaluate_failover_gates(&up_chain_line, &all, &probes, Some(&up), 3, 1, 5, None, now),
            FailoverGateDecision::Skip("local_network_or_upstream_offline")
        );
    }
}
