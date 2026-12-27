//! Dynamic Sticky Residential IP Template Detection & Automated Purity Rolling Engine.
//!
//! Safety invariants:
//! - Hard attempt cap `1..=8` (server-side clamped) prevents infinite bandwidth burn loops.
//! - Serialized per-line via `tokio::sync::Mutex` + user-cancellable `CancellationToken`.
//! - Every candidate session is verified over an isolated unguarded `127.0.0.1:0` loopback port
//!   for dual-source exit match, 5-dim purity grade, active-pool IP/`/24` collision, and optional
//!   ASN community radar warning.
//! - Zero config mutation if all attempts fail or user cancels.

use crate::model::{FixedLineConfig, ProbeReport, StickySessionConfig};
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::sync::Mutex as TokioMutex;
use tokio_util::sync::CancellationToken;

pub const MAX_STICKY_ATTEMPTS: u8 = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedStickyTemplate {
    pub template_username: String,
    pub current_session_id: Option<String>,
    pub matched_pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StickyAttemptRecord {
    pub attempt: u8,
    pub session_id: String,
    pub ok: bool,
    pub exit_ip: Option<String>,
    pub country_code: Option<String>,
    pub asn: Option<String>,
    pub score: u8,
    pub grade: String,
    pub collision_reason: Option<String>,
    pub radar_warning: Option<String>,
    pub accepted: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StickyRollResult {
    pub line_id: String,
    pub matched: bool,
    pub cancelled: bool,
    pub applied_session_id: Option<String>,
    pub applied_exit_ip: Option<String>,
    pub applied_grade: Option<String>,
    pub attempts: Vec<StickyAttemptRecord>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StickyCountdownInfo {
    pub line_id: String,
    pub enabled: bool,
    pub ttl_mins: u32,
    pub remaining_secs: i64,
    pub expiring_soon: bool,
    pub expired: bool,
    pub current_session_id: Option<String>,
}

/// Auto-detects common sticky-session username patterns (`-session-xxx`, `_session-xxx`,
/// `-sid-xxx`, `-sessid-xxx`, or explicit `{session}`).
pub fn detect_sticky_template(username: &str) -> Option<DetectedStickyTemplate> {
    let raw = username.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.contains("{session}") {
        return Some(DetectedStickyTemplate {
            template_username: raw.to_owned(),
            current_session_id: None,
            matched_pattern: "{session}".to_owned(),
        });
    }

    let lower = raw.to_ascii_lowercase();
    for marker in ["-session-", "_session-", "-sessid-", "_sessid-", "-sid-", "_sid-"] {
        if let Some(pos) = lower.find(marker) {
            let val_start = pos + marker.len();
            let rest = &raw[val_start..];
            let val_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric())
                .count();
            if val_len > 0 {
                let current = raw[val_start..val_start + val_len].to_owned();
                let mut tpl = String::with_capacity(raw.len() + 10);
                tpl.push_str(&raw[..val_start]);
                tpl.push_str("{session}");
                tpl.push_str(&raw[val_start + val_len..]);
                return Some(DetectedStickyTemplate {
                    template_username: tpl,
                    current_session_id: Some(current),
                    matched_pattern: marker.to_owned(),
                });
            }
        }
    }
    None
}

pub fn render_sticky_username(template: &str, session_id: &str) -> String {
    if template.contains("{session}") {
        template.replace("{session}", session_id)
    } else {
        format!("{template}-session-{session_id}")
    }
}

pub fn generate_session_id() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..10)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

pub fn grade_rank(grade: &str) -> u8 {
    match grade.trim().to_ascii_uppercase().as_str() {
        "A+" => 6,
        "A" => 5,
        "B+" => 4,
        "B" => 3,
        "C" => 2,
        "D" => 1,
        _ => 0,
    }
}

pub fn grade_meets_target(actual_grade: &str, target_min_grade: &str) -> bool {
    let min_rank = grade_rank(target_min_grade).max(grade_rank("B"));
    grade_rank(actual_grade) >= min_rank
}

pub fn ipv4_slash24(ip: &str) -> Option<String> {
    let parsed: Ipv4Addr = ip.trim().parse().ok()?;
    let o = parsed.octets();
    Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
}

pub fn detect_pool_collision(
    candidate_ip: &str,
    existing_active_ips: &HashSet<String>,
) -> Option<String> {
    let clean = candidate_ip.trim();
    if clean.is_empty() {
        return None;
    }
    if existing_active_ips.contains(clean) {
        return Some(format!("与现有活跃专线完全同 IP ({clean})"));
    }
    if let Some(cand_net) = ipv4_slash24(clean) {
        for other in existing_active_ips {
            if ipv4_slash24(other).as_deref() == Some(cand_net.as_str()) {
                return Some(format!("与现有活跃专线落入同 /24 C 段 ({cand_net})"));
            }
        }
    }
    None
}

pub fn compute_sticky_countdown(
    line_id: &str,
    cfg: &StickySessionConfig,
    now: DateTime<Utc>,
) -> StickyCountdownInfo {
    let ttl_secs = (cfg.ttl_mins.clamp(5, 1440) as i64) * 60;
    let remaining_secs = match cfg.started_at {
        Some(started) => ttl_secs - (now - started).num_seconds(),
        None => ttl_secs,
    };
    StickyCountdownInfo {
        line_id: line_id.to_owned(),
        enabled: cfg.enabled,
        ttl_mins: cfg.ttl_mins,
        remaining_secs,
        expiring_soon: cfg.enabled && remaining_secs > 0 && remaining_secs <= 300,
        expired: cfg.enabled && remaining_secs <= 0,
        current_session_id: cfg.current_session_id.clone(),
    }
}

/// Evaluates whether a single probed sticky candidate satisfies purity, dual-source consistency,
/// pool collision, and country lock constraints.
pub fn evaluate_sticky_candidate(
    line: &FixedLineConfig,
    sticky: &StickySessionConfig,
    report: &ProbeReport,
    other_active_ips: &HashSet<String>,
    radar_warning: Option<&str>,
) -> (bool, Option<String>, String) {
    if !report.ok {
        return (
            false,
            None,
            report
                .error
                .clone()
                .unwrap_or_else(|| "出口探活失败".to_owned()),
        );
    }
    let Some(ip) = report.exit_ip.as_deref() else {
        return (false, None, "未解析到有效出口 IP".to_owned());
    };
    if report.rotation_detected || !report.dual_source_match {
        return (
            false,
            None,
            "检测到双源不一致或瞬时轮换，不适合固定会话".to_owned(),
        );
    }
    if let Some(locked_cc) = line
        .locked_country_code
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        && report.country_code.as_deref().map(|s| s.to_ascii_uppercase())
            != Some(locked_cc.trim().to_ascii_uppercase())
    {
        return (
            false,
            None,
            format!(
                "出口地区 {} 与锁定地区 {} 不符",
                report.country_code.as_deref().unwrap_or("未知"),
                locked_cc
            ),
        );
    }
    if let Some(col) = detect_pool_collision(ip, other_active_ips) {
        return (false, Some(col.clone()), col);
    }
    if let Some(warn) = radar_warning {
        return (false, None, format!("全网 ASN 雷达避坑：{warn}"));
    }
    if !grade_meets_target(&report.grade, &sticky.target_min_grade) {
        return (
            false,
            None,
            format!(
                "纯净度 {} ({}分) 低于目标门槛 {}",
                report.grade, report.score, sticky.target_min_grade
            ),
        );
    }
    (
        true,
        None,
        format!("命中纯净出口 {} ({} · {}分)", ip, report.grade, report.score),
    )
}

pub struct StickyRollCoordinator {
    locks: RwLock<HashMap<String, Arc<TokioMutex<()>>>>,
    cancels: RwLock<HashMap<String, CancellationToken>>,
}

impl Default for StickyRollCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl StickyRollCoordinator {
    pub fn new() -> Self {
        Self {
            locks: RwLock::new(HashMap::new()),
            cancels: RwLock::new(HashMap::new()),
        }
    }

    pub fn line_lock(&self, line_id: &str) -> Arc<TokioMutex<()>> {
        let mut guard = self.locks.write();
        guard
            .entry(line_id.to_owned())
            .or_insert_with(|| Arc::new(TokioMutex::new(())))
            .clone()
    }

    pub fn begin_token(&self, line_id: &str) -> CancellationToken {
        let tok = CancellationToken::new();
        if let Some(old) = self.cancels.write().insert(line_id.to_owned(), tok.clone()) {
            old.cancel();
        }
        tok
    }

    pub fn cancel_line(&self, line_id: &str) -> bool {
        if let Some(tok) = self.cancels.read().get(line_id) {
            tok.cancel();
            true
        } else {
            false
        }
    }

    pub fn clear_token(&self, line_id: &str) {
        self.cancels.write().remove(line_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn detects_common_sticky_username_patterns_and_ignores_plain_users() {
        let d1 = detect_sticky_template("user123-zone-resi-region-us-session-ab99cd-sessTime-30")
            .expect("dash session");
        assert_eq!(
            d1.template_username,
            "user123-zone-resi-region-us-session-{session}-sessTime-30"
        );
        assert_eq!(d1.current_session_id.as_deref(), Some("ab99cd"));

        let d2 = detect_sticky_template("cust_sid-887766").expect("sid");
        assert_eq!(d2.template_username, "cust_sid-{session}");

        let d3 = detect_sticky_template("proxyuser_session-{session}").expect("placeholder");
        assert_eq!(d3.template_username, "proxyuser_session-{session}");

        assert!(detect_sticky_template("static_residential_user_01").is_none());
    }

    #[test]
    fn detects_exact_and_slash24_collisions_and_evaluates_countdown() {
        let mut active = HashSet::new();
        active.insert("198.51.100.12".to_owned());

        assert!(detect_pool_collision("198.51.100.12", &active).is_some());
        assert!(detect_pool_collision("198.51.100.88", &active).is_some());
        assert!(detect_pool_collision("198.51.101.12", &active).is_none());

        assert!(grade_meets_target("A+", "A"));
        assert!(grade_meets_target("A", "A"));
        assert!(!grade_meets_target("B+", "A"));

        let now = Utc::now();
        let cfg = StickySessionConfig {
            enabled: true,
            template_username: "u-session-{session}".to_owned(),
            ttl_mins: 30,
            target_min_grade: "A".to_owned(),
            max_roll_attempts: 6,
            current_session_id: Some("xyz".to_owned()),
            started_at: Some(now - Duration::minutes(27)),
        };
        let cd = compute_sticky_countdown("l1", &cfg, now);
        assert!(cd.expiring_soon);
        assert!(!cd.expired);
        assert!(cd.remaining_secs > 0 && cd.remaining_secs <= 180);
    }
}
