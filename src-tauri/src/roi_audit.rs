//! Zombie IP Cost-Savings Radar & Monthly ROI Scorecard.
//!
//! Anti-false-positive rule:
//! - A line is flagged as a zombie ONLY when `age_days >= 14 && !standby && enabled && bytes_30d == 0`.
//! - For pre-v1.3 lines missing `created_at`, age falls back to earliest health history sample or
//!   `roi_baseline_at` (stamped on first v1.3 launch), preventing Day-1 upgrade false positives.
//! - `$/GB` is computed ONLY when `bytes_30d >= 10 MiB` to avoid absurd division artifacts.

use crate::health::LineHealthSummary;
use crate::model::FixedLineConfig;
use crate::traffic_ledger::TrafficLedgerSnapshot;
use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const ZOMBIE_MIN_AGE_DAYS: i64 = 14;
const COST_PER_GB_MIN_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB floor

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineRoiAuditItem {
    pub line_id: String,
    pub line_name: String,
    pub provider_name: Option<String>,
    pub standby: bool,
    pub enabled: bool,
    pub age_days: i64,
    pub bytes_30d: u64,
    pub uptime_30d_pct: Option<f64>,
    pub monthly_cost_usd: Option<f64>,
    pub cost_per_gb_usd: Option<f64>,
    pub is_zombie: bool,
    pub recommendation: String, // "zombie_release" | "low_uptime" | "high_value" | "healthy" | "standby" | "new_line"
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortfolioRoiSummary {
    pub total_monthly_cost_usd: f64,
    pub zombie_count: usize,
    pub zombie_monthly_waste_usd: f64,
    pub items: Vec<LineRoiAuditItem>,
    pub computed_at: DateTime<Utc>,
}

pub fn compute_portfolio_roi(
    lines: &[FixedLineConfig],
    ledger: &TrafficLedgerSnapshot,
    health: &HashMap<String, LineHealthSummary>,
    roi_baseline_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> PortfolioRoiSummary {
    let monthly_bytes_by_line: HashMap<&str, u64> = ledger
        .monthly
        .by_line
        .iter()
        .map(|e| (e.key.as_str(), e.total_bytes))
        .collect();

    let mut total_monthly_cost = 0.0f64;
    let mut zombie_count = 0usize;
    let mut zombie_waste = 0.0f64;
    let mut items = Vec::with_capacity(lines.len());

    for line in lines {
        let cost = line.monthly_cost_usd.filter(|c| c.is_finite() && *c > 0.0);
        if let Some(c) = cost {
            total_monthly_cost += c;
        }

        let earliest_health_ts = health
            .get(&line.id)
            .and_then(|h| h.earliest_sample_at.or_else(|| h.recent_slots.first().map(|s| s.ts)));
        let fallback_origin = match (earliest_health_ts, roi_baseline_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let eff_origin = line.created_at.or(fallback_origin).unwrap_or(now);
        let age_days = (now - eff_origin).num_days().max(0);

        let cur_month_bytes = monthly_bytes_by_line.get(line.id.as_str()).copied().unwrap_or(0);
        // Align day-of-month with the ledger's local-timezone rollover (`daily.period_key = YYYY-MM-DD`)
        // so UTC+8 (00:00–07:59 on the 1st) never triggers false zombies and UTC-x never double-counts,
        // and only fold `prev_monthly_by_line` when its period key is the immediately preceding month.
        let ledger_day_of_month = ledger
            .daily
            .period_key
            .strip_prefix(&format!("{}-", ledger.monthly.period_key))
            .and_then(|d| d.parse::<u32>().ok())
            .filter(|&d| (1..=31).contains(&d))
            .unwrap_or_else(|| now.day());
        let prev_month_valid = match ledger.prev_monthly_period_key.as_deref() {
            Some(pk) => crate::traffic_ledger::is_immediately_previous_month(
                pk,
                &ledger.monthly.period_key,
            ),
            None => !ledger.prev_monthly_by_line.is_empty(),
        };
        let bytes_30d = if ledger_day_of_month <= (ZOMBIE_MIN_AGE_DAYS as u32) && prev_month_valid {
            cur_month_bytes.saturating_add(
                ledger
                    .prev_monthly_by_line
                    .get(&line.id)
                    .copied()
                    .unwrap_or(0),
            )
        } else {
            cur_month_bytes
        };
        let uptime_30d_pct = health.get(&line.id).and_then(|h| h.d30.uptime_pct);

        let cost_per_gb_usd = match cost {
            Some(c) if bytes_30d >= COST_PER_GB_MIN_BYTES => {
                let gb = bytes_30d as f64 / (1024.0 * 1024.0 * 1024.0);
                Some((c / gb * 100.0).round() / 100.0)
            }
            _ => None,
        };

        let is_zombie =
            age_days >= ZOMBIE_MIN_AGE_DAYS && !line.standby && line.enabled && bytes_30d == 0;
        if is_zombie {
            zombie_count += 1;
            if let Some(c) = cost {
                zombie_waste += c;
            }
        }

        let (recommendation, reason) = if line.standby {
            ("standby", "热备池预留专线（不计入闲置浪费）".to_owned())
        } else if is_zombie {
            (
                "zombie_release",
                format!(
                    "已运行 {} 天但本月零流量，建议到期不续费以省下 {}",
                    age_days,
                    cost.map(|c| format!("${c:.2}/月")).unwrap_or_else(|| "月租".to_owned())
                ),
            )
        } else if age_days < ZOMBIE_MIN_AGE_DAYS && bytes_30d == 0 {
            (
                "new_line",
                format!("刚启用 {} 天，继续观察中（满 14 天 0 流量才标僵尸）", age_days),
            )
        } else if let Some(up) = uptime_30d_pct
            && up < 95.0
        {
            (
                "low_uptime",
                format!("近30天有效可用率仅 {:.1}%，建议联系服务商排查或换段", up),
            )
        } else if bytes_30d >= 500 * 1024 * 1024 && uptime_30d_pct.unwrap_or(100.0) >= 99.0 {
            ("high_value", "高活跃且稳定在线，性价比优秀，建议续费保留".to_owned())
        } else {
            ("healthy", "运行正常".to_owned())
        };

        items.push(LineRoiAuditItem {
            line_id: line.id.clone(),
            line_name: line.name.clone(),
            provider_name: line.provider_name.clone(),
            standby: line.standby,
            enabled: line.enabled,
            age_days,
            bytes_30d,
            uptime_30d_pct,
            monthly_cost_usd: cost,
            cost_per_gb_usd,
            is_zombie,
            recommendation: recommendation.to_owned(),
            reason,
        });
    }

    PortfolioRoiSummary {
        total_monthly_cost_usd: (total_monthly_cost * 100.0).round() / 100.0,
        zombie_count,
        zombie_monthly_waste_usd: (zombie_waste * 100.0).round() / 100.0,
        items,
        computed_at: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProtectionMode;
    use crate::traffic_ledger::{TrafficLedgerEntry, TrafficPeriodView};
    use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};
    use chrono::Duration;

    fn mk_line(id: &str, standby: bool, created_at: Option<DateTime<Utc>>, cost: Option<f64>) -> FixedLineConfig {
        FixedLineConfig {
            id: id.to_owned(),
            name: id.to_owned(),
            region_tag: "US".to_owned(),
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
            protection_mode: ProtectionMode::AlertOnly,
            locked_ip: None,
            locked_country_code: None,
            provider_name: Some("IPDeep".to_owned()),
            expires_at: None,
            monthly_cost_usd: cost,
            daily_traffic_limit_mb: None,
            pause_on_traffic_limit: true,
            billing_cycle_limit_gb: None,
            billing_cycle_reset_day: None,
            pause_on_cycle_limit: true,
            tags: Vec::new(),
            standby,
            domain_guard: anchor_gateway::LineDomainGuard::default(),
            sticky_session: None,
            auto_failover_standby: false,
            failover_consecutive_threshold: 3,
            created_at,
            note: String::new(),
        }
    }

    #[test]
    fn zombie_detection_protects_new_lines_standby_and_upgrade_day1_and_caps_cost_per_gb() {
        let now = Utc::now();
        let lines = vec![
            mk_line("new_3d", false, Some(now - Duration::days(3)), Some(5.0)),
            mk_line("upgrade_day1", false, None, Some(5.0)),
            mk_line("standby_30d", true, Some(now - Duration::days(30)), Some(4.0)),
            mk_line("zombie_20d", false, Some(now - Duration::days(20)), Some(6.0)),
            mk_line("tiny_2mb", false, Some(now - Duration::days(20)), Some(6.0)),
            mk_line("active_2gb", false, Some(now - Duration::days(20)), Some(6.0)),
        ];
        let ledger = TrafficLedgerSnapshot {
            daily: TrafficPeriodView::default(),
            monthly: TrafficPeriodView {
                period_key: "2026-12".to_owned(),
                by_line: vec![
                    TrafficLedgerEntry {
                        key: "tiny_2mb".to_owned(),
                        label: "tiny_2mb".to_owned(),
                        bytes_up: 1024 * 1024,
                        bytes_down: 1024 * 1024,
                        total_bytes: 2 * 1024 * 1024,
                        connections: 3,
                    },
                    TrafficLedgerEntry {
                        key: "active_2gb".to_owned(),
                        label: "active_2gb".to_owned(),
                        bytes_up: 512 * 1024 * 1024,
                        bytes_down: 1536 * 1024 * 1024,
                        total_bytes: 2 * 1024 * 1024 * 1024,
                        connections: 200,
                    },
                ],
                ..TrafficPeriodView::default()
            },
            prev_monthly_period_key: None,
            prev_monthly_by_line: HashMap::new(),
            updated_at: now,
        };

        let summary = compute_portfolio_roi(&lines, &ledger, &HashMap::new(), Some(now), now);
        assert_eq!(summary.zombie_count, 1);
        assert!((summary.zombie_monthly_waste_usd - 6.0).abs() < 0.01);

        let by_id: HashMap<&str, &LineRoiAuditItem> = summary
            .items
            .iter()
            .map(|i| (i.line_id.as_str(), i))
            .collect();
        assert!(!by_id["new_3d"].is_zombie);
        assert!(!by_id["upgrade_day1"].is_zombie);
        assert!(!by_id["standby_30d"].is_zombie);
        assert!(by_id["zombie_20d"].is_zombie);
        assert!(by_id["tiny_2mb"].cost_per_gb_usd.is_none(), "< 10 MB must omit $/GB");
        assert_eq!(by_id["active_2gb"].cost_per_gb_usd, Some(3.0));
    }

    #[test]
    fn early_month_rollover_folds_previous_month_traffic_to_prevent_day1_false_zombies() {
        use chrono::TimeZone;
        let dec1 = Utc.with_ymd_and_hms(2026, 12, 1, 1, 0, 0).unwrap();
        let lines = vec![mk_line(
            "active_prev_month",
            false,
            Some(dec1 - Duration::days(45)),
            Some(8.0),
        )];
        let mut prev_monthly_by_line = HashMap::new();
        prev_monthly_by_line.insert("active_prev_month".to_owned(), 500 * 1024 * 1024);

        let ledger = TrafficLedgerSnapshot {
            daily: TrafficPeriodView {
                period_key: "2026-12-01".to_owned(),
                ..TrafficPeriodView::default()
            },
            monthly: TrafficPeriodView {
                period_key: "2026-12".to_owned(),
                by_line: Vec::new(),
                ..TrafficPeriodView::default()
            },
            prev_monthly_period_key: Some("2026-11".to_owned()),
            prev_monthly_by_line: prev_monthly_by_line.clone(),
            updated_at: dec1,
        };

        let summary = compute_portfolio_roi(&lines, &ledger, &HashMap::new(), Some(dec1 - Duration::days(45)), dec1);
        assert_eq!(summary.zombie_count, 0);
        assert!(!summary.items[0].is_zombie);
        assert_eq!(summary.items[0].bytes_30d, 500 * 1024 * 1024);

        // Skipping a full month (Oct -> Dec) must NOT fold 2-month-old October bytes into December!
        let stale_ledger = TrafficLedgerSnapshot {
            prev_monthly_period_key: Some("2026-10".to_owned()),
            ..ledger
        };
        let stale_summary =
            compute_portfolio_roi(&lines, &stale_ledger, &HashMap::new(), Some(dec1 - Duration::days(45)), dec1);
        assert_eq!(stale_summary.zombie_count, 1);
        assert!(stale_summary.items[0].is_zombie);
        assert_eq!(stale_summary.items[0].bytes_30d, 0);
    }
}
