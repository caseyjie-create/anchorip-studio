use crate::storage::data_dir;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;

const SLEEP_GAP_THRESHOLD_SECS: i64 = 15 * 60;
const MAX_SAMPLES_PER_LINE: usize = 2000;
const RECENT_TIMELINE_SLOTS: usize = 36;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthTimelineSlot {
    pub ts: DateTime<Utc>,
    /// `"ok"` | `"drifted"` | `"down"` (never carries raw public IP so privacy mode is safe by construction)
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthSample {
    pub ts: DateTime<Utc>,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub exit_ip: Option<String>,
    pub drifted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WindowMetrics {
    pub sample_count: usize,
    pub ok_count: usize,
    pub uptime_pct: Option<f64>,
    pub avg_latency_ms: Option<u64>,
    pub incident_count: usize,
    pub drift_count: usize,
    pub longest_outage_secs: i64,
    pub observed_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineHealthSummary {
    pub line_id: String,
    pub h24: WindowMetrics,
    pub d7: WindowMetrics,
    pub d30: WindowMetrics,
    pub consecutive_failures: usize,
    #[serde(default)]
    pub earliest_sample_at: Option<DateTime<Utc>>,
    pub last_sample_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub recent_slots: Vec<HealthTimelineSlot>,
}

pub type HealthStore = HashMap<String, Vec<HealthSample>>;

pub fn load_health_store() -> HealthStore {
    let Ok(dir) = data_dir() else {
        return HashMap::new();
    };
    let path = dir.join("health_history.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_health_store(store: &HealthStore) -> anyhow::Result<()> {
    let path = data_dir()?.join("health_history.json");
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string(store)?)?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn record_sample(store: &mut HealthStore, line_id: &str, sample: HealthSample) {
    let list = store.entry(line_id.to_owned()).or_default();
    let needs_sort = list.last().is_some_and(|last| last.ts > sample.ts);
    list.push(sample);
    if needs_sort {
        list.sort_by_key(|s| s.ts);
    }
    // Keep at most 30 days & MAX_SAMPLES_PER_LINE
    let cutoff = Utc::now() - chrono::Duration::days(30);
    list.retain(|s| s.ts >= cutoff);
    if list.len() > MAX_SAMPLES_PER_LINE {
        let drop_n = list.len() - MAX_SAMPLES_PER_LINE;
        list.drain(0..drop_n);
    }
}

pub fn clear_line(store: &mut HealthStore, line_id: &str) {
    store.remove(line_id);
}

pub fn summarize_all(store: &HealthStore, now: DateTime<Utc>) -> HashMap<String, LineHealthSummary> {
    store
        .iter()
        .map(|(id, samples)| (id.clone(), summarize_line(id, samples, now)))
        .collect()
}

pub fn summarize_line(
    line_id: &str,
    samples: &[HealthSample],
    now: DateTime<Utc>,
) -> LineHealthSummary {
    let mut consecutive_failures = 0;
    let mut prev_ts: Option<DateTime<Utc>> = None;
    for s in samples.iter().rev() {
        // Break streak across laptop sleep / offline idle gaps so pre-sleep failures never carry over!
        if let Some(newer) = prev_ts
            && (newer - s.ts).num_seconds() > SLEEP_GAP_THRESHOLD_SECS
        {
            break;
        }
        prev_ts = Some(s.ts);
        if !s.ok || s.drifted {
            consecutive_failures += 1;
        } else {
            break;
        }
    }
    let start_idx = samples.len().saturating_sub(RECENT_TIMELINE_SLOTS);
    let recent_slots: Vec<HealthTimelineSlot> = samples[start_idx..]
        .iter()
        .map(|s| HealthTimelineSlot {
            ts: s.ts,
            status: if s.drifted {
                "drifted".to_owned()
            } else if s.ok {
                "ok".to_owned()
            } else {
                "down".to_owned()
            },
            latency_ms: s.latency_ms,
        })
        .collect();

    LineHealthSummary {
        line_id: line_id.to_owned(),
        h24: compute_window(samples, now - chrono::Duration::hours(24), now),
        d7: compute_window(samples, now - chrono::Duration::days(7), now),
        d30: compute_window(samples, now - chrono::Duration::days(30), now),
        consecutive_failures,
        earliest_sample_at: samples.first().map(|s| s.ts),
        last_sample_at: samples.last().map(|s| s.ts),
        recent_slots,
    }
}

/// Computes window health metrics while strictly excluding computer sleep / offline gaps
/// (> 15 min between samples) from both `observed_secs` and `longest_outage_secs`.
pub fn compute_window(
    samples: &[HealthSample],
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> WindowMetrics {
    let windowed: Vec<&HealthSample> = samples
        .iter()
        .filter(|s| s.ts >= since && s.ts <= now)
        .collect();
    if windowed.is_empty() {
        return WindowMetrics::default();
    }

    let sample_count = windowed.len();
    let ok_count = windowed.iter().filter(|s| s.ok && !s.drifted).count();
    let uptime_pct = Some(((ok_count as f64 / sample_count as f64) * 1000.0).round() / 10.0);

    let latencies: Vec<u64> = windowed
        .iter()
        .filter(|s| s.ok && !s.drifted)
        .filter_map(|s| s.latency_ms)
        .collect();
    let avg_latency_ms = if latencies.is_empty() {
        None
    } else {
        Some(latencies.iter().sum::<u64>() / latencies.len() as u64)
    };

    let mut observed_secs: i64 = 0;
    let mut incident_count: usize = 0;
    let mut drift_count: usize = 0;
    let mut longest_outage_secs: i64 = 0;
    let mut cur_outage_start: Option<DateTime<Utc>> = None;
    let mut fail_streak: usize = 0;
    let mut prev_drift_ip: Option<&str> = None;

    for (idx, s) in windowed.iter().enumerate() {
        if s.drifted {
            let cur_ip = s.exit_ip.as_deref();
            if cur_ip != prev_drift_ip || prev_drift_ip.is_none() {
                drift_count += 1;
                prev_drift_ip = cur_ip;
            }
        } else if s.ok {
            prev_drift_ip = None;
        }

        if idx > 0 {
            let prev = windowed[idx - 1];
            let delta = (s.ts - prev.ts).num_seconds();
            if (0..=SLEEP_GAP_THRESHOLD_SECS).contains(&delta) {
                observed_secs += delta;
            } else {
                // Sleep/unobserved gap: flush any pre-sleep outage up to `prev.ts`,
                // then break continuity so sleep duration itself is never counted!
                if let Some(start) = cur_outage_start.take() {
                    let dur = (prev.ts - start).num_seconds().max(0);
                    if dur > longest_outage_secs {
                        longest_outage_secs = dur;
                    }
                }
                fail_streak = 0;
            }
        }

        if !s.ok || s.drifted {
            fail_streak += 1;
            if fail_streak == 2 {
                // Gatus-style 2 consecutive failures -> confirmed incident
                incident_count += 1;
            }
            if cur_outage_start.is_none() {
                cur_outage_start = Some(s.ts);
            }
        } else {
            if let Some(start) = cur_outage_start.take() {
                let dur = (s.ts - start).num_seconds().max(0);
                if dur > longest_outage_secs {
                    longest_outage_secs = dur;
                }
            }
            fail_streak = 0;
        }
    }

    if let Some(start) = cur_outage_start
        && let Some(last) = windowed.last()
    {
        let dur = (last.ts - start).num_seconds().max(0);
        if dur > longest_outage_secs {
            longest_outage_secs = dur;
        }
    }

    WindowMetrics {
        sample_count,
        ok_count,
        uptime_pct,
        avg_latency_ms,
        incident_count,
        drift_count,
        longest_outage_secs,
        observed_secs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_sleep_gaps_and_counts_gatus_incidents() {
        let base = Utc::now() - chrono::Duration::hours(10);
        let samples = vec![
            HealthSample { ts: base, ok: true, latency_ms: Some(120), exit_ip: Some("203.0.113.1".into()), drifted: false },
            // 6-hour laptop sleep gap -> MUST NOT count into observed_secs or outage
            HealthSample { ts: base + chrono::Duration::hours(6), ok: false, latency_ms: None, exit_ip: None, drifted: false },
            HealthSample { ts: base + chrono::Duration::hours(6) + chrono::Duration::minutes(5), ok: false, latency_ms: None, exit_ip: None, drifted: false },
            HealthSample { ts: base + chrono::Duration::hours(6) + chrono::Duration::minutes(10), ok: true, latency_ms: Some(140), exit_ip: Some("203.0.113.1".into()), drifted: false },
        ];
        let m = compute_window(&samples, base - chrono::Duration::minutes(1), Utc::now());
        assert_eq!(m.sample_count, 4);
        assert_eq!(m.ok_count, 2);
        assert_eq!(m.incident_count, 1);
        assert_eq!(m.observed_secs, 600);
        assert_eq!(m.longest_outage_secs, 600);
        assert_eq!(m.avg_latency_ms, Some(130));

        // Out-of-order concurrent samples sort chronologically and drifted Fail-Closed locks count as unavailable
        let mut store = HealthStore::new();
        record_sample(
            &mut store,
            "l1",
            HealthSample {
                ts: base + chrono::Duration::minutes(4),
                ok: true,
                latency_ms: Some(110),
                exit_ip: Some("198.51.100.9".into()),
                drifted: true,
            },
        );
        record_sample(
            &mut store,
            "l1",
            HealthSample {
                ts: base + chrono::Duration::minutes(1),
                ok: true,
                latency_ms: Some(100),
                exit_ip: Some("203.0.113.1".into()),
                drifted: false,
            },
        );
        let summary = summarize_line("l1", store.get("l1").unwrap(), Utc::now());
        assert_eq!(summary.recent_slots.len(), 2);
        assert_eq!(summary.recent_slots[0].status, "ok");
        assert_eq!(summary.recent_slots[1].status, "drifted");
        assert_eq!(summary.consecutive_failures, 1);
        assert_eq!(summary.h24.ok_count, 1);
        assert_eq!(summary.h24.drift_count, 1);
    }
}
