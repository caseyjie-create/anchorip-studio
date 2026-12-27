use crate::storage;
use anchor_gateway::ConnectionRecord;
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::time::{Duration, Instant};

const LEDGER_FILENAME: &str = "traffic_ledger.json";
const MAX_DOMAIN_BUCKETS: usize = 200;
const MAX_PROCESS_BUCKETS: usize = 100;
const MAX_LINE_BUCKETS: usize = 64;
const MAX_SEEN_CONN_WATERMARKS: usize = 4096;
const DISK_FLUSH_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawBucket {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub bytes_up: u64,
    #[serde(default)]
    pub bytes_down: u64,
    #[serde(default)]
    pub connections: u64,
}

impl RawBucket {
    pub fn total(&self) -> u64 {
        self.bytes_up.saturating_add(self.bytes_down)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeriodLedgerStore {
    #[serde(default)]
    pub period_key: String,
    #[serde(default)]
    pub bytes_up: u64,
    #[serde(default)]
    pub bytes_down: u64,
    #[serde(default)]
    pub total_connections: u64,
    #[serde(default)]
    pub blocked_count: u64,
    #[serde(default)]
    pub domains: HashMap<String, RawBucket>,
    #[serde(default)]
    pub processes: HashMap<String, RawBucket>,
    #[serde(default)]
    pub lines: HashMap<String, RawBucket>,
}

impl PeriodLedgerStore {
    fn reset_to_key(&mut self, next_key: String) {
        *self = Self {
            period_key: next_key,
            ..Self::default()
        };
    }

    fn ensure_period(&mut self, expected_key: &str) -> bool {
        if self.period_key != expected_key {
            self.reset_to_key(expected_key.to_owned());
            true
        } else {
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_traffic(
        &mut self,
        line_id: &str,
        line_name: &str,
        domain: Option<&str>,
        process: &str,
        delta_up: u64,
        delta_down: u64,
        is_new_conn: bool,
    ) {
        self.bytes_up = self.bytes_up.saturating_add(delta_up);
        self.bytes_down = self.bytes_down.saturating_add(delta_down);
        if is_new_conn {
            self.total_connections = self.total_connections.saturating_add(1);
        }

        upsert_bounded_bucket(
            &mut self.lines,
            MAX_LINE_BUCKETS,
            line_id,
            line_name,
            delta_up,
            delta_down,
            is_new_conn,
        );

        if let Some(d) = domain.filter(|s| !s.is_empty()) {
            upsert_bounded_bucket(
                &mut self.domains,
                MAX_DOMAIN_BUCKETS,
                d,
                d,
                delta_up,
                delta_down,
                is_new_conn,
            );
        }

        if !process.is_empty() {
            upsert_bounded_bucket(
                &mut self.processes,
                MAX_PROCESS_BUCKETS,
                process,
                process,
                delta_up,
                delta_down,
                is_new_conn,
            );
        }
    }

    fn to_view(&self, top_domains_limit: usize, top_processes_limit: usize) -> TrafficPeriodView {
        TrafficPeriodView {
            period_key: self.period_key.clone(),
            bytes_up: self.bytes_up,
            bytes_down: self.bytes_down,
            total_bytes: self.bytes_up.saturating_add(self.bytes_down),
            total_connections: self.total_connections,
            blocked_count: self.blocked_count,
            top_domains: sorted_entries(&self.domains, top_domains_limit),
            top_processes: sorted_entries(&self.processes, top_processes_limit),
            by_line: sorted_entries(&self.lines, MAX_LINE_BUCKETS),
        }
    }
}

fn upsert_bounded_bucket(
    map: &mut HashMap<String, RawBucket>,
    max_keys: usize,
    key: &str,
    label: &str,
    delta_up: u64,
    delta_down: u64,
    is_new_conn: bool,
) {
    if let Some(entry) = map.get_mut(key) {
        if !label.is_empty() {
            entry.label = label.to_owned();
        }
        entry.bytes_up = entry.bytes_up.saturating_add(delta_up);
        entry.bytes_down = entry.bytes_down.saturating_add(delta_down);
        if is_new_conn {
            entry.connections = entry.connections.saturating_add(1);
        }
        return;
    }

    if map.len() >= max_keys
        && let Some(smallest_key) = map
            .iter()
            .min_by_key(|(_, b)| (b.total(), b.connections))
            .map(|(k, _)| k.clone())
    {
        map.remove(&smallest_key);
    }

    map.insert(
        key.to_owned(),
        RawBucket {
            label: label.to_owned(),
            bytes_up: delta_up,
            bytes_down: delta_down,
            connections: u64::from(is_new_conn),
        },
    );
}

fn sorted_entries(map: &HashMap<String, RawBucket>, limit: usize) -> Vec<TrafficLedgerEntry> {
    let mut rows: Vec<TrafficLedgerEntry> = map
        .iter()
        .filter(|(_, b)| b.total() > 0 || b.connections > 0)
        .map(|(k, b)| TrafficLedgerEntry {
            key: k.clone(),
            label: if b.label.is_empty() {
                k.clone()
            } else {
                b.label.clone()
            },
            bytes_up: b.bytes_up,
            bytes_down: b.bytes_down,
            total_bytes: b.total(),
            connections: b.connections,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.connections.cmp(&a.connections))
            .then_with(|| a.key.cmp(&b.key))
    });
    rows.truncate(limit);
    rows
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrafficLedgerDisk {
    #[serde(default)]
    daily: PeriodLedgerStore,
    #[serde(default)]
    monthly: PeriodLedgerStore,
    #[serde(default)]
    prev_monthly_period_key: Option<String>,
    #[serde(default)]
    prev_monthly_by_line: HashMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficLedgerEntry {
    pub key: String,
    pub label: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub total_bytes: u64,
    pub connections: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficPeriodView {
    pub period_key: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub total_bytes: u64,
    pub total_connections: u64,
    pub blocked_count: u64,
    pub top_domains: Vec<TrafficLedgerEntry>,
    pub top_processes: Vec<TrafficLedgerEntry>,
    pub by_line: Vec<TrafficLedgerEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficLedgerSnapshot {
    pub daily: TrafficPeriodView,
    pub monthly: TrafficPeriodView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_monthly_period_key: Option<String>,
    #[serde(default)]
    pub prev_monthly_by_line: HashMap<String, u64>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Default)]
struct ConnWatermark {
    up: u64,
    down: u64,
    counted_daily: bool,
    counted_monthly: bool,
}

pub struct TrafficLedgerState {
    disk: TrafficLedgerDisk,
    seen_watermarks: HashMap<String, ConnWatermark>,
    seen_order: VecDeque<String>,
    dirty: bool,
    last_flushed: Instant,
}

impl TrafficLedgerState {
    pub fn load() -> Self {
        let mut disk: TrafficLedgerDisk = storage::data_dir()
            .ok()
            .map(|dir| dir.join(LEDGER_FILENAME))
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();

        let (day_key, month_key) = current_period_keys();
        let mut dirty = false;
        if disk.daily.ensure_period(&day_key) {
            dirty = true;
        }
        if disk.monthly.period_key != month_key {
            if is_immediately_previous_month(&disk.monthly.period_key, &month_key) {
                disk.prev_monthly_period_key = Some(disk.monthly.period_key.clone());
                disk.prev_monthly_by_line = disk
                    .monthly
                    .lines
                    .iter()
                    .map(|(k, b)| (k.clone(), b.total()))
                    .collect();
            } else {
                disk.prev_monthly_period_key = None;
                disk.prev_monthly_by_line.clear();
            }
            disk.monthly.ensure_period(&month_key);
            dirty = true;
        }

        let mut st = Self {
            disk,
            seen_watermarks: HashMap::with_capacity(512),
            seen_order: VecDeque::with_capacity(512),
            dirty,
            last_flushed: Instant::now(),
        };
        if st.dirty {
            st.flush_now();
        }
        st
    }

    #[cfg(test)]
    fn new_in_memory(day_key: &str, month_key: &str) -> Self {
        let mut disk = TrafficLedgerDisk::default();
        disk.daily.ensure_period(day_key);
        disk.monthly.ensure_period(month_key);
        Self {
            disk,
            seen_watermarks: HashMap::new(),
            seen_order: VecDeque::new(),
            dirty: false,
            last_flushed: Instant::now(),
        }
    }

    pub fn harvest(&mut self, connections: &[ConnectionRecord]) {
        let (day_key, month_key) = current_period_keys();
        self.harvest_for_periods(connections, &day_key, &month_key);
        if self.dirty && self.last_flushed.elapsed() >= DISK_FLUSH_INTERVAL {
            self.flush_now();
        }
    }

    fn harvest_for_periods(
        &mut self,
        connections: &[ConnectionRecord],
        day_key: &str,
        month_key: &str,
    ) {
        if self.disk.daily.ensure_period(day_key) {
            for wm in self.seen_watermarks.values_mut() {
                wm.counted_daily = false;
            }
            self.dirty = true;
        }
        if self.disk.monthly.period_key != month_key {
            if is_immediately_previous_month(&self.disk.monthly.period_key, month_key) {
                self.disk.prev_monthly_period_key = Some(self.disk.monthly.period_key.clone());
                self.disk.prev_monthly_by_line = self
                    .disk
                    .monthly
                    .lines
                    .iter()
                    .map(|(k, b)| (k.clone(), b.total()))
                    .collect();
            } else {
                self.disk.prev_monthly_period_key = None;
                self.disk.prev_monthly_by_line.clear();
            }
            self.disk.monthly.ensure_period(month_key);
            for wm in self.seen_watermarks.values_mut() {
                wm.counted_monthly = false;
            }
            self.dirty = true;
        }

        let live_ids: HashSet<&str> = connections.iter().map(|c| c.id.as_str()).collect();

        for c in connections {
            let prev = self.seen_watermarks.get(&c.id).copied();
            let was_seen = prev.is_some();
            let wm = prev.unwrap_or_default();
            let delta_up = c.bytes_up.saturating_sub(wm.up);
            let delta_down = c.bytes_down.saturating_sub(wm.down);
            let has_delta = delta_up > 0 || delta_down > 0;

            // Idle closed records from a previous day sitting in the buffer must not be re-counted
            // on the new day unless they are brand-new unseen connections or transferred new bytes.
            if was_seen && !has_delta {
                continue;
            }

            let is_blocked =
                c.inbound_protocol == "blocked" || c.inbound_protocol == "guard-blocked";
            let mut next_daily_counted = wm.counted_daily;
            let mut next_monthly_counted = wm.counted_monthly;

            if is_blocked {
                if !wm.counted_daily {
                    self.disk.daily.blocked_count =
                        self.disk.daily.blocked_count.saturating_add(1);
                    next_daily_counted = true;
                    self.dirty = true;
                }
                if !wm.counted_monthly {
                    self.disk.monthly.blocked_count =
                        self.disk.monthly.blocked_count.saturating_add(1);
                    next_monthly_counted = true;
                    self.dirty = true;
                }
            } else {
                let domain = normalize_ledger_host(&c.target_host);
                let proc_name = normalize_process_name(c.client_process.as_deref());
                let is_new_daily = !wm.counted_daily;
                let is_new_monthly = !wm.counted_monthly;
                self.disk.daily.add_traffic(
                    &c.line_id,
                    &c.line_name,
                    domain.as_deref(),
                    &proc_name,
                    delta_up,
                    delta_down,
                    is_new_daily,
                );
                self.disk.monthly.add_traffic(
                    &c.line_id,
                    &c.line_name,
                    domain.as_deref(),
                    &proc_name,
                    delta_up,
                    delta_down,
                    is_new_monthly,
                );
                next_daily_counted = true;
                next_monthly_counted = true;
                self.dirty = true;
            }

            if !was_seen {
                self.seen_order.push_back(c.id.clone());
            }
            self.seen_watermarks.insert(
                c.id.clone(),
                ConnWatermark {
                    up: c.bytes_up,
                    down: c.bytes_down,
                    counted_daily: next_daily_counted,
                    counted_monthly: next_monthly_counted,
                },
            );
        }

        self.trim_watermarks_preserving_live(&live_ids);
    }

    fn trim_watermarks_preserving_live(&mut self, live_ids: &HashSet<&str>) {
        let mut attempts = self.seen_order.len();
        while self.seen_order.len() > MAX_SEEN_CONN_WATERMARKS && attempts > 0 {
            attempts -= 1;
            let Some(candidate) = self.seen_order.pop_front() else {
                break;
            };
            if live_ids.contains(candidate.as_str()) {
                // Keep watermark for any connection still in the gateway buffer so long-lived
                // active downloads/streams never lose their byte baseline and double-count.
                self.seen_order.push_back(candidate);
            } else {
                self.seen_watermarks.remove(&candidate);
            }
        }
    }

    pub fn reset(&mut self, scope: &str, active_conns: &[ConnectionRecord]) -> TrafficLedgerSnapshot {
        let (day_key, month_key) = current_period_keys();
        let daily_only = scope.eq_ignore_ascii_case("daily");
        if daily_only {
            self.disk.daily.reset_to_key(day_key);
            for wm in self.seen_watermarks.values_mut() {
                wm.counted_daily = false;
            }
        } else {
            self.disk.daily.reset_to_key(day_key);
            self.disk.monthly.reset_to_key(month_key);
            self.disk.prev_monthly_by_line.clear();
            for wm in self.seen_watermarks.values_mut() {
                wm.counted_daily = false;
                wm.counted_monthly = false;
            }
        }
        let live_ids: HashSet<&str> = active_conns.iter().map(|c| c.id.as_str()).collect();
        // Snapshot current byte baseline of existing connections so resetting the ledger doesn't
        // re-attribute pre-reset bytes, while setting `counted_* = false` on active tunnels so any
        // subsequent post-reset transfer registers `1` connection cleanly.
        for c in active_conns {
            let prev_monthly = self
                .seen_watermarks
                .get(&c.id)
                .is_some_and(|w| w.counted_monthly);
            if !self.seen_watermarks.contains_key(&c.id) {
                self.seen_order.push_back(c.id.clone());
            }
            self.seen_watermarks.insert(
                c.id.clone(),
                ConnWatermark {
                    up: c.bytes_up,
                    down: c.bytes_down,
                    counted_daily: !c.active,
                    counted_monthly: if daily_only { prev_monthly } else { !c.active },
                },
            );
        }
        self.trim_watermarks_preserving_live(&live_ids);
        self.dirty = true;
        self.flush_now();
        self.snapshot()
    }

    pub fn snapshot(&self) -> TrafficLedgerSnapshot {
        TrafficLedgerSnapshot {
            daily: self.disk.daily.to_view(20, 15),
            monthly: self.disk.monthly.to_view(20, 15),
            prev_monthly_period_key: self.disk.prev_monthly_period_key.clone(),
            prev_monthly_by_line: self.disk.prev_monthly_by_line.clone(),
            updated_at: Utc::now(),
        }
    }

    pub fn flush_if_dirty(&mut self) {
        if self.dirty {
            self.flush_now();
        }
    }

    fn flush_now(&mut self) {
        if let Ok(dir) = storage::data_dir() {
            let path = dir.join(LEDGER_FILENAME);
            let tmp = path.with_extension("json.tmp");
            if let Ok(text) = serde_json::to_string_pretty(&self.disk)
                && fs::write(&tmp, text).is_ok()
            {
                if path.exists() {
                    let _ = fs::remove_file(&path);
                }
                let _ = fs::rename(&tmp, &path);
            }
        }
        self.dirty = false;
        self.last_flushed = Instant::now();
    }
}

fn current_period_keys() -> (String, String) {
    let now = Local::now();
    (
        now.format("%Y-%m-%d").to_string(),
        now.format("%Y-%m").to_string(),
    )
}

/// Returns true iff `prev_ym` (`YYYY-MM`) is the exact calendar month immediately preceding `cur_ym`.
pub(crate) fn is_immediately_previous_month(prev_ym: &str, cur_ym: &str) -> bool {
    let parse_ym = |s: &str| -> Option<(i32, u32)> {
        let (y, m) = s.trim().split_once('-')?;
        let yr: i32 = y.parse().ok()?;
        let mo: u32 = m.parse().ok()?;
        if (1..=12).contains(&mo) {
            Some((yr, mo))
        } else {
            None
        }
    };
    let (Some((py, pm)), Some((cy, cm))) = (parse_ym(prev_ym), parse_ym(cur_ym)) else {
        return false;
    };
    if cm == 1 {
        py == cy - 1 && pm == 12
    } else {
        py == cy && pm == cm - 1
    }
}

fn normalize_ledger_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.starts_with('(') {
        return None;
    }
    let unbracketed = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if trimmed.matches(':').count() == 1 {
        trimmed.split(':').next().unwrap_or(&trimmed)
    } else {
        &trimmed
    };
    let clean = unbracketed.trim();
    if clean.is_empty() || clean == "127.0.0.1" || clean == "localhost" || clean == "::1" {
        return None;
    }
    Some(clean.to_owned())
}

fn normalize_process_name(raw: Option<&str>) -> String {
    let s = raw.unwrap_or("local").trim();
    if s.is_empty() {
        return "local".to_owned();
    }
    s.rsplit(['\\', '/'])
        .next()
        .unwrap_or(s)
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_conn(id: &str, host: &str, proc_name: &str, up: u64, down: u64) -> ConnectionRecord {
        ConnectionRecord {
            id: id.to_owned(),
            line_id: "line_us".to_owned(),
            line_name: "US Static".to_owned(),
            target_host: host.to_owned(),
            target_port: 443,
            inbound_protocol: "https-connect".to_owned(),
            client_pid: Some(1000),
            client_process: Some(proc_name.to_owned()),
            bytes_up: up,
            bytes_down: down,
            up_bps: 0,
            down_bps: 0,
            started_at: Utc::now(),
            closed_at: None,
            active: true,
            via_upstream: None,
            error: None,
        }
    }

    #[test]
    fn incremental_harvest_never_double_counts_active_tunnels_and_rolls_daily_period() {
        let mut st = TrafficLedgerState::new_in_memory("2026-12-26", "2026-12");

        // Tick 1: active connection transferred 300 B
        st.harvest_for_periods(
            &[sample_conn("c1", "x.com", "C:\\Program Files\\Google\\Chrome\\chrome.exe", 100, 200)],
            "2026-12-26",
            "2026-12",
        );
        let snap1 = st.snapshot();
        assert_eq!(snap1.daily.total_bytes, 300);
        assert_eq!(snap1.daily.total_connections, 1);
        assert_eq!(snap1.daily.top_domains[0].key, "x.com");
        assert_eq!(snap1.daily.top_processes[0].key, "chrome.exe");

        // Tick 2: same connection c1 grew to (400, 1100) = 1500 total -> delta must be +1200, connections stays 1!
        st.harvest_for_periods(
            &[sample_conn("c1", "x.com", "chrome.exe", 400, 1100)],
            "2026-12-26",
            "2026-12",
        );
        let snap2 = st.snapshot();
        assert_eq!(snap2.daily.total_bytes, 1500);
        assert_eq!(snap2.monthly.total_bytes, 1500);
        assert_eq!(snap2.daily.total_connections, 1);

        // Next day rollover within same month: daily resets, monthly retains 1500 + adds new delta!
        // Also verify cross-midnight continuation on `c1` counts `1` connection in new day without adding `1` extra monthly connection!
        st.harvest_for_periods(
            &[
                sample_conn("c1", "x.com", "chrome.exe", 500, 1400),
                sample_conn("c2", "claude.ai", "claude.exe", 250, 750),
            ],
            "2026-12-27",
            "2026-12",
        );
        let snap3 = st.snapshot();
        assert_eq!(snap3.daily.period_key, "2026-12-27");
        assert_eq!(snap3.daily.total_bytes, 1400);
        assert_eq!(
            snap3.daily.total_connections, 2,
            "cross-midnight active connection c1 + new c2 must register 2 daily connections"
        );
        assert_eq!(snap3.monthly.total_bytes, 2900);
        assert_eq!(
            snap3.monthly.total_connections, 2,
            "c1 must NOT double-increment monthly connections across midnight"
        );

        // Watermark churn test: 4105 short connections must NEVER evict still-live `c1` and double-count!
        let mut burst = Vec::with_capacity(4106);
        burst.push(sample_conn("c1", "x.com", "chrome.exe", 500, 1500)); // +100 B delta only!
        for i in 0..4105 {
            let mut short = sample_conn(&format!("short_{i}"), "cdn.example.com", "node.exe", 10, 10);
            short.active = false;
            burst.push(short);
        }
        st.harvest_for_periods(&burst, "2026-12-27", "2026-12");
        // Next tick with only live `c1` (no further byte growth) must add ZERO duplicate bytes!
        st.harvest_for_periods(
            &[sample_conn("c1", "x.com", "chrome.exe", 500, 1500)],
            "2026-12-27",
            "2026-12",
        );
        let snap4 = st.snapshot();
        let x_entry = snap4
            .monthly
            .top_domains
            .iter()
            .find(|e| e.key == "x.com")
            .unwrap();
        assert_eq!(
            x_entry.total_bytes, 2000,
            "long-lived active connection c1 must never double-count after >4096 watermark churn"
        );
    }
}
