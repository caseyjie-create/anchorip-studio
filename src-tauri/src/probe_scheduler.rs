use super::{
    AppState, FixedLineConfig, GuardEvent, HealthSample, ProbeReport, ProtectionMode,
    commit_sentinel, health, maybe_submit_asn_radar_pulse, probe, same_probe_target, storage,
};
use std::sync::{
    Arc,
    atomic::{AtomicU8, AtomicUsize, Ordering},
};
use tokio::{
    sync::Semaphore,
    task::JoinSet,
    time::{Duration, Instant, sleep_until},
};

#[derive(Clone, Copy)]
struct Schedule {
    width: usize,
    start_window: Option<Duration>,
}

// A fixed worker pool would multiply the guard gap when earlier lines time out.
// Stagger starts, then admit overdue checks even if all earlier requests are slow.
const FULL: Schedule = Schedule {
    width: 8,
    start_window: Some(Duration::from_millis(500)),
};
const LIGHT: Schedule = Schedule {
    width: 16,
    start_window: Some(Duration::from_millis(250)),
};
// Missing and changed exits previously underwent sequential full checks.
const RECOVERY: Schedule = Schedule {
    width: 4,
    start_window: None,
};

async fn dispatch<T, R, F>(plan: Schedule, jobs: Vec<T>, start: impl Fn(T) -> F) -> Vec<R>
where
    F: Future<Output = R> + Send + 'static,
    R: Send + 'static,
{
    let mut tasks = JoinSet::new();
    let mut results = Vec::new();
    let mut queue = jobs.into_iter();
    let waves = queue.len().saturating_sub(1) / plan.width;
    let spacing = plan
        .start_window
        .map(|window| (window / waves.max(1) as u32).min(Duration::from_millis(100)))
        .unwrap_or_default();
    let mut next_wave = Instant::now() + spacing;
    let mut limit = plan.width;
    loop {
        while tasks.len() < limit {
            let Some(job) = queue.next() else { break };
            tasks.spawn(start(job));
        }
        if tasks.is_empty() {
            break;
        }
        tokio::select! {
            result = tasks.join_next() => {
                if let Some(Ok(value)) = result {
                    results.push(value);
                }
            }
            _ = sleep_until(next_wave), if queue.len() > 0 && plan.start_window.is_some() => {
                limit += plan.width;
                next_wave += spacing;
            }
        }
    }
    results
}

const REPORTS: u8 = 1;
const HEALTH: u8 = 2;
static DIRTY_BATCHES: AtomicUsize = AtomicUsize::new(0);

struct Batch {
    state: Arc<AppState>,
    epoch: u64,
    changes: AtomicU8,
    secondary: Semaphore,
}

fn flush(state: &AppState, changes: u8) {
    // Persist the latest shared stores under their locks, never an earlier batch snapshot.
    if changes & REPORTS != 0 {
        let _ = storage::save_probes(&state.probes.read());
    }
    if changes & HEALTH != 0 {
        // Health persistence has a single temporary path shared with manual probes.
        let _ = health::save_health_store(&state.health.write());
    }
}

pub(super) fn flush_on_exit(state: &AppState) {
    if DIRTY_BATCHES.load(Ordering::SeqCst) != 0 {
        flush(state, REPORTS | HEALTH);
    }
}

// The last worker also flushes completed samples if the caller cancels during a batch.
impl Drop for Batch {
    fn drop(&mut self) {
        let changes = *self.changes.get_mut();
        if changes != 0 {
            flush(&self.state, changes);
            DIRTY_BATCHES.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Batch {
    fn new(state: &Arc<AppState>, epoch: u64) -> Arc<Self> {
        Arc::new(Self {
            state: Arc::clone(state),
            epoch,
            changes: AtomicU8::new(0),
            secondary: Semaphore::new(1),
        })
    }

    fn dirty(&self, flags: u8) {
        if self.changes.fetch_or(flags, Ordering::SeqCst) == 0 {
            DIRTY_BATCHES.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn current(&self, line: &FixedLineConfig, sentinel: bool) -> bool {
        let cfg = self.state.config.read();
        self.state.verification_epoch.load(Ordering::SeqCst) == self.epoch
            && cfg.lines.iter().any(|l| {
                same_probe_target(l, line) && (!sentinel || (!l.manual_paused && !l.quota_paused))
            })
    }

    fn sample(&self, id: &str, sample: HealthSample) {
        let mut store = self.state.health.write();
        health::record_sample(&mut store, id, sample);
        self.dirty(HEALTH);
    }

    async fn full(self: Arc<Self>, line: FixedLineConfig, recovery: bool) {
        if !self.current(&line, recovery) {
            return;
        }
        let state = &self.state;
        let (effective, bridge) = match state.resolve_effective_line_with_ephemeral_ssh(&line).await
        {
            Ok(pair) => pair,
            Err(_) if recovery => return,
            Err(_) => (state.resolve_effective_line(&line), None),
        };
        let (report, event) =
            probe::probe_line_and_enforce(&effective, &state.gateway, false).await;
        drop(bridge);
        self.finish(&line, report, event).await;
    }

    async fn finish(
        &self,
        line: &FixedLineConfig,
        mut report: ProbeReport,
        event: Option<GuardEvent>,
    ) {
        let state = &self.state;
        // Gate changes and drift persistence must precede any queue for optional enrichment.
        if state.commit_probe(line, &mut report, self.epoch).is_err() {
            // A locked report may already be latched in memory if the immediate disk write failed.
            if report.lock_triggered {
                self.dirty(REPORTS);
            }
            return;
        }
        self.dirty(REPORTS);
        if let Some(event) = event {
            state.maybe_dispatch_alert(&event);
            state.push_event(event);
        }
        let current = {
            let _permit = self.secondary.acquire().await.expect("batch is open");
            state.finish_probe(&mut report).await
        };
        if current {
            self.sample(
                &line.id,
                HealthSample {
                    ts: report.probed_at,
                    ok: report.ok,
                    latency_ms: report.latency_ms,
                    exit_ip: report.exit_ip.clone(),
                    drifted: report.lock_triggered || report.lock_message.is_some(),
                },
            );
            maybe_submit_asn_radar_pulse(state, &line.id, &report);
        }
    }

    async fn check(
        self: Arc<Self>,
        line: FixedLineConfig,
        previous: Option<String>,
        verifying: bool,
    ) -> Option<Box<FixedLineConfig>> {
        if !self.current(&line, true) {
            return None;
        }
        let state = &self.state;
        let (effective, bridge) = state
            .resolve_effective_line_with_ephemeral_ssh(&line)
            .await
            .unwrap_or_else(|_| (state.resolve_effective_line(&line), None));
        let outcome =
            probe::sentinel_check_line(&effective, &state.gateway, previous.as_deref()).await;
        drop(bridge);
        let recheck = commit_sentinel(state, &line, &outcome, self.epoch, verifying)?;
        if outcome.ok {
            self.dirty(REPORTS);
        }
        if let Some(event) = outcome.event {
            state.maybe_dispatch_alert(&event);
            state.push_event(event);
        }
        if !outcome.ok || outcome.drifted {
            self.sample(
                &line.id,
                HealthSample {
                    ts: outcome.checked_at,
                    ok: outcome.ok,
                    latency_ms: outcome.latency_ms,
                    exit_ip: outcome.exit_ip,
                    drifted: outcome.drifted,
                },
            );
        }
        // Ordinary checks retain only a null pointer while recovery probes finish.
        recheck.then(|| Box::new(line))
    }
}

fn priority(line: &FixedLineConfig) -> bool {
    line.protection_mode == ProtectionMode::AlertOnly
}

pub(super) async fn probe_all(state: &Arc<AppState>, epoch: u64, mut lines: Vec<FixedLineConfig>) {
    let batch = Batch::new(state, epoch);
    lines.sort_by_key(priority);
    dispatch(FULL, lines, |line| Arc::clone(&batch).full(line, false)).await;
}

pub(super) async fn sentinel(
    state: &Arc<AppState>,
    epoch: u64,
    candidates: Vec<(FixedLineConfig, Option<String>, bool, bool)>,
) {
    let batch = Batch::new(state, epoch);
    let mut light = Vec::new();
    let mut missing = Vec::new();
    for (line, previous, full, verifying) in candidates {
        if full {
            missing.push(line);
        } else {
            light.push((line, previous, verifying));
        }
    }
    light.sort_by_key(|(line, ..)| priority(line));
    let recover = |mut lines: Vec<FixedLineConfig>| async {
        lines.sort_by_key(priority);
        dispatch(RECOVERY, lines, |line| Arc::clone(&batch).full(line, true)).await
    };
    let (checks, _) = tokio::join!(
        dispatch(LIGHT, light, |(line, previous, verifying)| {
            Arc::clone(&batch).check(line, previous, verifying)
        }),
        recover(missing)
    );
    recover(checks.into_iter().flatten().map(|line| *line).collect()).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_gateway::{ChainMode, LineGateState};
    use chrono::Utc;
    use tokio::time::sleep;

    #[tokio::test(start_paused = true)]
    async fn slow_checks_stagger_connection_starts_but_never_wait_for_timeout_waves() {
        const N: usize = 128;
        for plan in [FULL, LIGHT] {
            let origin = Instant::now();
            let slow = |id| async move {
                let start = origin.elapsed();
                sleep(Duration::from_secs(14)).await;
                (id, start)
            };
            let original: Vec<_> = (0..N).map(|id| tokio::spawn(slow(id))).collect();
            let mut old_burst = 0;
            for task in original {
                old_burst += usize::from(task.await.unwrap().1.is_zero());
            }
            assert_eq!(old_burst, N);

            let now = origin.elapsed();
            let mut starts = dispatch(plan, (0..N).collect(), slow).await;
            starts.sort_unstable();
            assert!(starts.iter().map(|&(id, _)| id).eq(0..N));
            let first = starts.iter().filter(|(_, t)| *t == now).count();
            let last = starts.iter().map(|(_, t)| *t - now).max().unwrap();
            assert_eq!(first, plan.width);
            assert!(last <= plan.start_window.unwrap() + Duration::from_millis(1));
            println!("initial starts {old_burst} -> {first}, last start {last:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_refills_each_slot_instead_of_waiting_for_the_slowest_line() {
        let origin = Instant::now();
        let check = |id| async move {
            let start = origin.elapsed();
            sleep(Duration::from_secs(if id == 0 { 14 } else { 2 })).await;
            (id, start, origin.elapsed())
        };
        for id in 0..32 {
            check(id).await;
        }
        let serial = origin.elapsed();
        let starts = dispatch(RECOVERY, (0..32).collect(), check).await;
        let elapsed = origin.elapsed() - serial;
        assert_eq!(starts.len(), 32);
        let peak = starts
            .iter()
            .map(|(_, t, _)| starts.iter().filter(|(_, a, b)| a <= t && b > t).count())
            .max()
            .unwrap();
        assert_eq!(peak, 4);
        assert!(elapsed < serial / 3);
        assert!(
            starts
                .iter()
                .any(|&(id, t, _)| id == 4 && t - serial < Duration::from_secs(3))
        );
        println!("32 recoveries {serial:?} -> {elapsed:?}, peak {peak}");
    }

    #[tokio::test]
    async fn drift_commits_before_enrichment_and_a_stale_batch_cannot_start_another_check() {
        let state = Arc::new(AppState::new().unwrap());
        let (_, mut line) =
            storage::parse_batch_proxy_lines("socks5://127.0.0.1:9", &[], ChainMode::Direct, false)
                .pop()
                .unwrap();
        line.protection_mode = ProtectionMode::ExactIpLock;
        state.config.write().lines.push(line.clone());
        let batch = Batch::new(&state, 0);
        let held = batch.secondary.acquire().await.unwrap();
        let mut report = probe::failed_report(&line, "drift".into(), Utc::now()).0;
        report.lock_triggered = true;
        let finish = batch.finish(&line, report, None);
        tokio::pin!(finish);
        tokio::select! {
            biased;
            _ = &mut finish => panic!("secondary stage should still be pending"),
            _ = tokio::task::yield_now() => {}
        }
        assert_eq!(
            state.gateway.gate_state_of(&line.id),
            Some(LineGateState::PausedByLock)
        );
        assert!(storage::load_probes()[&line.id].lock_triggered);
        drop(held);
        finish.await;
        assert!(batch.current(&line, true));
        state.config.write().lines[0].manual_paused = true;
        assert!(!batch.current(&line, true));
        state.verification_epoch.fetch_add(1, Ordering::SeqCst);
        assert!(!batch.current(&line, false));
    }

    #[tokio::test]
    async fn batch_retries_a_failed_immediate_drift_write_without_reopening_the_gate() {
        let state = Arc::new(AppState::new().unwrap());
        let (_, line) =
            storage::parse_batch_proxy_lines("socks5://127.0.0.1:9", &[], ChainMode::Direct, false)
                .pop()
                .unwrap();
        state.config.write().lines.push(line.clone());
        let path = storage::data_dir().unwrap().join("probes.json");
        std::fs::create_dir(&path).unwrap();
        let batch = Batch::new(&state, 0);
        let mut report = probe::failed_report(&line, "drift".into(), Utc::now()).0;
        report.lock_triggered = true;
        batch.finish(&line, report, None).await;
        assert!(state.probes.read()[&line.id].lock_triggered);
        assert_eq!(
            state.gateway.gate_state_of(&line.id),
            Some(LineGateState::PausedByLock)
        );
        std::fs::rename(&path, path.with_extension("test-blocker")).unwrap();
        drop(batch);
        assert!(storage::load_probes()[&line.id].lock_triggered);
    }

    #[tokio::test]
    async fn overlapping_batches_flush_the_latest_samples_on_exit_and_cancellation() {
        let state = Arc::new(AppState::new().unwrap());
        let sample = || HealthSample {
            ts: Utc::now(),
            ok: false,
            latency_ms: None,
            exit_ip: None,
            drifted: false,
        };
        let batch = Batch::new(&state, 0);
        for _ in 0..128 {
            batch.sample("first", sample());
        }
        assert!(health::load_health_store().is_empty());
        flush_on_exit(&state);
        assert_eq!(health::load_health_store()["first"].len(), 128);
        let overlapping = Batch::new(&state, 0);
        overlapping.sample("second", sample());
        drop(overlapping);
        batch.sample("first", sample());
        let pending = tokio::spawn(async move {
            let _batch = batch;
            std::future::pending::<()>().await;
        });
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        let saved = health::load_health_store();
        assert_eq!(saved["first"].len(), 129);
        assert_eq!(saved["second"].len(), 1);
    }
}
