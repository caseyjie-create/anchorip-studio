use super::*;
use ring::digest::{Digest, SHA256, digest};
use serde_json::value::{RawValue, to_raw_value};
use std::collections::BTreeMap;

// Keep only section fingerprints. No second copy of credentials or connection
// history survives the request, even when the WebView is discarded.
#[derive(Default)]
pub(crate) struct DashboardCache(parking_lot::Mutex<Revision>);

#[derive(Default)]
struct Revision {
    id: String,
    hashes: HashMap<&'static str, Digest>,
}

#[derive(Serialize)]
pub(crate) struct DashboardDelta {
    revision: String,
    full: bool,
    changes: BTreeMap<&'static str, Box<RawValue>>,
}

struct Encoder<'a> {
    base: Option<&'a Revision>,
    next: Revision,
    changes: BTreeMap<&'static str, Box<RawValue>>,
}

impl Encoder<'_> {
    fn changed(&mut self, key: &'static str, bytes: &[u8]) -> bool {
        let hash = digest(&SHA256, bytes);
        self.next.hashes.insert(key, hash);
        self.base
            .and_then(|base| base.hashes.get(key))
            .map(AsRef::as_ref)
            != Some(hash.as_ref())
    }

    fn field(&mut self, key: &'static str, value: &impl Serialize) -> serde_json::Result<()> {
        let json = to_raw_value(value)?;
        if self.changed(key, json.get().as_bytes()) {
            self.changes.insert(key, json);
        }
        Ok(())
    }

    fn map<T: Serialize>(
        &mut self,
        key: &'static str,
        value: &HashMap<String, T>,
    ) -> serde_json::Result<()> {
        // Some maps are rebuilt with fresh randomized iteration order every poll.
        self.field(key, &value.iter().collect::<BTreeMap<_, _>>())
    }

    fn report<T: Serialize>(
        &mut self,
        key: &'static str,
        mut value: T,
        generated_at: fn(&mut T) -> &mut DateTime<Utc>,
    ) -> serde_json::Result<()> {
        // These timestamps describe snapshot generation, not a new observation.
        // Preserve the real timestamp when actually sending a changed report.
        let original = std::mem::replace(generated_at(&mut value), DateTime::UNIX_EPOCH);
        if self.changed(key, &serde_json::to_vec(&value)?) {
            *generated_at(&mut value) = original;
            self.changes.insert(key, to_raw_value(&value)?);
        }
        Ok(())
    }
}

impl DashboardCache {
    fn encode(
        &self,
        revision: Option<&str>,
        write: impl FnOnce(&mut Encoder<'_>) -> serde_json::Result<()>,
    ) -> serde_json::Result<DashboardDelta> {
        let mut cache = self.0.lock();
        // A missed reply, racing consumer or recreated window requires a full snapshot.
        let full = cache.id.is_empty() || revision != Some(cache.id.as_str());
        let mut encoder = Encoder {
            base: (!full).then_some(&*cache),
            next: Revision::default(),
            changes: BTreeMap::new(),
        };
        write(&mut encoder)?;
        let Encoder {
            mut next, changes, ..
        } = encoder;
        if full || !changes.is_empty() {
            next.id = Uuid::new_v4().simple().to_string();
            *cache = next;
        }
        Ok(DashboardDelta {
            revision: cache.id.clone(),
            full,
            changes,
        })
    }

    fn snapshot(
        &self,
        revision: Option<&str>,
        s: DashboardState,
    ) -> serde_json::Result<DashboardDelta> {
        self.encode(revision, |d| {
            d.field("appVersion", &s.app_version)?;
            d.field("config", &s.config)?;
            d.field("snapshots", &s.snapshots)?;
            d.field("upstreamHealth", &s.upstream_health)?;
            d.map("probes", &s.probes)?;
            d.map("siteProbes", &s.site_probes)?;
            d.map("healthSummaries", &s.health_summaries)?;
            d.map("workspaceRuntime", &s.workspace_runtime)?;
            d.field("appRouterStatus", &s.app_router_status)?;
            d.field("lanIp", &s.lan_ip)?;
            d.field("runtimePaths", &s.runtime_paths)?;
            d.field("events", &s.events)?;
            d.field("connections", &s.connections)?;
            d.field("browsers", &s.browsers)?;
            d.field("starPrompt", &s.star_prompt)?;
            d.map("dailyTrafficBytes", &s.daily_traffic_bytes)?;
            d.map("cycleTrafficByLine", &s.cycle_traffic_by_line)?;
            d.report("trafficLedger", s.traffic_ledger, |v| &mut v.updated_at)?;
            d.field("bypassAudits", &s.bypass_audits)?;
            d.field("smartRouterStatus", &s.smart_router_status)?;
            d.field("sshJumpStatuses", &s.ssh_jump_statuses)?;
            d.field("agentLeases", &s.agent_leases)?;
            d.report("roiSummary", s.roi_summary, |v| &mut v.computed_at)?;
            d.field("stickyCountdowns", &s.sticky_countdowns)?;
            d.field("remotePanelListening", &s.remote_panel_listening)?;
            d.field("tempRoutes", &s.temp_routes)?;
            d.field("runningAppRadar", &s.running_app_radar)?;
            d.field("installedAiApps", &s.installed_ai_apps)?;
            d.field("extensionStatus", &s.extension_status)?;
            d.field("pendingPairings", &s.pending_pairings)
        })
    }
}

#[tauri::command]
pub(crate) async fn get_dashboard_delta(
    state: State<'_, Arc<AppState>>,
    revision: Option<String>,
) -> Result<DashboardDelta, String> {
    let snapshot = get_dashboard_state(state.clone()).await?;
    state
        .dashboard_delta
        .snapshot(revision.as_deref(), snapshot)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_delta_omits_connection_history_and_snapshot_clock() {
        let cache = DashboardCache::default();
        let connections = vec![
            serde_json::json!({
                "lineId": "line", "targetHost": "example.invalid", "bytesUp": 100,
            });
            400
        ];
        let read = |revision: Option<&str>, bytes: u64, minute: i64| {
            cache
                .encode(revision, |d| {
                    d.field("connections", &connections)?;
                    let report = (
                        bytes,
                        DateTime::UNIX_EPOCH + chrono::Duration::minutes(minute),
                    );
                    d.report("trafficLedger", report, |v| &mut v.1)?;
                    let entries = HashMap::from([("a".to_string(), 2), ("b".to_string(), 1)]);
                    d.map("dailyTrafficBytes", &entries)
                })
                .unwrap()
        };
        let first = read(None, 0, 1);
        assert!(first.full);
        let idle = read(Some(&first.revision), 0, 2);
        assert!(!idle.full && idle.changes.is_empty());
        assert_eq!(first.revision, idle.revision);
        let active = read(Some(&idle.revision), 1024, 3);
        assert_eq!(active.changes.len(), 1);
        let report = &active.changes["trafficLedger"];
        assert_eq!(
            serde_json::from_str::<(u64, DateTime<Utc>)>(report.get()).unwrap(),
            (1024, DateTime::UNIX_EPOCH + chrono::Duration::minutes(3))
        );
        assert!(
            serde_json::to_vec(&idle).unwrap().len() * 100
                < serde_json::to_vec(&first).unwrap().len()
        );
    }

    #[test]
    fn delayed_or_lost_response_forces_full_recovery_including_cleared_fields() {
        let cache = DashboardCache::default();
        let read = |revision: Option<&str>, ip: Option<&str>| {
            cache
                .encode(revision, |d| {
                    d.field("lanIp", &ip)?;
                    d.field("probes", &["stable"])
                })
                .unwrap()
        };
        let first = read(None, Some("example"));
        let lost = read(Some(&first.revision), None);
        assert!(!lost.full);
        assert_eq!(lost.changes["lanIp"].get(), "null");
        let retry = read(Some(&first.revision), None);
        assert!(retry.full);
        assert_eq!(retry.changes.len(), 2);
        assert_eq!(retry.changes["lanIp"].get(), "null");
        assert!(read(None, None).full);
    }
}
