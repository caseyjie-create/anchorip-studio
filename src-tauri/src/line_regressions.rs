use super::*;

#[tokio::test]
async fn a_manual_launch_cannot_take_over_a_lease_created_while_it_waited() {
    let (state, line) = live_line().await;
    let ws = "ws_profile_race";
    state.config.write().workspaces.push(serde_json::from_value(serde_json::json!({
        "id":ws, "name":"waiting", "kind":"browser", "lineId":line.id, "createdAt":Utc::now(),
        "preflightCheck":false, "browser":"custom", "customBrowserPath":"missing-fixture.invalid"
    })).unwrap());
    let lock = state.workspace_fs_lock(ws);
    let held = lock.lock().await;
    let launch = launch_workspace_internal(&state, ws);
    tokio::pin!(launch);
    tokio::select! {
        biased;
        result = &mut launch => panic!("expected profile wait, got {result:?}"),
        _ = tokio::task::yield_now() => {}
    }
    state.agent_leases.register_lease(
        Some("test-profile".into()),
        ws.into(),
        "test".into(),
        line.id,
        "test".into(),
        1,
        19222,
        None,
        String::new(),
        20 * 1024 * 1024,
        vec![],
        None,
        None,
        30,
    );
    drop(held);
    let result = launch.await;
    state.agent_leases.release_all(&state.gateway);
    assert!(result.unwrap_err().contains("租借"));
}

#[tokio::test]
async fn failed_standby_evidence_write_does_not_consume_the_pool_entry() {
    let (state, line) = live_line().await;
    let mut standby = line.clone();
    standby.id = "unused".into();
    standby.standby = true;
    standby.local_port = 0;
    standby.exit.port = 10;
    state.config.write().lines.push(standby.clone());
    storage::save_config(&state.config.read()).unwrap();
    let path = storage::data_dir().unwrap().join("probes.json");
    std::fs::rename(&path, path.with_extension("test-backup")).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(commit_standby_promotion(&state, &line, &standby, &sample(&line), false, 0).is_err());
    assert_eq!(storage::load_config().unwrap().lines.len(), 2);
    assert_eq!(state.config.read().lines[0].exit, line.exit);
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedByLock)
    );
}

#[tokio::test]
async fn stale_route_editor_cannot_undo_a_completed_swap_or_recreate_a_removed_line() {
    let (state, mut draft) = live_line().await;
    let original = draft.clone();
    let cfg = commit_verified_exit(&state, &original, &sample(&original), 0, false, |l| {
        l.exit.port = 10
    })
    .unwrap();
    state.sync_gateway_and_bridges().await.unwrap();
    resume_verified_swap(&state, &cfg.lines[0], 0, false);
    draft.note = "late edit".into();
    assert!(
        upsert_line_inner(&state, draft.clone(), Some(&original))
            .await
            .is_err()
    );
    assert_eq!(storage::load_config().unwrap().lines[0].exit.port, 10);
    state.config.write().lines.clear();
    assert!(
        upsert_line_inner(&state, draft, Some(&original))
            .await
            .is_err()
    );
    assert!(state.config.read().lines.is_empty());
}

#[tokio::test]
async fn preflight_is_rechecked_if_a_new_failure_arrives_while_waiting() {
    let (state, line) = live_line().await;
    let id = "ws_preflight";
    state.config.write().workspaces.push(serde_json::from_value(serde_json::json!({
        "id":id, "name":"pending", "kind":"app", "preflightCheck":true, "lineId":line.id, "createdAt":Utc::now()
    })).unwrap());
    state.commit_probe(&line, &mut sample(&line), 0).unwrap();
    let lock = state.workspace_fs_lock(id);
    let held = lock.lock().await;
    let launch = launch_workspace_internal(&state, id);
    tokio::pin!(launch);
    tokio::select! {
        biased;
        result = &mut launch => panic!("expected profile wait, got {result:?}"),
        _ = tokio::task::yield_now() => {}
    }
    let mut offline = probe::failed_report(&line, "offline".into(), Utc::now()).0;
    state.commit_probe(&line, &mut offline, 0).unwrap();
    drop(held);
    assert!(launch.await.unwrap_err().contains("核验已失效"));
}

#[tokio::test]
async fn workspace_rechecks_the_gate_after_waiting_for_its_profile() {
    let (state, line) = live_line().await;
    let id = "ws_pending";
    state.config.write().workspaces.push(serde_json::from_value(serde_json::json!({
        "id":id, "name":"pending", "kind":"app", "preflightCheck":false, "lineId":line.id, "createdAt":Utc::now()
    })).unwrap());
    let lock = state.workspace_fs_lock(id);
    let held = lock.lock().await;
    let launch = launch_workspace_internal(&state, id);
    tokio::pin!(launch);
    tokio::select! {
        biased;
        result = &mut launch => panic!("expected profile wait, got {result:?}"),
        _ = tokio::task::yield_now() => {}
    }
    panic_pause_all_lines_inner(&state);
    drop(held);
    assert!(launch.await.unwrap_err().contains("暂停"));
}

#[tokio::test]
async fn revoking_mcp_while_an_allocation_waits_also_blocks_lease_reuse() {
    let (state, line) = live_line().await;
    let ws = "ws_waiting";
    {
        let mut cfg = state.config.write();
        cfg.mcp_control.allow_browser_orchestration = true;
        cfg.mcp_control.require_preflight_pass = false;
        cfg.mcp_control.allowed_workspace_ids.push(ws.into());
        cfg.workspaces.push(serde_json::from_value(serde_json::json!({
            "id":ws, "name":"waiting", "kind":"browser", "lineId":line.id, "createdAt":Utc::now(),
            "preflightCheck":false, "browser":"custom", "customBrowserPath":"missing-fixture.invalid"
        })).unwrap());
    }
    let held = state.lease_alloc_lock.lock().await;
    let pending =
        lease_workspace_internal(&state, ws, String::new(), Some(20), vec![], Some(30), true);
    tokio::pin!(pending);
    tokio::select! {
        biased;
        result = &mut pending => panic!("expected allocation wait, got {result:?}"),
        _ = tokio::task::yield_now() => {}
    }
    let budget = 20 * 1024 * 1024;
    let snap = state
        .gateway
        .open_lease_proxy(
            "test-wait".into(),
            ws.into(),
            line.id.clone(),
            budget,
            vec![],
        )
        .await
        .unwrap();
    state.agent_leases.register_lease(
        Some("test-wait".into()),
        ws.into(),
        "test".into(),
        line.id,
        "test".into(),
        snap.listen_port,
        19222,
        None,
        String::new(),
        budget,
        vec![],
        None,
        None,
        30,
    );
    state
        .config
        .write()
        .mcp_control
        .allowed_workspace_ids
        .clear();
    drop(held);
    let result = pending.await;
    state.agent_leases.release_all(&state.gateway);
    assert!(matches!(result, Err((403, _))));
}

#[test]
fn portable_backup_does_not_decode_literal_prefixes_as_local_storage() {
    let mut cfg = StudioConfig::default();
    cfg.sync_dir.passphrase = Some("enc:local:literal-example".into());
    let bundle = backup::export_encrypted_backup(&cfg, "offline-roundtrip").unwrap();
    let restored = decode_backup_config(&bundle, "offline-roundtrip").unwrap();
    assert_eq!(restored.sync_dir.passphrase, cfg.sync_dir.passphrase);
}

#[tokio::test]
async fn a_later_sync_recovers_an_alert_line_after_its_port_becomes_free() {
    let (state, mut line) = live_line().await;
    let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    line.local_port = occupied.local_addr().unwrap().port();
    assert!(upsert_line_inner(&state, line.clone(), None).await.is_err());
    assert!(!state.listener_matches(&line));
    drop(occupied);
    state.sync_gateway_and_bridges().await.unwrap();
    assert!(state.listener_matches(&line));
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Active)
    );
}

#[tokio::test]
async fn a_listener_retry_never_clears_a_stop_or_completes_a_protected_preflight() {
    let (state, line) = live_line().await;
    for (mode, gate) in [
        (ProtectionMode::AlertOnly, LineGateState::PausedManual),
        (ProtectionMode::AlertOnly, LineGateState::PausedByLock),
        (ProtectionMode::RegionLock, LineGateState::Verifying),
        (ProtectionMode::ExactIpLock, LineGateState::Verifying),
    ] {
        state.gateway.sync_lines(vec![]).await.unwrap();
        let mut current = line.clone();
        current.protection_mode = mode;
        state.config.write().lines = vec![current.clone()];
        state.gateway.pause_line(&current.id, gate, "test".into());
        state.sync_gateway_and_bridges().await.unwrap();
        assert!(state.listener_matches(&current));
        assert_eq!(state.gateway.gate_state_of(&current.id), Some(gate));
    }
}

#[tokio::test]
async fn clearing_a_pause_while_disabled_does_not_strand_the_reenabled_listener() {
    let (state, mut line) = live_line().await;
    toggle_line_pause_internal(&state, &line.id, true).unwrap();
    line.enabled = false;
    upsert_line_inner(&state, line.clone(), None).await.unwrap();
    toggle_line_pause_internal(&state, &line.id, false).unwrap();
    line.enabled = true;
    upsert_line_inner(&state, line.clone(), None).await.unwrap();
    assert!(state.listener_matches(&line));
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Active)
    );
}

#[tokio::test]
async fn a_stop_during_sync_wins_even_after_the_listener_is_ready() {
    let (state, line) = live_line().await;
    let mut next = state.config.read().clone();
    next.lines[0].exit.port = 10;
    let removed = commit_imported_config(&state, &mut next, Some(&[])).unwrap();
    panic_pause_all_lines_inner(&state);
    state.sync_gateway_and_bridges().await.unwrap();
    finish_imported_config(&state, &removed);
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedManual)
    );
    assert!(storage::load_config().unwrap().lines[0].manual_paused);
}

#[tokio::test]
async fn stale_sync_cannot_undo_a_local_emergency_stop() {
    let (state, line) = live_line().await;
    let remote = state.config.read().clone();
    panic_pause_all_lines_inner(&state);
    apply_pulled_sync_config(&state, remote, &[]).await.unwrap();
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedManual)
    );
    assert!(storage::load_config().unwrap().lines[0].manual_paused);
}

#[tokio::test]
async fn sync_revalidates_paused_lines_even_when_only_credentials_change() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::ExactIpLock;
    line.locked_ip = sample(&line).exit_ip;
    state.config.write().lines[0] = line.clone();
    toggle_line_pause_internal(&state, &line.id, true).unwrap();
    state.probes.write().insert(line.id.clone(), sample(&line));
    storage::save_probes(&state.probes.read()).unwrap();
    let mut remote = state.config.read().clone();
    remote.lines[0].exit.password = Some("synthetic".into());
    apply_pulled_sync_config(&state, remote, &[]).await.unwrap();
    assert!(!state.probes.read().contains_key(&line.id));
    assert!(!storage::load_probes().contains_key(&line.id));
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedManual)
    );
}

#[tokio::test]
async fn failed_sync_does_not_remove_live_state_or_proofs() {
    let (state, line) = live_line().await;
    let mut remote = state.config.read().clone();
    remote.lines.clear();
    toggle_line_pause_internal(&state, &line.id, true).unwrap();
    state.probes.write().insert(line.id.clone(), sample(&line));
    let path = storage::data_dir().unwrap().join("config.json");
    std::fs::rename(&path, path.with_extension("test-backup")).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(apply_pulled_sync_config(&state, remote, &[]).await.is_err());
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedManual)
    );
    assert_eq!(state.config.read().lines.len(), 1);
    assert!(state.probes.read().contains_key(&line.id));
}

#[tokio::test]
async fn removing_a_paused_line_never_opens_the_old_listener() {
    let (state, line) = live_line().await;
    toggle_line_pause_internal(&state, &line.id, true).unwrap();
    state.config.write().lines.clear();
    cleanup_removed_line_runtime(&state, &line.id);
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedManual)
    );
}

#[tokio::test]
async fn full_probe_without_region_blocks_a_changed_exit_until_verified() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::RegionLock;
    line.locked_country_code = Some("US".into());
    state.config.write().lines[0] = line.clone();
    let mut report = sample(&line);
    state.commit_probe(&line, &mut report, 0).unwrap();
    report.country_code = None;
    report.exit_ip = Some("192.0.2.2".into());
    report.dual_source_match = false;
    report.witness_count = 1;
    report.probed_at = Utc::now();
    state.commit_probe(&line, &mut report, 0).unwrap();
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Verifying)
    );
    let observed = sentinel("192.0.2.2", Some("US"));
    commit_sentinel(&state, &line, &observed, 0, true).unwrap();
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Active)
    );
}

#[tokio::test]
async fn newly_selected_exit_does_not_leave_the_previous_listener_open() {
    let (state, line) = live_line().await;
    let cfg = commit_verified_exit(&state, &line, &sample(&line), 0, false, |l| {
        l.exit.port = 10
    })
    .unwrap();
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Verifying)
    );
    state.sync_gateway_and_bridges().await.unwrap();
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Verifying)
    );
    resume_verified_swap(&state, &cfg.lines[0], 0, false);
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Active)
    );
}

async fn live_line() -> (Arc<AppState>, FixedLineConfig) {
    let state = Arc::new(AppState::new().unwrap());
    let (_, mut line) =
        storage::parse_batch_proxy_lines("socks5://127.0.0.1:9", &[], ChainMode::Direct, false)
            .pop()
            .unwrap();
    line.local_port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    upsert_line_inner(&state, line.clone(), None).await.unwrap();
    (state, line)
}

#[tokio::test]
async fn lease_retry_uses_canonical_domains_and_never_replaces_a_conflicting_lease() {
    let (state, line) = live_line().await;
    let ws = "ws_retry";
    {
        let mut cfg = state.config.write();
        cfg.mcp_control.allow_browser_orchestration = true;
        cfg.mcp_control.allowed_workspace_ids.push(ws.into());
        cfg.workspaces.push(
            serde_json::from_value(serde_json::json!({
                "id":ws, "name":"retry", "kind":"browser", "lineId":line.id, "createdAt":Utc::now()
            }))
            .unwrap(),
        );
    }
    let domains =
        canonical_lease_domains(&["*.Example.invalid".into(), "b.invalid".into()]).unwrap();
    let budget = 20 * 1024 * 1024;
    let snap = state
        .gateway
        .open_lease_proxy(
            "existing".into(),
            ws.into(),
            line.id.clone(),
            budget,
            domains.clone(),
        )
        .await
        .unwrap();
    let existing = state.agent_leases.register_lease(
        Some("existing".into()),
        ws.into(),
        "retry".into(),
        line.id.clone(),
        "test".into(),
        snap.listen_port,
        19222,
        None,
        String::new(),
        budget,
        domains,
        None,
        None,
        30,
    );
    let retry = |mb, ttl, domain: &str| {
        lease_workspace_internal(
            &state,
            ws,
            String::new(),
            Some(mb),
            vec!["b.invalid".into(), domain.into(), "B.invalid".into()],
            Some(ttl),
            true,
        )
    };
    let same = retry(20, 30, "*.EXAMPLE.invalid").await.unwrap();
    assert_eq!(same.lease_id, existing.lease_id);
    assert_eq!(same.expires_at, existing.expires_at);
    for (mb, ttl, host) in [
        (21, 30, "example.invalid"),
        (20, 35, "example.invalid"),
        (20, 30, "other.invalid"),
    ] {
        assert_eq!(retry(mb, ttl, host).await.unwrap_err().0, 409);
        assert!(
            state
                .gateway
                .lease_proxy_snapshot(&existing.lease_id)
                .is_some()
        );
    }
    assert_eq!(retry(20, 30, "").await.unwrap_err().0, 400);
    let mut remote = state.config.read().clone();
    let mut second = line.clone();
    second.id = "other_line".into();
    second.local_port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    remote.workspaces[0].line_id = second.id.clone();
    remote.lines.push(second);
    apply_pulled_sync_config(&state, remote, &[]).await.unwrap();
    assert!(
        state
            .gateway
            .lease_proxy_snapshot(&existing.lease_id)
            .is_none()
    );
    assert!(
        state
            .agent_leases
            .has_active_lease_for_workspace(ws)
            .is_none()
    );
    state.agent_leases.release_all(&state.gateway);
}

#[tokio::test]
async fn stale_form_cannot_cancel_emergency_stop() {
    let (state, mut draft) = live_line().await;
    panic_pause_all_lines_inner(&state);
    draft.note = "edited".into();
    let cfg = upsert_line_inner(&state, draft.clone(), None)
        .await
        .unwrap();
    assert!(cfg.lines[0].manual_paused);
    assert!(storage::load_config().unwrap().lines[0].manual_paused);
    assert_eq!(
        state.gateway.gate_state_of(&draft.id),
        Some(LineGateState::PausedManual)
    );
}

#[tokio::test]
async fn changing_paused_exit_invalidates_recent_success_before_resume() {
    let (state, mut line) = live_line().await;
    let id = line.id.clone();
    line.protection_mode = ProtectionMode::ExactIpLock;
    line.locked_ip = Some("192.0.2.1".into());
    state.config.write().lines[0] = line.clone();
    let mut cached = probe::failed_report(&line, String::new(), Utc::now()).0;
    cached.ok = true;
    cached.error = None;
    cached.exit_ip = line.locked_ip.clone();
    cached.dual_source_match = true;
    cached.witness_count = 2;
    state.probes.write().insert(id.clone(), cached.clone());
    storage::save_probes(&state.probes.read()).unwrap();
    let original = line.clone();
    toggle_line_pause_internal(&state, &id, true).unwrap();
    line.manual_paused = true;
    line.exit.port = 10;
    upsert_line_inner(&state, line, None).await.unwrap();
    assert!(state.commit_probe(&original, &mut cached, 0).is_err());
    assert!(!state.probes.read().contains_key(&id));
    assert!(!storage::load_probes().contains_key(&id));
    assert_eq!(
        state.gateway.gate_state_of(&id),
        Some(LineGateState::PausedManual)
    );
}

#[tokio::test]
async fn standby_rechecks_emergency_stop_at_commit_and_after_listener_sync() {
    let (state, mut line) = live_line().await;
    line.auto_failover_standby = true;
    let mut standby = line.clone();
    standby.id = "standby".into();
    standby.standby = true;
    standby.local_port = 0;
    standby.exit.port = 10;
    state.config.write().lines = vec![line.clone(), standby.clone()];
    state.probes.write().insert(
        line.id.clone(),
        probe::failed_report(&line, "offline".into(), Utc::now()).0,
    );
    let mut report = probe::failed_report(&line, String::new(), Utc::now()).0;
    report.ok = true;
    report.exit_ip = Some("192.0.2.1".into());
    report.dual_source_match = true;
    report.grade = "A".into();
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    panic_pause_all_lines_inner(&state);
    assert!(commit_standby_promotion(&state, &line, &standby, &report, true, epoch).is_err());
    assert_eq!(storage::load_config().unwrap().lines.len(), 2);
    toggle_line_pause_internal(&state, &line.id, false).unwrap();
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    let cfg = commit_standby_promotion(&state, &line, &standby, &report, true, epoch).unwrap();
    assert_eq!(cfg.lines.len(), 1);
    panic_pause_all_lines_inner(&state);
    resume_verified_swap(&state, &cfg.lines[0], epoch, false);
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedManual)
    );
}

#[tokio::test]
async fn drift_followed_by_failed_probe_stays_latched_after_restart() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::ExactIpLock;
    line.locked_ip = Some("192.0.2.1".into());
    state.config.write().lines[0] = line.clone();
    storage::save_config(&state.config.read()).unwrap();
    let mut drift = probe::failed_report(&line, String::new(), Utc::now()).0;
    drift.ok = true;
    drift.exit_ip = Some("192.0.2.2".into());
    drift.lock_triggered = true;
    state.commit_probe(&line, &mut drift, 0).unwrap();
    let mut failed = probe::failed_report(&line, "offline".into(), Utc::now()).0;
    state.commit_probe(&line, &mut failed, 0).unwrap();
    assert!(!failed.ok && failed.lock_triggered);
    let restarted = AppState::new().unwrap();
    assert_eq!(
        restarted.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedByLock)
    );
}

fn sample(line: &FixedLineConfig) -> ProbeReport {
    let mut report = probe::failed_report(line, String::new(), Utc::now()).0;
    report.ok = true;
    report.error = None;
    report.exit_ip = Some("192.0.2.1".into());
    report.country_code = Some("US".into());
    report.dual_source_match = true;
    report.witness_count = 2;
    report
}

#[tokio::test]
async fn late_drift_latches_without_rolling_back_a_newer_sample() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::ExactIpLock;
    line.locked_ip = Some("192.0.2.1".into());
    state.config.write().lines[0] = line.clone();
    storage::save_config(&state.config.read()).unwrap();
    let mut current = sample(&line);
    state.commit_probe(&line, &mut current, 0).unwrap();
    let mut late = current.clone();
    late.probed_at -= chrono::Duration::seconds(3);
    late.exit_ip = Some("192.0.2.2".into());
    late.lock_triggered = true;
    state.commit_probe(&line, &mut late, 0).unwrap();
    let saved = &storage::load_probes()[&line.id];
    assert!(saved.lock_triggered);
    assert_eq!(saved.probed_at, current.probed_at);
    assert_eq!(saved.exit_ip, current.exit_ip);
    for gw in [&state.gateway, &AppState::new().unwrap().gateway] {
        assert_eq!(
            gw.gate_state_of(&line.id),
            Some(LineGateState::PausedByLock)
        );
    }
}

fn sentinel(ip: &str, cc: Option<&str>) -> probe::SentinelOutcome {
    probe::SentinelOutcome {
        ok: true,
        exit_ip: Some(ip.into()),
        country_code: cc.map(String::from),
        latency_ms: None,
        drifted: false,
        lock_triggered: false,
        lock_message: None,
        checked_at: Utc::now(),
        event: None,
    }
}

#[tokio::test]
async fn upstream_transition_rejects_old_full_and_sentinel_proofs() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::RegionLock;
    line.locked_country_code = Some("US".into());
    state.config.write().lines[0] = line.clone();
    let mut report = sample(&line);
    state.commit_probe(&line, &mut report, 0).unwrap();
    let observation = sentinel("192.0.2.1", Some("US"));
    begin_verifying_locked_lines(
        &state,
        &state.config.write(),
        RecheckCause::UpstreamChanged,
        "upstream change",
    );
    assert!(state.commit_probe(&line, &mut report, 0).is_err());
    assert_eq!(commit_sentinel(&state, &line, &observation, 0, true), None);
    assert!(!state.probes.read().contains_key(&line.id));
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Verifying)
    );
    state.commit_probe(&line, &mut sample(&line), 1).unwrap();
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Active)
    );
}

#[tokio::test]
async fn unrelated_upstream_change_retains_paused_direct_map_labels_but_no_proof() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::ExactIpLock;
    line.locked_ip = Some("192.0.2.1".into());
    state.config.write().lines[0] = line.clone();
    let mut report = sample(&line);
    report.city = Some("Seattle".into());
    report.country = Some("United States".into());
    report.sentinel_checked_at = Some(Utc::now());
    report.witness_ips.push("192.0.2.1".into());
    report.fraud_score = Some(9);
    state.commit_probe(&line, &mut report, 0).unwrap();
    assert!(has_fresh_preflight(&state, &line));
    panic_pause_all_lines_inner(&state);
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    {
        let mut cfg = state.config.write();
        for (id, mode) in [
            ("quota", ChainMode::Direct),
            ("upstream", ChainMode::UpstreamChain),
            ("jump", ChainMode::JumpChain),
        ] {
            let mut other = line.clone();
            other.id = id.into();
            other.quota_paused = true;
            other.chain_mode = mode;
            let mut cached = report.clone();
            cached.line_id = other.id.clone();
            state.probes.write().insert(other.id.clone(), cached);
            cfg.lines.push(other);
        }
        for _ in 0..2 {
            begin_verifying_locked_lines(&state, &cfg, RecheckCause::UpstreamChanged, "change");
        }
    }
    assert!(state.commit_probe(&line, &mut report, epoch).is_err());
    assert!(!state.finish_probe(&mut report).await);
    assert!(!has_fresh_preflight(&state, &line));
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedManual)
    );
    let disk = storage::load_probes();
    assert_eq!(disk.len(), 2);
    for id in [line.id.as_str(), "quota"] {
        let history = &disk[id];
        assert_eq!(history.probed_at, report.probed_at);
        assert_eq!(history.country_code, report.country_code);
        assert_eq!(history.country, report.country);
        assert_eq!(history.city, report.city);
        assert!(!history.ok && history.error.is_none());
        assert!(history.exit_ip.is_none() && history.sentinel_checked_at.is_none());
        assert!(history.witness_ips.is_empty() && !history.dual_source_match);
        assert!(history.fraud_score.is_none() && !can_initialize_baseline(history));
        assert!(!fresh_verified_probe(&line, history));
        assert!(!is_failed_measurement(history));
    }
    line.auto_failover_standby = true;
    state
        .gateway
        .transition_manual_pause_to_verifying(&line.id, "resume".into());
    assert!(!still_needs_failover(&state, &line));
    let failure = probe::failed_report(&line, "offline".into(), Utc::now()).0;
    state.probes.write().insert(line.id.clone(), failure);
    assert!(still_needs_failover(&state, &line));
    begin_verifying_locked_lines(&state, &state.config.write(), RecheckCause::Wake, "wake");
    assert!(state.probes.read().is_empty() && storage::load_probes().is_empty());
}

#[tokio::test]
async fn live_route_drift_records_only_current_witnesses_and_blocks_late_proof() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::ExactIpLock;
    line.locked_ip = Some("192.0.2.1".into());
    state.config.write().lines[0] = line.clone();
    storage::save_config(&state.config.read()).unwrap();
    let mut report = sample(&line);
    report.probed_at -= chrono::Duration::seconds(1);
    report.city = Some("Seattle".into());
    report.fraud_score = Some(9);
    state.commit_probe(&line, &mut report, 0).unwrap();
    let mut old = sentinel("192.0.2.1", Some("US"));
    old.checked_at = report.probed_at;
    commit_route_drift(&state, &line, 0, "192.0.2.2", None, "drift").unwrap();
    assert!(state.commit_probe(&line, &mut report, 0).is_err());
    assert_eq!(commit_sentinel(&state, &line, &old, 0, true), None);
    assert!(newer_drift(&state, &report));
    let saved = &storage::load_probes()[&line.id];
    assert_eq!(saved.exit_ip.as_deref(), Some("192.0.2.2"));
    assert_eq!(saved.witness_ips, ["192.0.2.2"]);
    assert_eq!(saved.witness_count, 1);
    assert!(saved.city.is_none() && saved.country_code.is_none() && saved.fraud_score.is_none());
    assert!(!saved.ok && !saved.dual_source_match && saved.lock_triggered);
    assert!(!fresh_verified_probe(&line, saved));
    for gw in [&state.gateway, &AppState::new().unwrap().gateway] {
        assert_eq!(
            gw.gate_state_of(&line.id),
            Some(LineGateState::PausedByLock)
        );
    }
    commit_route_drift(&state, &line, 0, "192.0.2.1", Some("192.0.2.2"), "split").unwrap();
    panic_pause_all_lines_inner(&state);
    assert!(commit_route_drift(&state, &line, 0, "192.0.2.3", None, "late").is_err());
    let split = &storage::load_probes()[&line.id];
    assert!(split.rotation_detected && split.lock_triggered);
    assert_eq!(split.witness_ips, ["192.0.2.1", "192.0.2.2"]);
    assert_eq!(split.witness_count, 2);
}

#[tokio::test]
async fn replacing_a_locked_exit_preserves_the_latch_without_its_old_location() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::ExactIpLock;
    line.locked_ip = Some("192.0.2.1".into());
    state.config.write().lines[0] = line.clone();
    panic_pause_all_lines_inner(&state);
    let epoch = state.verification_epoch.load(Ordering::SeqCst);
    for imported in [false, true] {
        let mut report = sample(&line);
        report.city = Some("Seattle".into());
        report.lock_triggered = true;
        report.lock_message = Some("drift".into());
        state.commit_probe(&line, &mut report, epoch).unwrap();
        let mut next = state.config.read().clone();
        next.lines[0].exit.port += 1;
        if imported {
            commit_imported_config(&state, &mut next, Some(&[])).unwrap();
        } else {
            upsert_line_inner(&state, next.lines[0].clone(), Some(&line))
                .await
                .unwrap();
        }
        assert!(commit_route_drift(&state, &line, epoch, "192.0.2.3", None, "late").is_err());
        let saved = &storage::load_probes()[&line.id];
        assert!(saved.lock_triggered && !saved.ok);
        assert_eq!(saved.lock_message.as_deref(), Some("drift"));
        assert!(saved.exit_ip.is_none() && saved.city.is_none() && saved.country_code.is_none());
        assert_eq!(
            state.gateway.gate_state_of(&line.id),
            Some(LineGateState::PausedByLock)
        );
        line = next.lines[0].clone();
    }
}

#[tokio::test]
async fn changed_sentinel_exit_cannot_inherit_location_or_multiple_witnesses() {
    let (state, mut line) = live_line().await;
    let mut original = sample(&line);
    original.city = Some("Seattle".into());
    state.commit_probe(&line, &mut original, 0).unwrap();
    let observed = sentinel("192.0.2.2", Some("JP"));
    assert_eq!(
        commit_sentinel(&state, &line, &observed, 0, false),
        Some(true)
    );
    let changed = state.probes.read()[&line.id].clone();
    assert!(!changed.dual_source_match);
    assert!(changed.city.is_none());
    assert_eq!(changed.country_code.as_deref(), Some("JP"));
    line.protection_mode = ProtectionMode::RegionLock;
    assert!(apply_auto_lock_baseline(&mut line, &changed).is_none());
    line.locked_country_code = Some("JP".into());
    state.config.write().lines[0] = line.clone();
    let unknown = sentinel("192.0.2.3", None);
    assert_eq!(
        commit_sentinel(&state, &line, &unknown, 0, false),
        Some(true)
    );
    assert!(!fresh_verified_probe(&line, &state.probes.read()[&line.id]));
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Verifying)
    );
}

#[tokio::test]
async fn regional_swaps_require_dual_evidence_and_honor_an_intervening_stop() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::RegionLock;
    state.config.write().lines[0] = line.clone();
    let mut report = sample(&line);
    let commit = |p: &ProbeReport| {
        commit_verified_exit(&state, &line, p, 0, true, |target| target.exit.port = 10)
    };
    report.dual_source_match = false;
    assert!(commit(&report).is_err());
    assert!(validate_standby_promotion_report(&line, "standby", &report).is_err());
    report.dual_source_match = true;
    report.country_code = None;
    assert!(commit(&report).is_err());
    report.country_code = Some("US".into());
    panic_pause_all_lines_inner(&state);
    assert!(commit(&report).is_err());
    let persisted = storage::load_config().unwrap();
    assert_eq!(persisted.lines[0].exit, line.exit);
    assert!(persisted.lines[0].manual_paused);
}

#[tokio::test]
async fn recovered_primary_and_mismatched_country_do_not_consume_a_standby() {
    let (state, mut line) = live_line().await;
    line.auto_failover_standby = true;
    line.locked_country_code = Some("US".into());
    let mut standby = line.clone();
    standby.id = "same_country".into();
    standby.standby = true;
    standby.exit.port = 10;
    standby.local_port = 0;
    state.config.write().lines = vec![line.clone(), standby.clone()];
    let mut report = sample(&line);
    state.commit_probe(&line, &mut report, 0).unwrap();
    assert!(commit_standby_promotion(&state, &line, &standby, &report, true, 0).is_err());
    let mut offline = probe::failed_report(&line, "offline".into(), Utc::now()).0;
    state.commit_probe(&line, &mut offline, 0).unwrap();
    report.country_code = Some("JP".into());
    assert!(commit_standby_promotion(&state, &line, &standby, &report, true, 0).is_err());
    assert_eq!(state.config.read().lines.len(), 2);
    assert_eq!(state.config.read().lines[0].exit, line.exit);
}

#[tokio::test]
async fn initial_verification_needs_independent_matching_witnesses() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::ExactIpLock;
    state.config.write().lines[0] = line.clone();
    state.gateway.begin_verifying_line(&line.id, "test".into());
    let mut report = probe::failed_report(&line, String::new(), Utc::now()).0;
    report.ok = true;
    report.exit_ip = Some("192.0.2.1".into());
    report.witness_count = 1;
    state.commit_probe(&line, &mut report, 0).unwrap();
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Verifying)
    );
    assert!(state.config.read().lines[0].locked_ip.is_none());
    report.witness_count = 2;
    report.dual_source_match = true;
    let mut incomplete = report.clone();
    incomplete.exit_ip = None;
    assert!(!can_initialize_baseline(&incomplete));
    let mut latched = report.clone();
    latched.lock_triggered = true;
    assert!(!can_initialize_baseline(&latched));
    state.commit_probe(&line, &mut report, 0).unwrap();
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::Active)
    );
    assert_eq!(
        storage::load_config().unwrap().lines[0].locked_ip,
        report.exit_ip
    );
}

#[test]
fn completion_only_inserts_missing_domains() {
    let mut rules = vec![PacRule {
        id: "custom".into(),
        domain: "a.invalid".into(),
        line_id: "old".into(),
        note: "keep".into(),
        enabled: false,
        preset_id: None,
    }];
    assert_eq!(
        merge_pac_rules(
            &mut rules,
            vec!["A.invalid".into(), "b.invalid".into()],
            "new".into(),
            Some("bundle".into()),
            true,
            None,
        ),
        1
    );
    assert_eq!(rules[0].line_id, "old");
    assert_eq!(rules[0].note, "keep");
    assert!(!rules[0].enabled);
    assert_eq!(rules[1].line_id, "new");
}

#[tokio::test]
async fn corrupted_quota_ledger_is_preserved_and_cannot_clear_a_pause() {
    let (state, mut line) = live_line().await;
    line.daily_traffic_limit_mb = Some(1);
    line.pause_on_traffic_limit = true;
    upsert_line_inner(&state, line.clone(), None).await.unwrap();
    let path = storage::data_dir().unwrap().join("telemetry.json");
    std::fs::write(&path, b"{").unwrap();
    let restarted = Arc::new(AppState::new().unwrap());
    check_daily_traffic_budgets(&restarted);
    assert_eq!(
        restarted.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedManual)
    );
    assert!(toggle_line_pause_internal(&restarted, &line.id, false).is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"{");
}

#[tokio::test]
async fn a_newer_drift_invalidates_explicit_exit_confirmation() {
    let (state, mut line) = live_line().await;
    line.protection_mode = ProtectionMode::ExactIpLock;
    line.locked_ip = Some("192.0.2.1".into());
    state.config.write().lines[0] = line.clone();
    let mut confirmation = sample(&line);
    confirmation.probed_at -= chrono::Duration::seconds(1);
    let mut observation = sentinel("192.0.2.3", Some("US"));
    observation.lock_triggered = true;
    commit_sentinel(&state, &line, &observation, 0, false).unwrap();
    assert!(commit_verified_exit(&state, &line, &confirmation, 0, true, |_| {}).is_err());
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedByLock)
    );
    assert!(storage::load_probes()[&line.id].lock_triggered);
}

#[tokio::test]
async fn failure_to_save_new_exit_evidence_stops_the_old_listener() {
    let (state, line) = live_line().await;
    let path = storage::data_dir().unwrap().join("probes.json");
    if path.exists() {
        std::fs::rename(&path, path.with_extension("test-backup")).unwrap();
    }
    std::fs::create_dir(&path).unwrap();
    let change = commit_verified_exit(&state, &line, &sample(&line), 0, false, |slot| {
        slot.exit.port = 10
    });
    assert!(change.is_err());
    assert_eq!(storage::load_config().unwrap().lines[0].exit, line.exit);
    assert_eq!(state.config.read().lines[0].exit, line.exit);
    assert!(state.listener_matches(&line));
    assert_eq!(
        state.gateway.gate_state_of(&line.id),
        Some(LineGateState::PausedByLock)
    );
}

#[tokio::test]
async fn enabling_daily_pause_after_alert_enforces_existing_usage() {
    assert_quota_rearmed(true).await;
}

#[tokio::test]
async fn enabling_cycle_pause_after_alert_enforces_existing_usage() {
    assert_quota_rearmed(false).await;
}

async fn assert_quota_rearmed(daily: bool) {
    let (state, mut line) = live_line().await;
    let id = line.id.clone();
    line.daily_traffic_limit_mb = daily.then_some(1);
    line.billing_cycle_limit_gb = (!daily).then_some(1.0);
    line.pause_on_traffic_limit = false;
    line.pause_on_cycle_limit = false;
    upsert_line_inner(&state, line.clone(), None).await.unwrap();
    check_daily_traffic_budgets(&state);
    {
        let mut tele = state.telemetry.write();
        tele.daily_traffic_by_line
            .get_mut(&id)
            .unwrap()
            .accumulated_bytes = 1 << 20;
        tele.cycle_traffic_by_line
            .get_mut(&id)
            .unwrap()
            .accumulated_bytes = 1 << 30;
    }
    check_daily_traffic_budgets(&state);
    assert_eq!(
        state.gateway.gate_state_of(&id),
        Some(LineGateState::Active)
    );
    line.pause_on_traffic_limit = true;
    line.pause_on_cycle_limit = true;
    upsert_line_inner(&state, line, None).await.unwrap();
    assert_eq!(
        state.gateway.gate_state_of(&id),
        Some(LineGateState::PausedManual)
    );
    check_daily_traffic_budgets(&state);
    // Simulate a process exiting after the ledger write, before the config write.
    let mut stale = storage::load_config().unwrap();
    assert!(stale.lines[0].quota_paused);
    stale.lines[0].quota_paused = false;
    storage::save_config(&stale).unwrap();
    telemetry::save_telemetry_store(&state.telemetry.read());
    let restarted = AppState::new().unwrap();
    assert!(restarted.config.read().lines[0].quota_paused);
    assert_eq!(
        restarted.gateway.gate_state_of(&id),
        Some(LineGateState::PausedManual)
    );
}
