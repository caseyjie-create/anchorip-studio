use crate::AppState;
use crate::model::{StudioConfig, WorkspaceKind};
use anchor_gateway::{LineGateState, LineRuntimeSnapshot};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::AppHandle;

pub const TRAY_ID: &str = "anchorip-main-tray";

/// Computes a lightweight fingerprint of tray-visible state so we ONLY rebuild the native
/// context menu when lines, workspaces, or gate states actually change (avoiding menu flicker
/// or dismissal while the user has the Windows tray menu open).
pub fn compute_tray_fingerprint(cfg: &StudioConfig, snapshots: &[LineRuntimeSnapshot]) -> u64 {
    let mut h = DefaultHasher::new();
    cfg.domain_guard_enabled.hash(&mut h);
    for l in &cfg.lines {
        l.id.hash(&mut h);
        l.name.hash(&mut h);
        l.local_port.hash(&mut h);
        l.enabled.hash(&mut h);
        l.standby.hash(&mut h);
        l.manual_paused.hash(&mut h);
        l.quota_paused.hash(&mut h);
    }
    for s in snapshots {
        s.line_id.hash(&mut h);
        s.gate_state.as_u8().hash(&mut h);
        s.listening.hash(&mut h);
    }
    for ws in cfg
        .workspaces
        .iter()
        .filter(|ws| {
            matches!(
                ws.kind,
                WorkspaceKind::Browser | WorkspaceKind::Terminal | WorkspaceKind::App
            )
        })
        .take(8)
    {
        ws.id.hash(&mut h);
        ws.name.hash(&mut h);
    }
    h.finish()
}

pub fn build_tray_menu(
    app: &AppHandle,
    cfg: &StudioConfig,
    snapshots: &[LineRuntimeSnapshot],
) -> tauri::Result<Menu<tauri::Wry>> {
    let active_count = snapshots
        .iter()
        .filter(|s| s.listening && s.gate_state == LineGateState::Active)
        .count();
    let lock_count = snapshots
        .iter()
        .filter(|s| s.gate_state == LineGateState::PausedByLock)
        .count();
    let manual_paused_count = cfg
        .lines
        .iter()
        .filter(|l| l.enabled && !l.standby && l.manual_paused)
        .count();

    let status_text = if lock_count > 0 {
        format!("⚠ 熔断暂停 {lock_count} 条 · 正常运行 {active_count} 条")
    } else if active_count > 0 {
        format!("● 守护中 · 正常运行 {active_count} 条专线")
    } else {
        "○ 暂无运行中的固定 IP 专线".to_owned()
    };

    let status_item = MenuItem::with_id(app, "status_readonly", status_text, false, None::<&str>)?;
    let show = MenuItem::with_id(app, "show", "打开 AnchorIP Studio", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let pair_ext = MenuItem::with_id(app, "open_pair_page", "一键连接浏览器扩展", true, None::<&str>)?;
    let probe_now = MenuItem::with_id(app, "probe_all", "立即全量复检固定出口", true, None::<&str>)?;
    let panic_pause = MenuItem::with_id(
        app,
        "panic_pause_all",
        "一键紧急全部暂停 (Panic)",
        active_count > 0,
        None::<&str>,
    )?;
    let resume_manual = MenuItem::with_id(
        app,
        "resume_manual_all",
        format!("恢复全部手动暂停专线 ({manual_paused_count})"),
        manual_paused_count > 0,
        None::<&str>,
    )?;

    let menu = Menu::new(app)?;
    menu.append(&status_item)?;
    menu.append(&show)?;
    menu.append(&sep1)?;
    menu.append(&pair_ext)?;
    menu.append(&probe_now)?;
    menu.append(&panic_pause)?;
    if manual_paused_count > 0 {
        menu.append(&resume_manual)?;
    }

    let quick_workspaces: Vec<_> = cfg
        .workspaces
        .iter()
        .filter(|ws| {
            matches!(
                ws.kind,
                WorkspaceKind::Browser | WorkspaceKind::Terminal | WorkspaceKind::App
            )
        })
        .take(8)
        .collect();
    if !quick_workspaces.is_empty() {
        let ws_sub = Submenu::new(app, "快捷启动隔离工作空间", true)?;
        for ws in quick_workspaces {
            let item = MenuItem::with_id(
                app,
                format!("launch_ws:{}", ws.id),
                &ws.name,
                true,
                None::<&str>,
            )?;
            ws_sub.append(&item)?;
        }
        menu.append(&ws_sub)?;
    }

    let copyable_lines: Vec<_> = cfg
        .lines
        .iter()
        .filter(|l| l.enabled && !l.standby && l.local_port > 0)
        .take(8)
        .collect();
    if !copyable_lines.is_empty() {
        let port_sub = Submenu::new(app, "复制本地代理端口", true)?;
        for l in copyable_lines {
            let label = format!("{} · 127.0.0.1:{}", l.name, l.local_port);
            let item = MenuItem::with_id(
                app,
                format!("copy_port:{}", l.local_port),
                label,
                true,
                None::<&str>,
            )?;
            port_sub.append(&item)?;
        }
        menu.append(&port_sub)?;
    }

    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "退出 AnchorIP Studio", true, None::<&str>)?;
    menu.append(&sep2)?;
    menu.append(&quit)?;
    Ok(menu)
}

pub fn refresh_tray_if_changed(state: &Arc<AppState>) {
    let Some(app) = state.app_handle.read().clone() else {
        return;
    };
    let snaps = state.gateway.snapshots();
    let (cfg, fp) = {
        let cfg = state.config.read();
        let fp = compute_tray_fingerprint(&cfg, &snaps);
        if state.last_tray_fingerprint.load(Ordering::Relaxed) == fp {
            return;
        }
        (cfg.clone(), fp)
    };
    if let Some(tray) = app.tray_by_id(TRAY_ID)
        && let Ok(menu) = build_tray_menu(&app, &cfg, &snaps)
        && tray.set_menu(Some(menu)).is_ok()
    {
        state.last_tray_fingerprint.store(fp, Ordering::Relaxed);
    }
}

fn copy_text_to_os_clipboard(text: &str) {
    #[cfg(windows)]
    {
        use std::io::Write;
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(mut child) = Command::new("clip.exe")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};
        if let Ok(mut child) = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }
}

pub fn setup_tray(app: &tauri::App, state: Arc<AppState>) -> tauri::Result<()> {
    let handle = app.handle().clone();
    let cfg = state.config.read().clone();
    let snaps = state.gateway.snapshots();
    let fp = compute_tray_fingerprint(&cfg, &snaps);
    state.last_tray_fingerprint.store(fp, Ordering::Relaxed);
    let menu = build_tray_menu(&handle, &cfg, &snaps)?;

    let tray_state = Arc::clone(&state);
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("AnchorIP Studio · 固定 IP 工作空间与防漂移卫士（托盘守护中）");
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    let _tray = builder
        .on_menu_event(move |app, event| {
            let id = event.id.as_ref();
            if id == "show" {
                crate::tray_idle::show(app);
            } else if id == "open_pair_page" {
                let port = {
                    let p = tray_state.config.read().local_api_port;
                    if p == 0 { 18199 } else { p }
                };
                let ticket = tray_state.extension_pairing.create_ticket();
                let url = format!("http://127.0.0.1:{port}/pair#ticket={ticket}");
                use tauri_plugin_opener::OpenerExt;
                let _ = app.opener().open_url(url, None::<&str>);
            } else if id == "probe_all" {
                let st = Arc::clone(&tray_state);
                tauri::async_runtime::spawn(async move {
                    let _ = crate::run_upstream_check(&st, false).await;
                    let _ = crate::probe_all_enabled_lines(&st).await;
                    refresh_tray_if_changed(&st);
                });
            } else if id == "panic_pause_all" {
                let st = Arc::clone(&tray_state);
                tauri::async_runtime::spawn(async move {
                    crate::panic_pause_all_lines_inner(&st);
                    refresh_tray_if_changed(&st);
                });
            } else if id == "resume_manual_all" {
                let st = Arc::clone(&tray_state);
                tauri::async_runtime::spawn(async move {
                    crate::resume_manual_paused_lines_inner(&st).await;
                    refresh_tray_if_changed(&st);
                });
            } else if let Some(ws_id) = id.strip_prefix("launch_ws:") {
                let st = Arc::clone(&tray_state);
                let ws_owned = ws_id.to_owned();
                tauri::async_runtime::spawn(async move {
                    let ws_name = st
                        .config
                        .read()
                        .workspaces
                        .iter()
                        .find(|w| w.id == ws_owned)
                        .map(|w| w.name.clone())
                        .unwrap_or_else(|| "隔离工作空间".to_owned());
                    let risk = crate::evaluate_workspace_risk_for_state(&st, &ws_owned);
                    if risk.has_risk && risk.risk_level == "high" {
                        st.push_event(crate::model::GuardEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            ts: chrono::Utc::now(),
                            line_id: None,
                            line_name: ws_name,
                            kind: "workspace_cooldown_blocked".to_owned(),
                            severity: "warn".to_owned(),
                            message: format!(
                                "{}（托盘快捷启动已自动拦截，请在主界面切换空闲专线或确认继续）",
                                risk.message
                            ),
                            detail: risk.conflict_exit_ip,
                        });
                        st.focus_main_window();
                        return;
                    }
                    if let Err(err) = crate::launch_workspace_internal(&st, &ws_owned).await {
                        st.push_event(crate::model::GuardEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            ts: chrono::Utc::now(),
                            line_id: None,
                            line_name: ws_name,
                            kind: "workspace_launch_failed".to_owned(),
                            severity: "error".to_owned(),
                            message: format!("托盘启动隔离工作空间失败：{err}"),
                            detail: None,
                        });
                        st.focus_main_window();
                    }
                });
            } else if let Some(port_str) = id.strip_prefix("copy_port:") {
                let addr = format!("127.0.0.1:{port_str}");
                std::thread::spawn(move || {
                    copy_text_to_os_clipboard(&addr);
                });
            } else if id == "quit" {
                tray_state.quitting.store(true, Ordering::Release);
                tray_state.harvest_and_flush_traffic_ledger();
                tray_state.hotkey.unregister();
                tray_state.remote_panel.stop();
                tray_state.agent_leases.release_all(&tray_state.gateway);
                tray_state.ssh_jump.shutdown_all();
                tray_state.gateway.shutdown_all();
                app.exit(0);
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                crate::tray_idle::show(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::WorkspaceConfig;
    use chrono::Utc;

    #[test]
    fn tray_fingerprint_matches_menu_workspace_kind_filter() {
        let mut cfg = StudioConfig::default();
        let fp_empty = compute_tray_fingerprint(&cfg, &[]);

        // App-kind workspaces now appear in tray submenu (e.g. Antigravity), so fingerprint MUST update
        cfg.workspaces.push(WorkspaceConfig {
            id: "ws_app".to_owned(),
            name: "Desktop App".to_owned(),
            kind: WorkspaceKind::App,
            line_id: "l1".to_owned(),
            preset_id: None,
            category: None,
            browser: None,
            startup_urls: Vec::new(),
            project_dir: None,
            app_command: None,
            preflight_check: true,
            block_webrtc_leak: true,
            disable_quic: true,
            align_timezone_lang: true,
            cdp_enabled: false,
            cdp_port: None,
            custom_browser_path: None,
            created_at: Utc::now(),
        });
        let fp_with_app = compute_tray_fingerprint(&cfg, &[]);
        assert_ne!(fp_with_app, fp_empty);

        // Browser-kind workspace DOES appear in tray submenu -> fingerprint MUST update again
        cfg.workspaces.push(WorkspaceConfig {
            id: "ws_browser".to_owned(),
            name: "Claude Browser".to_owned(),
            kind: WorkspaceKind::Browser,
            line_id: "l1".to_owned(),
            preset_id: None,
            category: None,
            browser: None,
            startup_urls: Vec::new(),
            project_dir: None,
            app_command: None,
            preflight_check: true,
            block_webrtc_leak: true,
            disable_quic: true,
            align_timezone_lang: true,
            cdp_enabled: false,
            cdp_port: None,
            custom_browser_path: None,
            created_at: Utc::now(),
        });
        assert_ne!(compute_tray_fingerprint(&cfg, &[]), fp_with_app);
    }
}
