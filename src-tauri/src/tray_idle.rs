use super::AppState;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tauri::{AppHandle, Manager, WebviewWindow};

// An odd generation belongs to one particular hide. Reopening invalidates both
// queued IPC and a pending asynchronous WebView2 suspension.
#[derive(Default, Clone)]
pub(super) struct TraySession {
    generation: Arc<AtomicU64>,
    lifecycle: Arc<parking_lot::Mutex<Lifecycle>>,
}

// Release only the last, idle UI window. Explicit app exits and the gateway
// lifetime are independent of this transition.
#[derive(Default)]
struct Lifecycle {
    #[cfg(windows)]
    last_idle: Option<u64>,
    releasing: bool,
    reopen: bool,
    creating: bool,
    placement: Option<(tauri::PhysicalPosition<i32>, tauri::PhysicalSize<u32>)>,
}

impl Lifecycle {
    fn defer_show(&mut self) -> bool {
        if self.releasing {
            self.reopen = true;
        }
        self.releasing || self.creating
    }

    fn finish_release(&mut self, code: Option<i32>, quitting: bool) -> Option<bool> {
        if !self.releasing || code.is_some() || quitting {
            return None;
        }
        self.releasing = false;
        Some(std::mem::take(&mut self.reopen))
    }
}

impl TraySession {
    fn hide(&self) -> u64 {
        let mut previous = self.generation.load(Ordering::Acquire);
        loop {
            let next = previous.wrapping_add(2) | 1;
            match self.generation.compare_exchange_weak(
                previous,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(current) => previous = current,
            }
        }
    }

    fn restore(&self) -> bool {
        self.generation.fetch_and(!1, Ordering::AcqRel) & 1 != 0
    }

    fn current(&self, ticket: u64) -> bool {
        ticket & 1 != 0 && self.generation.load(Ordering::Acquire) == ticket
    }

    fn cycle(&self) -> u64 {
        self.generation.load(Ordering::Acquire) & !1
    }
}

pub(super) fn startup_context(
    mut context: tauri::Context<tauri::Wry>,
    hidden: bool,
) -> tauri::Context<tauri::Wry> {
    // Keep the full window config for the first tray click. The Rust setup,
    // including cold-start gates, runs even when no WebView has been created.
    if cfg!(windows)
        && hidden
        && let Some(main) = context
            .config_mut()
            .app
            .windows
            .iter_mut()
            .find(|w| w.label == "main")
    {
        main.create = false;
    }
    context
}

pub(super) fn hidden(app: &AppHandle) {
    app.state::<Arc<AppState>>().tray_session.hide();
    notify_hidden(app);
}

pub(super) fn notify_hidden(app: &AppHandle) {
    let state = app.state::<Arc<AppState>>();
    let ticket = state.tray_session.generation.load(Ordering::Acquire);
    if state.tray_session.current(ticket)
        && let Some(window) = app.get_webview_window("main")
        && matches!(window.is_visible(), Ok(false))
    {
        let _ = window.eval(format!(
            "window.dispatchEvent(new CustomEvent('anchorip:tray',{{detail:{ticket}}}))"
        ));
    }
}

pub(super) fn handle_run_event(app: &AppHandle, event: tauri::RunEvent) {
    if let tauri::RunEvent::ExitRequested { code, api, .. } = event {
        let state = app.state::<Arc<AppState>>();
        let reopen = state
            .tray_session
            .lifecycle
            .lock()
            .finish_release(code, state.quitting.load(Ordering::Acquire));
        if let Some(reopen) = reopen {
            api.prevent_exit();
            if reopen {
                show(app);
            }
        }
    }
}

fn present(window: &WebviewWindow) {
    restore(window);
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
}

pub(super) fn show(app: &AppHandle) {
    let handle = app.clone();
    let requested = app.state::<Arc<AppState>>().tray_session.cycle();
    let _ = app.run_on_main_thread(move || {
        let state = handle.state::<Arc<AppState>>();
        if state.quitting.load(Ordering::Acquire)
            || state.tray_session.cycle() != requested
            || state.tray_session.lifecycle.lock().defer_show()
        {
            return;
        }
        if let Some(window) = handle.get_webview_window("main") {
            present(&window);
            return;
        }
        let Some(config) = handle
            .config()
            .app
            .windows
            .iter()
            .find(|w| w.label == "main")
            .cloned()
        else {
            return;
        };
        state.tray_session.lifecycle.lock().creating = true;
        // The new page must never receive the previous window's hide ticket.
        state.tray_session.restore();
        let app = handle.clone();
        // WebView2 creation cannot run synchronously inside a Windows menu callback.
        tauri::async_runtime::spawn_blocking(move || {
            let result = tauri::WebviewWindowBuilder::from_config(&app, &config)
                .and_then(|builder| builder.visible(false).build());
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || {
                let live = handle.state::<Arc<AppState>>();
                live.tray_session.lifecycle.lock().creating = false;
                if live.quitting.load(Ordering::Acquire) || live.tray_session.cycle() != requested {
                    return;
                }
                let Ok(window) = result else {
                    live.push_event(crate::model::GuardEvent {
                        id: uuid::Uuid::new_v4().to_string(),
                        ts: chrono::Utc::now(),
                        line_id: None,
                        line_name: "AnchorIP Studio".into(),
                        kind: "window_open_failed".into(),
                        severity: "error".into(),
                        message: "无法创建主窗口，请从托盘重试".into(),
                        detail: None,
                    });
                    return;
                };
                let placement = live.tray_session.lifecycle.lock().placement.take();
                if let Some((position, size)) = placement {
                    let _ = window.set_size(size);
                    let _ = window.set_position(position);
                    if !matches!(window.current_monitor(), Ok(Some(_))) {
                        let _ = window.center();
                    }
                }
                present(&window);
            });
        });
    });
}

pub(super) fn restore(window: &WebviewWindow) {
    let session = &window.state::<Arc<AppState>>().tray_session;
    let ticket = session.generation.load(Ordering::Acquire);
    if session.restore() {
        #[cfg(windows)]
        let _ = window.with_webview(|webview| resume_controller(&webview.controller()));
        let _ = window.eval(format!(
            "window.dispatchEvent(new CustomEvent('anchorip:restored',{{detail:{ticket}}}))"
        ));
    }
}

#[cfg(windows)]
fn discard_idle_window(window: &WebviewWindow, session: &TraySession) -> bool {
    if !matches!(window.is_fullscreen(), Ok(false))
        || !matches!(window.is_maximized(), Ok(false))
        || !matches!(window.is_minimized(), Ok(false))
        || window.app_handle().webview_windows().len() != 1
    {
        return false;
    }
    let (Ok(position), Ok(size)) = (window.outer_position(), window.inner_size()) else {
        return false;
    };
    {
        let mut lifecycle = session.lifecycle.lock();
        if lifecycle.creating || lifecycle.releasing {
            return false;
        }
        lifecycle.placement = Some((position, size));
        lifecycle.releasing = true;
    }
    if window.destroy().is_ok() {
        return true;
    }
    let mut lifecycle = session.lifecycle.lock();
    lifecycle.releasing = false;
    lifecycle.placement = None;
    false
}

#[tauri::command]
pub(super) fn suspend_hidden_window(window: WebviewWindow, ticket: u64, discardable: Option<bool>) {
    #[cfg(not(windows))]
    let _ = (window, ticket, discardable);
    #[cfg(windows)]
    {
        let app = window.app_handle().clone();
        let _ = app.run_on_main_thread(move || {
            let state = window.state::<Arc<AppState>>();
            let session = state.tray_session.clone();
            if window.label() != "main"
                || state.quitting.load(Ordering::Acquire)
                || !session.current(ticket)
                || session.lifecycle.lock().releasing
                || !matches!(window.is_visible(), Ok(false))
            {
                return;
            }
            if session.lifecycle.lock().last_idle.replace(ticket) == Some(ticket) {
                return;
            }
            if discardable == Some(true) && discard_idle_window(&window, &session) {
                return;
            }
            let handle = window.app_handle().clone();
            let _ = window.with_webview(move |view| {
                if session.current(ticket) {
                    suspend_controller(view.controller(), session, ticket, handle);
                }
            });
        });
    }
}

#[cfg(windows)]
use webview2_com::Microsoft::Web::WebView2::Win32::{
    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    ICoreWebView2_3, ICoreWebView2_19, ICoreWebView2Controller,
};
#[cfg(windows)]
use windows_core::Interface;

#[cfg(windows)]
fn resume_controller(controller: &ICoreWebView2Controller) {
    // All COM calls run on the WebView's UI thread. Older runtimes may only
    // implement one of the two optional interfaces.
    unsafe {
        let _ = controller.SetIsVisible(true);
        if let Ok(core) = controller.CoreWebView2() {
            if let Ok(memory) = core.cast::<ICoreWebView2_19>() {
                let _ =
                    memory.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL);
            }
            if let Ok(suspend) = core.cast::<ICoreWebView2_3>() {
                let _ = suspend.Resume();
            }
        }
    }
}

#[cfg(windows)]
fn reclaim_after_idle(app: AppHandle, session: TraySession, ticket: u64) {
    // Let Chromium finish background cleanup. A quick reopen should not incur
    // page faults. Verify ownership and suspension only after the delay.
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        if session.current(ticket)
            && let Some(window) = app.get_webview_window("main")
        {
            let _ = window.with_webview(move |view| {
                if session.current(ticket)
                    && let Ok(core) = unsafe { view.controller().CoreWebView2() }
                {
                    crate::tray_memory::reclaim(&core, move || session.current(ticket));
                }
            });
        }
    });
}

#[cfg(windows)]
fn suspend_controller(
    controller: ICoreWebView2Controller,
    session: TraySession,
    ticket: u64,
    app: AppHandle,
) {
    // Hide and suspend only the renderer. Retain its JS heap (including drafts);
    // gateway listeners, guards and global shortcuts belong to the Rust runtime.
    unsafe {
        let Ok(core) = controller.CoreWebView2() else {
            return;
        };
        if controller.SetIsVisible(false).is_err() {
            return;
        }
        if let Ok(memory) = core.cast::<ICoreWebView2_19>() {
            let _ = memory.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
        }
        if let Ok(suspend) = core.cast::<ICoreWebView2_3>() {
            let done = webview2_com::TrySuspendCompletedHandler::create(Box::new(
                move |status, suspended| {
                    if status.is_ok() && suspended && session.current(ticket) {
                        reclaim_after_idle(app, session.clone(), ticket);
                    }
                    if suspended
                        && !session.current(ticket)
                        && session.generation.load(Ordering::Acquire) & 1 == 0
                    {
                        resume_controller(&controller);
                    }
                    Ok(())
                },
            ));
            let _ = suspend.TrySuspend(&done);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_automatic_exit_from_an_expected_discard_is_prevented() {
        let mut lifecycle = Lifecycle::default();
        assert_eq!(lifecycle.finish_release(None, false), None);
        lifecycle.releasing = true;
        assert_eq!(lifecycle.finish_release(Some(0), false), None);
        assert_eq!(lifecycle.finish_release(Some(1), false), None);
        assert_eq!(lifecycle.finish_release(None, true), None);
        assert_eq!(lifecycle.finish_release(None, false), Some(false));
        assert_eq!(lifecycle.finish_release(None, false), None);
        assert!(!lifecycle.defer_show());
    }

    #[test]
    fn a_wake_racing_window_release_is_replayed_once_after_teardown() {
        let mut lifecycle = Lifecycle {
            releasing: true,
            ..Default::default()
        };
        assert!(lifecycle.defer_show());
        assert!(lifecycle.defer_show());
        assert_eq!(lifecycle.finish_release(None, false), Some(true));
        assert!(!lifecycle.defer_show());
        lifecycle.creating = true;
        assert!(lifecycle.defer_show());
        lifecycle.creating = false;
        lifecycle.releasing = true;
        assert_eq!(lifecycle.finish_release(None, false), Some(false));
    }

    #[tokio::test]
    async fn emergency_stop_in_the_tray_severs_a_live_tunnel_and_survives_restore() {
        use anchor_gateway::{ChainMode, LineGateState, dial::dial_hops};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        use tokio::time::{Duration, timeout};

        let state = Arc::new(AppState::new().unwrap());
        let exit = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let (_, mut line) = crate::storage::parse_batch_proxy_lines(
            &format!("http://{}", exit.local_addr().unwrap()),
            &[],
            ChainMode::Direct,
            false,
        )
        .pop()
        .unwrap();
        line.local_port = TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        crate::upsert_line_inner(&state, line.clone(), None)
            .await
            .unwrap();
        let local = [anchor_gateway::ProxyEndpoint {
            port: line.local_port,
            ..line.exit.clone()
        }];
        let peer = tokio::spawn(async move {
            let (socket, _) = exit.accept().await.unwrap();
            let mut reader = BufReader::new(socket);
            let mut header = String::new();
            while !header.ends_with("\r\n\r\n") {
                assert!(reader.read_line(&mut header).await.unwrap() > 0);
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .await
                .unwrap();
            let byte = reader.read_u8().await.unwrap();
            reader.get_mut().write_u8(byte).await.unwrap();
            reader
        });
        timeout(Duration::from_secs(4), async {
            let mut client = dial_hops(&local, "127.0.0.1", 9).await.unwrap();
            let ticket = state.tray_session.hide();
            client.write_u8(7).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), 7);
            let mut remote = peer.await.unwrap();
            crate::panic_pause_all_lines_inner(&state);
            assert!(client.read_u8().await.is_err());
            assert!(remote.read_u8().await.is_err());
            assert!(state.tray_session.restore());
            assert!(!state.tray_session.current(ticket));
            assert!(dial_hops(&local, "127.0.0.1", 9).await.is_err());
            let snapshot = &state.gateway.snapshots()[0];
            assert_eq!(snapshot.gate_state, LineGateState::PausedManual);
            assert!(snapshot.blocked_connections > 0);
        })
        .await
        .expect("a paused tunnel must close at both ends");
    }

    #[test]
    fn delayed_idle_callbacks_cannot_suspend_a_reopened_window_or_a_later_session() {
        let session = TraySession::default();
        assert!(!session.current(0));
        let first = session.hide();
        let requested = session.cycle();
        assert!(session.current(first));
        let callback = session.clone();
        assert!(session.restore());
        assert!(!callback.current(first));
        assert_eq!(session.cycle(), requested);
        let second = session.hide();
        assert_ne!(session.cycle(), requested);
        assert!(session.current(second));
        assert!(!callback.current(first));
        assert!(session.restore());
        assert!(!session.restore());
        assert!(!callback.current(second));
    }
}
