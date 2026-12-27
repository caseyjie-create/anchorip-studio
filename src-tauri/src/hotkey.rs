//! Lightweight OS-level Global Emergency Panic Kill Hotkey (zero extra crates).
//!
//! On Windows uses native `RegisterHotKey` / `UnregisterHotKey` on a dedicated Win32 message thread
//! so pressing e.g. `Ctrl+Shift+Alt+X` works even when AnchorIP Studio is minimized to tray.
//! If another application already holds the hotkey, returns an actionable warning without crashing.

use parking_lot::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedHotkey {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub vk: u32,
}

/// Parses human-readable shortcut strings like `"Ctrl+Shift+Alt+X"` or `"Ctrl+Alt+K"`.
/// Requires at least 2 modifier keys + 1 alphanumeric/F-key to avoid hijacking normal typing.
pub fn parse_hotkey_spec(raw: &str) -> Result<ParsedHotkey, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("热键不能为空".to_owned());
    }
    let mut ctrl = false;
    let mut alt = false;
    let mut shift = false;
    let mut key_token: Option<String> = None;

    for part in trimmed.split('+').map(str::trim).filter(|s| !s.is_empty()) {
        match part.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => ctrl = true,
            "alt" | "option" => alt = true,
            "shift" => shift = true,
            other => {
                if key_token.is_some() {
                    return Err(format!("热键只能包含一个主键（发现多余按键: {other}）"));
                }
                key_token = Some(other.to_ascii_uppercase());
            }
        }
    }

    let mod_count = u8::from(ctrl) + u8::from(alt) + u8::from(shift);
    if mod_count < 2 {
        return Err("为防止误触，全局紧急熔断热键至少需要 2 个修饰键（如 Ctrl+Shift+Alt+X）".to_owned());
    }

    let key = key_token.ok_or_else(|| "请指定一个主键（如 X / K / F12）".to_owned())?;
    let vk = if key.len() == 1 {
        let ch = key.as_bytes()[0];
        if ch.is_ascii_uppercase() || ch.is_ascii_digit() {
            ch as u32
        } else {
            return Err(format!("不支持的主键: {key}"));
        }
    } else if let Some(num_str) = key.strip_prefix('F')
        && let Ok(n) = num_str.parse::<u32>()
        && (1..=12).contains(&n)
    {
        0x70 + (n - 1) // VK_F1..VK_F12
    } else {
        return Err(format!("不支持的主键: {key}（支持 A-Z / 0-9 / F1-F12）"));
    };

    Ok(ParsedHotkey {
        ctrl,
        alt,
        shift,
        vk,
    })
}

struct HotkeyRuntime {
    thread_id: u32,
    join: Option<std::thread::JoinHandle<()>>,
    active_spec: Option<String>,
    active_cb: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
}

pub struct GlobalHotkeyManager {
    inner: Mutex<HotkeyRuntime>,
}

impl Default for GlobalHotkeyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl GlobalHotkeyManager {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HotkeyRuntime {
                thread_id: 0,
                join: None,
                active_spec: None,
                active_cb: None,
            }),
        }
    }

    fn unregister_locked(rt: &mut HotkeyRuntime) {
        #[cfg(windows)]
        {
            let tid = std::mem::take(&mut rt.thread_id);
            if tid != 0 {
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                        tid,
                        windows_sys::Win32::UI::WindowsAndMessaging::WM_QUIT,
                        0,
                        0,
                    );
                }
            }
            if let Some(j) = rt.join.take() {
                let _ = j.join();
            }
        }
        #[cfg(not(windows))]
        {
            rt.thread_id = 0;
            let _ = rt.join.take();
        }
        rt.active_spec = None;
        rt.active_cb = None;
    }

    pub fn unregister(&self) {
        let mut rt = self.inner.lock();
        Self::unregister_locked(&mut rt);
    }

    fn bind_parsed_locked(
        rt: &mut HotkeyRuntime,
        raw: &str,
        parsed: ParsedHotkey,
        cb: std::sync::Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), String> {
        #[cfg(windows)]
        {
            use std::sync::mpsc;
            use windows_sys::Win32::System::Threading::GetCurrentThreadId;
            use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
                MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, RegisterHotKey, UnregisterHotKey,
            };
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                GetMessageW, MSG, PM_NOREMOVE, PeekMessageW, WM_HOTKEY,
            };

            let mut mods = MOD_NOREPEAT;
            if parsed.ctrl {
                mods |= MOD_CONTROL;
            }
            if parsed.alt {
                mods |= MOD_ALT;
            }
            if parsed.shift {
                mods |= MOD_SHIFT;
            }

            let (tx, rx) = mpsc::channel::<Result<u32, String>>();
            let spec_owned = raw.to_owned();
            let cb_thread = std::sync::Arc::clone(&cb);
            let join = std::thread::spawn(move || {
                let tid = unsafe { GetCurrentThreadId() };
                let mut msg: MSG = unsafe { std::mem::zeroed() };
                unsafe {
                    PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_NOREMOVE);
                }

                const HOTKEY_ID: i32 = 0x4150; // "AP"
                let ok = unsafe { RegisterHotKey(std::ptr::null_mut(), HOTKEY_ID, mods, parsed.vk) };
                if ok == 0 {
                    let _ = tx.send(Err(format!(
                        "全局热键 {spec_owned} 注册失败（可能已被其他程序占用），请更换组合键"
                    )));
                    return;
                }
                let _ = tx.send(Ok(tid));

                loop {
                    let ret = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
                    if ret <= 0 {
                        break;
                    }
                    if msg.message == WM_HOTKEY && msg.wParam as i32 == HOTKEY_ID {
                        cb_thread();
                    }
                }
                unsafe {
                    UnregisterHotKey(std::ptr::null_mut(), HOTKEY_ID);
                }
            });

            match rx.recv_timeout(std::time::Duration::from_secs(2)) {
                Ok(Ok(tid)) => {
                    rt.thread_id = tid;
                    rt.join = Some(join);
                    rt.active_spec = Some(raw.to_owned());
                    rt.active_cb = Some(cb);
                    Ok(())
                }
                Ok(Err(e)) => {
                    let _ = join.join();
                    Err(e)
                }
                Err(_) => Err("全局热键线程初始化超时".to_owned()),
            }
        }

        #[cfg(not(windows))]
        {
            let _ = (parsed, raw, cb, rt);
            Err(
                "当前版本全局系统级紧急热键仅支持 Windows；macOS / Linux 请使用应用内 Ctrl+K / Cmd+K 命令面板或菜单栏一键急停"
                    .to_owned(),
            )
        }
    }

    pub fn register<F>(&self, spec: Option<&str>, on_trigger: F) -> Result<Option<String>, String>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let mut rt = self.inner.lock();
        let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
            Self::unregister_locked(&mut rt);
            return Ok(None);
        };
        // Validate syntax BEFORE tearing down an already-working emergency hotkey!
        let parsed = parse_hotkey_spec(raw)?;
        let prev = rt
            .active_spec
            .clone()
            .zip(rt.active_cb.clone());
        Self::unregister_locked(&mut rt);

        let cb: std::sync::Arc<dyn Fn() + Send + Sync> = std::sync::Arc::new(on_trigger);
        match Self::bind_parsed_locked(&mut rt, raw, parsed, cb) {
            Ok(()) => Ok(Some(raw.to_owned())),
            Err(err) => {
                // Roll back to the previously active hotkey if Win32 `RegisterHotKey` failed!
                if let Some((old_spec, old_cb)) = prev
                    && let Ok(old_parsed) = parse_hotkey_spec(&old_spec)
                {
                    let _ = Self::bind_parsed_locked(&mut rt, &old_spec, old_parsed, old_cb);
                }
                Err(err)
            }
        }
    }
}

impl Drop for GlobalHotkeyManager {
    fn drop(&mut self) {
        self.unregister();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_multi_modifier_hotkeys_and_rejects_single_key_accidents() {
        let p = parse_hotkey_spec("Ctrl+Shift+Alt+X").expect("valid");
        assert!(p.ctrl && p.shift && p.alt);
        assert_eq!(p.vk, b'X' as u32);

        let f = parse_hotkey_spec("Ctrl+Alt+F12").expect("valid F12");
        assert_eq!(f.vk, 0x7B);

        assert!(parse_hotkey_spec("Ctrl+X").is_err(), "1 modifier must be rejected");
        assert!(parse_hotkey_spec("X").is_err());
        assert!(parse_hotkey_spec("Ctrl+Alt+").is_err());
    }
}
