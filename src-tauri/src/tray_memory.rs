//! One best-effort working-set trim for the suspended main WebView on Windows.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use webview2_com::{
    GetProcessExtendedInfosCompletedHandler,
    Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_PROCESS_KIND, COREWEBVIEW2_PROCESS_KIND_BROWSER,
        COREWEBVIEW2_PROCESS_KIND_RENDERER, ICoreWebView2, ICoreWebView2_2, ICoreWebView2_3,
        ICoreWebView2_20, ICoreWebView2Environment13, ICoreWebView2FrameInfo2,
        ICoreWebView2ProcessExtendedInfoCollection, ICoreWebView2ProcessInfo,
    },
};
use windows_core::{BOOL, Interface};
use windows_sys::{
    Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation},
    Win32::{
        Foundation::{FILETIME, HANDLE, WAIT_TIMEOUT},
        System::{
            ProcessStatus::K32EmptyWorkingSet,
            SystemInformation::GetSystemTimePreciseAsFileTime,
            Threading::{
                GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_BASIC_INFORMATION,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SYNCHRONIZE,
                QueryFullProcessImageNameW, WaitForSingleObject,
            },
        },
    },
};

type Member = (u32, COREWEBVIEW2_PROCESS_KIND);

fn member(info: ICoreWebView2ProcessInfo) -> Option<Member> {
    let mut pid = 0;
    let mut kind = COREWEBVIEW2_PROCESS_KIND::default();
    unsafe {
        info.ProcessId(&mut pid).ok()?;
        info.Kind(&mut kind).ok()?;
    }
    let pid = u32::try_from(pid).ok()?;
    (pid != 0 && pid != std::process::id()).then_some((pid, kind))
}

// A browser can host multiple WebViews. Require an unchanged group and exactly
// our main frame. Do not inspect frame names, URLs or any page content.
fn exclusive_renderer(
    extended: ICoreWebView2ProcessExtendedInfoCollection,
    members: &[Member],
    frame: u32,
) -> Option<u32> {
    let mut remaining = members.to_vec();
    let mut pages = Vec::new();
    unsafe {
        let mut count = 0;
        extended.Count(&mut count).ok()?;
        if count as usize != members.len() {
            return None;
        }
        for index in 0..count {
            let item = extended.GetValueAtIndex(index).ok()?;
            let entry = member(item.ProcessInfo().ok()?)?;
            remaining.swap_remove(remaining.iter().position(|m| *m == entry)?);
            if entry.1 != COREWEBVIEW2_PROCESS_KIND_RENDERER {
                continue;
            }
            let frames = item.AssociatedFrameInfos().ok()?.GetIterator().ok()?;
            let mut has = BOOL::default();
            frames.HasCurrent(&mut has).ok()?;
            if has.as_bool() {
                let info = frames
                    .GetCurrent()
                    .ok()?
                    .cast::<ICoreWebView2FrameInfo2>()
                    .ok()?;
                let mut id = 0;
                info.FrameId(&mut id).ok()?;
                frames.MoveNext(&mut has).ok()?;
                if has.as_bool() {
                    return None;
                }
                pages.push((entry.0, id));
            }
        }
    }
    sole_renderer(&pages, frame)
}

fn sole_renderer(pages: &[(u32, u32)], frame: u32) -> Option<u32> {
    match pages {
        [(pid, id)] if *id == frame => Some(*pid),
        _ => None,
    }
}

struct Snapshot {
    browser: u32,
    frame: u32,
    cutoff: u64,
    members: Vec<Member>,
}

fn snapshot(core: &ICoreWebView2) -> Option<(ICoreWebView2Environment13, Snapshot)> {
    unsafe {
        let mut suspended = BOOL::default();
        core.cast::<ICoreWebView2_3>()
            .ok()?
            .IsSuspended(&mut suspended)
            .ok()?;
        if !suspended.as_bool() {
            return None;
        }
        let env = core
            .cast::<ICoreWebView2_2>()
            .ok()?
            .Environment()
            .ok()?
            .cast::<ICoreWebView2Environment13>()
            .ok()?;
        let mut browser = 0;
        let mut frame = 0;
        core.BrowserProcessId(&mut browser).ok()?;
        core.cast::<ICoreWebView2_20>()
            .ok()?
            .FrameId(&mut frame)
            .ok()?;
        let mut at = ZERO;
        GetSystemTimePreciseAsFileTime(&mut at);
        let infos = env.GetProcessInfos().ok()?;
        let mut count = 0;
        infos.Count(&mut count).ok()?;
        if !(2..=64).contains(&count) {
            return None;
        }
        let mut members = Vec::<Member>::new();
        for index in 0..count {
            let (pid, kind) = member(infos.GetValueAtIndex(index).ok()?)?;
            if members.iter().any(|m| m.0 == pid)
                || (kind == COREWEBVIEW2_PROCESS_KIND_BROWSER) != (pid == browser)
            {
                return None;
            }
            members.push((pid, kind));
        }
        members
            .contains(&(browser, COREWEBVIEW2_PROCESS_KIND_BROWSER))
            .then_some((
                env,
                Snapshot {
                    browser,
                    frame,
                    cutoff: timestamp(at),
                    members,
                },
            ))
    }
}

// Only the environment query runs on the COM thread. The worker receives
// scalar IDs and a cancellation predicate, never WebView or controller objects.
pub(super) fn reclaim(core: &ICoreWebView2, current: impl Fn() -> bool + Send + 'static) {
    if !current() {
        return;
    }
    let Some((env, view)) = snapshot(core) else {
        return;
    };
    let done = GetProcessExtendedInfosCompletedHandler::create(Box::new(move |result, infos| {
        if result.is_ok()
            && current()
            && let Some(renderer) =
                infos.and_then(|items| exclusive_renderer(items, &view.members, view.frame))
        {
            tauri::async_runtime::spawn_blocking(move || {
                trim_group(view, renderer, current);
            });
        }
        Ok(())
    }));
    unsafe {
        let _ = env.GetProcessExtendedInfos(&done);
    }
}

const ZERO: FILETIME = FILETIME {
    dwLowDateTime: 0,
    dwHighDateTime: 0,
};

fn timestamp(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

fn created(handle: HANDLE) -> Option<u64> {
    let (mut start, mut exit, mut kernel, mut user) = (ZERO, ZERO, ZERO, ZERO);
    let ok = unsafe { GetProcessTimes(handle, &mut start, &mut exit, &mut kernel, &mut user) };
    (ok != 0 && timestamp(start) != 0).then_some(timestamp(start))
}

struct Process<H> {
    pid: u32,
    parent: u32,
    start: u64,
    handle: H,
}

fn pin(pid: u32, cutoff: u64) -> Option<Process<OwnedHandle>> {
    if pid == 0 || pid == std::process::id() {
        return None;
    }
    // Query and trim the same pinned process instance. Never reopen a PID.
    let rights = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA | PROCESS_SYNCHRONIZE;
    let raw = unsafe { OpenProcess(rights, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let start = created(raw)?;
    if start >= cutoff {
        return None;
    }
    let mut path = [0u16; 1024];
    let mut length = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(raw, 0, path.as_mut_ptr(), &mut length) } == 0 {
        return None;
    }
    let name = path
        .get(..length as usize)?
        .rsplit(|&c| c == b'\\' as u16)
        .next()?;
    if !String::from_utf16(name)
        .ok()?
        .eq_ignore_ascii_case("msedgewebview2.exe")
    {
        return None;
    }
    let mut info: PROCESS_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let size = size_of::<PROCESS_BASIC_INFORMATION>() as u32;
    let mut returned = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            raw,
            ProcessBasicInformation,
            (&raw mut info).cast(),
            size,
            &mut returned,
        )
    };
    if status != 0 || returned != size || info.UniqueProcessId != pid as usize {
        return None;
    }
    let parent = u32::try_from(info.InheritedFromUniqueProcessId).ok()?;
    Some(Process {
        pid,
        parent,
        start,
        handle,
    })
}

struct Owner {
    app: u32,
    app_start: u64,
    browser: u32,
    renderer: u32,
    cutoff: u64,
}

impl Owner {
    fn owns<H>(&self, group: &[Process<H>], mut pid: u32) -> bool {
        let mut newer = self.cutoff;
        while let Some(node) = group.iter().find(|p| p.pid == pid) {
            // Strictly decreasing start times reject recycled parents and cycles.
            if node.pid == self.app || node.start >= newer || node.start <= self.app_start {
                return false;
            }
            if pid == self.browser {
                return node.parent == self.app;
            }
            newer = node.start;
            pid = node.parent;
        }
        false
    }

    fn trim<H>(&self, group: &[Process<H>], current: impl Fn() -> bool, mut trim: impl FnMut(&H)) {
        if !self.owns(group, self.renderer) {
            return;
        }
        for child in group {
            if self.owns(group, child.pid) {
                if !current() {
                    return;
                }
                trim(&child.handle);
            }
        }
    }
}

fn trim_group(view: Snapshot, renderer: u32, current: impl Fn() -> bool) {
    if !current() {
        return;
    }
    let Some(app_start) = created(unsafe { GetCurrentProcess() }) else {
        return;
    };
    let owner = Owner {
        app: std::process::id(),
        app_start,
        browser: view.browser,
        renderer,
        cutoff: view.cutoff,
    };
    let Some(root) = pin(view.browser, view.cutoff) else {
        return;
    };
    let mut group = vec![root];
    if !owner.owns(&group, view.browser) {
        return;
    }
    for (pid, kind) in view.members {
        if pid != view.browser
            && (kind != COREWEBVIEW2_PROCESS_KIND_RENDERER || pid == renderer)
            && let Some(child) = pin(pid, view.cutoff)
        {
            group.push(child);
        }
    }
    let alive = |handle: &OwnedHandle| unsafe {
        WaitForSingleObject(handle.as_raw_handle(), 0) == WAIT_TIMEOUT
    };
    owner.trim(
        &group,
        || group.iter().all(|p| alive(&p.handle)) && current(),
        |handle| unsafe {
            let _ = K32EmptyWorkingSet(handle.as_raw_handle());
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Owner, Vec<Process<u32>>) {
        let owner = Owner {
            app: 10,
            app_start: 10,
            browser: 20,
            renderer: 30,
            cutoff: 100,
        };
        let group = [(20, 10), (30, 20), (40, 30), (50, 10), (60, 80), (10, 20)]
            .into_iter()
            .map(|(pid, parent)| Process {
                pid,
                parent,
                start: pid.into(),
                handle: pid,
            })
            .collect();
        (owner, group)
    }

    #[test]
    fn shared_or_unknown_frames_do_not_identify_the_suspended_renderer() {
        assert_eq!(sole_renderer(&[(30, 7)], 7), Some(30));
        assert_eq!(sole_renderer(&[], 7), None);
        assert_eq!(sole_renderer(&[(30, 8)], 7), None);
        assert_eq!(sole_renderer(&[(30, 7), (40, 8)], 7), None);
    }

    #[test]
    fn only_owned_browser_descendants_are_visited_and_restore_interrupts_the_pass() {
        let (owner, group) = fixture();
        let mut trimmed = Vec::new();
        owner.trim(&group, || true, |&handle| trimmed.push(handle));
        assert_eq!(trimmed, [20, 30, 40]);
        let current = std::cell::Cell::new(true);
        trimmed.clear();
        owner.trim(
            &group,
            || current.get(),
            |&handle| {
                trimmed.push(handle);
                current.set(false);
            },
        );
        assert_eq!(trimmed, [20]);
        owner.trim(&group, || false, |_| panic!("stale ticket"));
    }

    #[test]
    fn shared_host_and_recycled_or_disconnected_processes_skip_the_entire_pass() {
        let (owner, mut group) = fixture();
        let reject = |group: &[Process<u32>]| {
            owner.trim(group, || true, |_| panic!("unverified WebView group"));
        };
        group[0].parent = 99;
        reject(&group);
        group[0].parent = owner.app;
        group[0].start = owner.app_start - 1;
        reject(&group);
        group[0].start = group[1].start + 1;
        reject(&group);
        group[0].start = 20;
        group[1].start = owner.cutoff;
        reject(&group);
        group[1].start = 30;
        group[1].parent = 40;
        reject(&group);
        reject(&group[..1]);
    }
}
