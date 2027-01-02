use crate::domain_guard::is_likely_domestic_cn_ipv4;
use crate::types::{AuditTarget, BypassSocketLeak, ProcessBypassAudit, RunningAppRadarItem};
use chrono::Utc;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Well-known local proxy gateway ports belonging to other network tools (Clash, Mihomo, NekoBox, Surge, v2rayN, etc.).
/// Connecting to one of these (or any dynamic disallowed local port such as another AnchorIP line or OS upstream)
/// instead of the bound AnchorIP fixed port indicates a bypass or cross-line contamination.
const KNOWN_OTHER_LOCAL_PROXY_PORTS: &[u16] = &[
    1080, 1081, 1082, 1083, 1087, 2080, 2081, 6152, 6153, 7890, 7891, 7892, 7893, 7894, 7895, 7896,
    7897, 7898, 7899, 8080, 8118, 8888, 9090, 10800, 10801, 10808, 10809, 10810, 12334, 20170,
    20171, 20172,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketRouteClass {
    ViaExpectedGateway,
    OtherLocalProxy,
    DirectPublicBypass,
    LocalInternalIgnored,
}

fn is_non_public_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

fn is_non_public_ipv6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (seg[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
}

/// Classifies a single established/connecting remote socket of an audited process.
pub fn classify_remote_socket(
    remote_ip: IpAddr,
    remote_port: u16,
    expected_port: u16,
    local_api_port: u16,
    cdp_port: Option<u16>,
    disallowed_local_ports: &[u16],
) -> SocketRouteClass {
    if remote_port == 0 {
        return SocketRouteClass::LocalInternalIgnored;
    }
    let normalized = match remote_ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    };

    if normalized.is_loopback() {
        if expected_port > 0 && remote_port == expected_port {
            return SocketRouteClass::ViaExpectedGateway;
        }
        if remote_port == local_api_port || cdp_port == Some(remote_port) {
            return SocketRouteClass::LocalInternalIgnored;
        }
        if disallowed_local_ports.contains(&remote_port)
            || KNOWN_OTHER_LOCAL_PROXY_PORTS.contains(&remote_port)
        {
            return SocketRouteClass::OtherLocalProxy;
        }
        return SocketRouteClass::LocalInternalIgnored;
    }

    let is_local = match normalized {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    };
    if is_local {
        SocketRouteClass::LocalInternalIgnored
    } else {
        SocketRouteClass::DirectPublicBypass
    }
}

/// Computes the cycle-safe transitive closure of `root_pids` and all descendant child/grandchild PIDs
/// (e.g. Chromium's `NetworkService` utility child or commands spawned inside an isolated PowerShell/zsh terminal).
pub fn collect_descendant_pids(
    root_pids: &[u32],
    parent_map: &HashMap<u32, u32>,
) -> HashSet<u32> {
    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
    for (&pid, &ppid) in parent_map {
        if pid != 0 && ppid != 0 && pid != ppid {
            children_by_parent.entry(ppid).or_default().push(pid);
        }
    }

    let mut visited: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    for &root in root_pids {
        if root != 0 && visited.insert(root) {
            queue.push_back(root);
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children_by_parent.get(&cur) {
            for &kid in kids {
                if visited.insert(kid) {
                    queue.push_back(kid);
                }
            }
        }
    }
    visited
}

#[cfg(windows)]
fn read_os_process_snapshot() -> HashMap<u32, (u32, String)> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let mut map = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return map;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let nul_pos = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = OsString::from_wide(&entry.szExeFile[..nul_pos])
                    .to_string_lossy()
                    .into_owned();
                map.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    map
}

#[cfg_attr(windows, allow(dead_code))]
fn extract_unix_process_name(comm_raw: &str) -> String {
    let trimmed = comm_raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let exe_name = std::path::Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed);
    // Walk from `/Contents/MacOS/` backward to pick the innermost `.app` bundle (avoiding outer
    // wrapper bundles when helpers live inside `Outer.app/Contents/Helpers/Inner.app/Contents/MacOS/`).
    if let Some(macos_idx) = lower.rfind(".app/contents/macos/") {
        let before_app = &trimmed[..macos_idx];
        let bundle_stem = before_app
            .rsplit('/')
            .next()
            .unwrap_or(before_app)
            .trim();
        if !bundle_stem.is_empty() {
            return bundle_stem.to_owned();
        }
    }
    if let Some(idx) = lower.rfind(".app/contents/")
        && exe_name.eq_ignore_ascii_case("electron")
    {
        let before_app = &trimmed[..idx];
        let bundle_stem = before_app
            .rsplit('/')
            .next()
            .unwrap_or(before_app)
            .trim();
        if !bundle_stem.is_empty() {
            return bundle_stem.to_owned();
        }
    }
    exe_name.to_owned()
}

#[cfg(not(windows))]
fn read_os_process_snapshot() -> HashMap<u32, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(out) = std::process::Command::new("ps")
        .args(["-eo", "pid=,ppid=,comm="])
        .output()
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let Some(pid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(ppid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let comm_raw = parts.collect::<Vec<_>>().join(" ");
        let mut name = extract_unix_process_name(&comm_raw);
        #[cfg(target_os = "linux")]
        if name.len() == 15
            && let Ok(exe_path) = std::fs::read_link(format!("/proc/{pid}/exe"))
            && let Some(stem) = exe_path.file_name().and_then(|s| s.to_str())
        {
            name = stem.to_owned();
        }
        map.insert(pid, (ppid, name));
    }
    map
}

#[derive(Debug, Clone)]
struct OsTcpSocket {
    pid: u32,
    protocol: &'static str,
    remote_ip: IpAddr,
    remote_port: u16,
}

#[cfg(windows)]
fn resolve_pid_image_name(pid: u32) -> Option<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut wide = vec![0u16; 512];
        let mut len = wide.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, wide.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok != 0 && len > 0 {
            let full = OsString::from_wide(&wide[..len as usize]);
            std::path::Path::new(&full)
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_owned())
        } else {
            None
        }
    }
}

/// Checks whether a PID is still alive on the local OS (read-only).
#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    resolve_pid_image_name(pid).is_some()
}

#[cfg(not(windows))]
pub fn is_pid_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(windows)]
fn read_os_active_tcp_sockets() -> Vec<OsTcpSocket> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT,
        MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut out = Vec::new();

    // 1. IPv4 TCP table (read-only, 8-byte aligned buffer with burst slack + 1 retry)
    let mut size4: u32 = 0;
    let first4 = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size4,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first4 == ERROR_INSUFFICIENT_BUFFER && size4 > 0 {
        for _ in 0..2 {
            let cap_u64 = (size4 as usize).saturating_add(512).div_ceil(8);
            let mut buf = vec![0u64; cap_u64];
            let mut buf_bytes = (buf.len() * 8) as u32;
            let rc = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut buf_bytes,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if rc == ERROR_INSUFFICIENT_BUFFER && buf_bytes > 0 {
                size4 = buf_bytes;
                continue;
            }
            if rc == NO_ERROR {
                let raw = buf.as_ptr().cast::<u8>();
                let raw_len = buf.len() * 8;
                let table_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
                let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                if raw_len >= table_offset && row_size > 0 {
                    let count = unsafe { raw.cast::<u32>().read_unaligned() } as usize;
                    let max_rows = (raw_len - table_offset) / row_size;
                    let rows_ptr = unsafe { raw.add(table_offset).cast::<MIB_TCPROW_OWNER_PID>() };
                    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count.min(max_rows)) };
                    for row in rows {
                        let st = row.dwState as i32;
                        if st != MIB_TCP_STATE_ESTAB && st != MIB_TCP_STATE_SYN_SENT {
                            continue;
                        }
                        let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                        let remote_ip = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
                        out.push(OsTcpSocket {
                            pid: row.dwOwningPid,
                            protocol: "tcp4",
                            remote_ip,
                            remote_port,
                        });
                    }
                }
            }
            break;
        }
    }

    // 2. IPv6 TCP table (read-only, 8-byte aligned buffer with burst slack + 1 retry)
    let mut size6: u32 = 0;
    let first6 = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size6,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first6 == ERROR_INSUFFICIENT_BUFFER && size6 > 0 {
        for _ in 0..2 {
            let cap_u64 = (size6 as usize).saturating_add(512).div_ceil(8);
            let mut buf = vec![0u64; cap_u64];
            let mut buf_bytes = (buf.len() * 8) as u32;
            let rc = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut buf_bytes,
                    0,
                    AF_INET6 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if rc == ERROR_INSUFFICIENT_BUFFER && buf_bytes > 0 {
                size6 = buf_bytes;
                continue;
            }
            if rc == NO_ERROR {
                let raw = buf.as_ptr().cast::<u8>();
                let raw_len = buf.len() * 8;
                let table_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
                let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
                if raw_len >= table_offset && row_size > 0 {
                    let count = unsafe { raw.cast::<u32>().read_unaligned() } as usize;
                    let max_rows = (raw_len - table_offset) / row_size;
                    let rows_ptr = unsafe { raw.add(table_offset).cast::<MIB_TCP6ROW_OWNER_PID>() };
                    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count.min(max_rows)) };
                    for row in rows {
                        let st = row.dwState as i32;
                        if st != MIB_TCP_STATE_ESTAB && st != MIB_TCP_STATE_SYN_SENT {
                            continue;
                        }
                        let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
                        let remote_ip = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr));
                        out.push(OsTcpSocket {
                            pid: row.dwOwningPid,
                            protocol: "tcp6",
                            remote_ip,
                            remote_port,
                        });
                    }
                }
            }
            break;
        }
    }

    out
}

#[cfg(not(windows))]
fn read_os_active_tcp_sockets() -> Vec<OsTcpSocket> {
    let Ok(output) = std::process::Command::new("lsof")
        .args(["-nP", "-i", "TCP", "-s", "TCP:ESTABLISHED,SYN_SENT", "-F", "pcn"])
        .output()
    else {
        return Vec::new();
    };
    if output.stdout.is_empty() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    let mut cur_pid: u32 = 0;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            cur_pid = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix('n')
            && cur_pid > 0
            && let Some((_, right)) = rest.split_once("->")
        {
            let right_clean = right.trim();
            if let Ok(addr) = right_clean.parse::<SocketAddr>() {
                out.push(OsTcpSocket {
                    pid: cur_pid,
                    protocol: if addr.is_ipv6() { "tcp6" } else { "tcp4" },
                    remote_ip: addr.ip(),
                    remote_port: addr.port(),
                });
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn resolve_pid_image_name(pid: u32) -> Option<String> {
    let out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if s.is_empty() {
        None
    } else {
        std::path::Path::new(&s)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .or(Some(s))
    }
}

#[derive(Debug, Clone)]
pub struct DynamicAppRadarSpec {
    pub app_id: String,
    pub display_name: String,
    pub category: String,
    pub match_stems: Vec<String>,
    pub is_custom: bool,
    pub can_launch_fixed_ip: bool,
}

#[derive(Debug, Clone, Copy)]
struct KnownAppSpec {
    app_id: &'static str,
    display_name: &'static str,
    category: &'static str,
    match_stems: &'static [&'static str],
    can_launch_fixed_ip: bool,
}

const KNOWN_RUNNING_APPS: &[KnownAppSpec] = &[
    KnownAppSpec {
        app_id: "antigravity",
        display_name: "Google Antigravity",
        category: "ai_client",
        match_stems: &["antigravity"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "cursor",
        display_name: "Cursor IDE",
        category: "ai_client",
        match_stems: &["cursor"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "claude-desktop",
        display_name: "Claude Desktop",
        category: "ai_client",
        match_stems: &["claude"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "windsurf",
        display_name: "Windsurf IDE",
        category: "ai_client",
        match_stems: &["windsurf"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "vscode",
        display_name: "VS Code",
        category: "ai_client",
        match_stems: &["code", "visual studio code"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "vscode-insiders",
        display_name: "VS Code Insiders",
        category: "ai_client",
        match_stems: &["code - insiders", "visual studio code - insiders"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "trae",
        display_name: "Trae IDE",
        category: "ai_client",
        match_stems: &["trae"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "kiro",
        display_name: "AWS Kiro",
        category: "ai_client",
        match_stems: &["kiro"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "zed",
        display_name: "Zed Editor",
        category: "ai_client",
        match_stems: &["zed"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "vscodium",
        display_name: "VSCodium",
        category: "ai_client",
        match_stems: &["codium", "vscodium"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "codex-desktop",
        display_name: "OpenAI Codex / ChatGPT",
        category: "ai_client",
        match_stems: &["codex", "chatgpt"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "opencode-desktop",
        display_name: "OpenCode",
        category: "ai_client",
        match_stems: &["opencode"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "cherry-studio",
        display_name: "Cherry Studio",
        category: "ai_client",
        match_stems: &["cherry studio"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "chatbox",
        display_name: "Chatbox",
        category: "ai_client",
        match_stems: &["chatbox"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "chatwise",
        display_name: "ChatWise",
        category: "ai_client",
        match_stems: &["chatwise"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "lm-studio",
        display_name: "LM Studio",
        category: "ai_client",
        match_stems: &["lm studio"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "msty",
        display_name: "Msty / AnythingLLM / Jan",
        category: "ai_client",
        match_stems: &["msty", "anythingllm", "jan"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "tradingview",
        display_name: "TradingView",
        category: "finance",
        match_stems: &["tradingview"],
        can_launch_fixed_ip: true,
    },
    KnownAppSpec {
        app_id: "ibkr-tws",
        display_name: "Interactive Brokers TWS",
        category: "finance",
        match_stems: &["tws"],
        can_launch_fixed_ip: false,
    },
    KnownAppSpec {
        app_id: "moomoo",
        display_name: "Moomoo / Futu",
        category: "finance",
        match_stems: &["moomoo", "futuniuniu", "ftnn"],
        can_launch_fixed_ip: false,
    },
    KnownAppSpec {
        app_id: "chrome",
        display_name: "Google Chrome",
        category: "browser",
        match_stems: &["chrome", "google chrome"],
        can_launch_fixed_ip: false,
    },
    KnownAppSpec {
        app_id: "edge",
        display_name: "Microsoft Edge",
        category: "browser",
        match_stems: &["msedge", "microsoft edge"],
        can_launch_fixed_ip: false,
    },
    KnownAppSpec {
        app_id: "firefox",
        display_name: "Mozilla Firefox",
        category: "browser",
        match_stems: &["firefox"],
        can_launch_fixed_ip: false,
    },
    KnownAppSpec {
        app_id: "safari",
        display_name: "Safari",
        category: "browser",
        match_stems: &["safari", "com.apple.webkit.networking"],
        can_launch_fixed_ip: false,
    },
    KnownAppSpec {
        app_id: "telegram",
        display_name: "Telegram",
        category: "messenger",
        match_stems: &["telegram"],
        can_launch_fixed_ip: false,
    },
];

fn normalize_proc_stem(raw: &str) -> String {
    let base = raw.trim().rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let low = base.to_ascii_lowercase();
    let no_exe = low.strip_suffix(".exe").unwrap_or(&low);
    no_exe.strip_suffix(".app").unwrap_or(no_exe).to_owned()
}

#[cfg(test)]
fn build_running_app_radar(
    proc_snap: &HashMap<u32, (u32, String)>,
    sockets: &[OsTcpSocket],
    anchor_ports: &[u16],
    local_api_port: u16,
) -> Vec<RunningAppRadarItem> {
    let empty_pids = HashSet::new();
    build_running_app_radar_extended(
        proc_snap,
        sockets,
        &[],
        anchor_ports,
        &[],
        local_api_port,
        &empty_pids,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_running_app_radar_extended(
    proc_snap: &HashMap<u32, (u32, String)>,
    sockets: &[OsTcpSocket],
    extra_specs: &[DynamicAppRadarSpec],
    anchor_ports: &[u16],
    disallowed_local_ports: &[u16],
    local_api_port: u16,
    recent_controlled_pids: &HashSet<u32>,
    exempt_domestic_direct: bool,
) -> Vec<RunningAppRadarItem> {
    let parent_map: HashMap<u32, u32> = proc_snap
        .iter()
        .map(|(&pid, &(ppid, _))| (pid, ppid))
        .collect();
    let anchor_set: HashSet<u16> = anchor_ports.iter().copied().filter(|&p| p > 0).collect();

    let mut specs: Vec<DynamicAppRadarSpec> = KNOWN_RUNNING_APPS
        .iter()
        .map(|s| DynamicAppRadarSpec {
            app_id: s.app_id.to_owned(),
            display_name: s.display_name.to_owned(),
            category: s.category.to_owned(),
            match_stems: s.match_stems.iter().map(|m| (*m).to_owned()).collect(),
            is_custom: false,
            can_launch_fixed_ip: s.can_launch_fixed_ip,
        })
        .collect();
    for extra in extra_specs {
        let stems: Vec<String> = extra
            .match_stems
            .iter()
            .map(|s| normalize_proc_stem(s))
            .filter(|s| !s.is_empty())
            .collect();
        if stems.is_empty() {
            continue;
        }
        if let Some(existing) = specs.iter_mut().find(|s| s.app_id == extra.app_id) {
            for st in stems {
                if !existing.match_stems.contains(&st) {
                    existing.match_stems.push(st);
                }
            }
            if extra.is_custom {
                existing.is_custom = true;
            }
            if extra.can_launch_fixed_ip {
                existing.can_launch_fixed_ip = true;
            }
        } else {
            specs.push(DynamicAppRadarSpec {
                app_id: extra.app_id.clone(),
                display_name: extra.display_name.clone(),
                category: extra.category.clone(),
                match_stems: stems,
                is_custom: extra.is_custom,
                can_launch_fixed_ip: extra.can_launch_fixed_ip,
            });
        }
    }

    let mut items = Vec::new();
    for spec in &specs {
        let mut seed_pids: Vec<u32> = proc_snap
            .iter()
            .filter_map(|(&pid, (_, name))| {
                let stem = normalize_proc_stem(name);
                spec.match_stems.contains(&stem).then_some(pid)
            })
            .collect();
        if seed_pids.is_empty() {
            continue;
        }
        seed_pids.sort_unstable();

        // Pick top-most ancestor PID among matching stems as stable root_pid.
        let seed_set: HashSet<u32> = seed_pids.iter().copied().collect();
        let root_pid = seed_pids
            .iter()
            .copied()
            .find(|pid| {
                parent_map
                    .get(pid)
                    .is_none_or(|ppid| !seed_set.contains(ppid))
            })
            .unwrap_or(seed_pids[0]);

        let tree_pids = collect_descendant_pids(&seed_pids, &parent_map);
        let mut via_anchor_count = 0usize;
        let mut bypass_count = 0usize;
        let mut domestic_direct_count = 0usize;
        let mut hit_ports: HashSet<u16> = HashSet::new();

        for sock in sockets {
            if !tree_pids.contains(&sock.pid) {
                continue;
            }
            let normalized = match sock.remote_ip {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                other => other,
            };
            if normalized.is_loopback() && anchor_set.contains(&sock.remote_port) {
                via_anchor_count += 1;
                hit_ports.insert(sock.remote_port);
                continue;
            }
            if normalized.is_loopback()
                && (sock.remote_port == local_api_port
                    || (19222..=19299).contains(&sock.remote_port))
            {
                continue;
            }
            match classify_remote_socket(
                sock.remote_ip,
                sock.remote_port,
                0,
                local_api_port,
                None,
                disallowed_local_ports,
            ) {
                SocketRouteClass::DirectPublicBypass => {
                    // Only daily browsers with an active PAC extension legitimately open direct domestic sockets;
                    // fixed-line / Smart Router desktop apps & CLIs route through loopback proxy so any direct public socket is a bypass!
                    if exempt_domestic_direct
                        && spec.category == "browser"
                        && is_likely_domestic_cn_ipv4(sock.remote_ip)
                    {
                        domestic_direct_count += 1;
                    } else {
                        bypass_count += 1;
                    }
                }
                SocketRouteClass::OtherLocalProxy => {
                    bypass_count += 1;
                }
                SocketRouteClass::ViaExpectedGateway | SocketRouteClass::LocalInternalIgnored => {}
            }
        }

        // Preserve "routed" status for bursty AI CLIs/IDEs with verified gateway connections in the last 60s.
        if via_anchor_count == 0
            && tree_pids.iter().any(|p| recent_controlled_pids.contains(p))
        {
            via_anchor_count = 1;
        }

        let mut anchor_ports_vec: Vec<u16> = hit_ports.into_iter().collect();
        anchor_ports_vec.sort_unstable();

        let status = if via_anchor_count > 0 && bypass_count == 0 {
            "routed"
        } else if via_anchor_count > 0 {
            "partial_routed"
        } else if bypass_count > 0 {
            "bypassing"
        } else {
            "running_idle"
        };

        items.push(RunningAppRadarItem {
            app_id: spec.app_id.clone(),
            display_name: spec.display_name.clone(),
            category: spec.category.clone(),
            root_pid,
            process_count: tree_pids.len(),
            via_anchor_count,
            bypass_count,
            domestic_direct_count,
            is_custom: spec.is_custom,
            can_launch_fixed_ip: spec.can_launch_fixed_ip,
            anchor_ports: anchor_ports_vec,
            status: status.to_owned(),
        });
    }

    items
}

/// Strictly read-only OS snapshot scanning built-in & custom AI desktop apps, browsers, and
/// finance/messenger clients (including descendant child processes such as Antigravity's
/// `language_server` or Chromium's `NetworkService`).
pub fn scan_running_apps_extended(
    extra_specs: &[DynamicAppRadarSpec],
    anchor_ports: &[u16],
    disallowed_local_ports: &[u16],
    local_api_port: u16,
    recent_controlled_pids: &HashSet<u32>,
    exempt_domestic_direct: bool,
) -> Vec<RunningAppRadarItem> {
    let proc_snap = read_os_process_snapshot();
    let sockets = read_os_active_tcp_sockets();
    build_running_app_radar_extended(
        &proc_snap,
        &sockets,
        extra_specs,
        anchor_ports,
        disallowed_local_ports,
        local_api_port,
        recent_controlled_pids,
        exempt_domestic_direct,
    )
}

/// Strictly read-only OS snapshot scanning well-known AI desktop apps, browsers, and messengers.
pub fn scan_known_running_apps(anchor_ports: &[u16], local_api_port: u16) -> Vec<RunningAppRadarItem> {
    let empty_pids = HashSet::new();
    scan_running_apps_extended(&[], anchor_ports, &[], local_api_port, &empty_pids, true)
}

/// Strictly read-only list of unique running user process names `(pid, process_name)` for the
/// Custom AI Client "Pick from running processes" dropdown.
pub fn list_running_processes_basic() -> Vec<(u32, String)> {
    let snap = read_os_process_snapshot();
    let mut by_stem: HashMap<String, (u32, String)> = HashMap::new();
    for (pid, (_, name)) in snap {
        let trimmed = name.trim();
        if trimmed.is_empty() || pid <= 4 {
            continue;
        }
        let stem = normalize_proc_stem(trimmed);
        if matches!(
            stem.as_str(),
            "system" | "registry" | "smss" | "csrss" | "wininit" | "services" | "lsass"
                | "svchost" | "dwm" | "fontdrvhost" | "conhost" | "launchd" | "kernel_task"
        ) {
            continue;
        }
        by_stem
            .entry(stem)
            .and_modify(|e| {
                if pid < e.0 {
                    e.0 = pid;
                }
            })
            .or_insert_with(|| (pid, trimmed.to_owned()));
    }
    let mut out: Vec<(u32, String)> = by_stem.into_values().collect();
    out.sort_by_key(|a| a.1.to_ascii_lowercase());
    out
}

/// Strictly read-only OS socket audit: verifies whether tracked workspaces and bound desktop apps
/// route 100% of their active sockets through their assigned AnchorIP fixed port (`127.0.0.1:<port>`)
/// or leak directly to public IPs / other local proxy gateways.
pub fn audit_processes_for_bypasses(
    targets: &[AuditTarget],
    local_api_port: u16,
) -> Vec<ProcessBypassAudit> {
    if targets.is_empty() {
        return Vec::new();
    }
    let now = Utc::now();
    let proc_snap = read_os_process_snapshot();
    let parent_map: HashMap<u32, u32> = proc_snap
        .iter()
        .map(|(&pid, &(ppid, _))| (pid, ppid))
        .collect();
    let sockets = read_os_active_tcp_sockets();

    let mut pid_names: HashMap<u32, String> = proc_snap
        .into_iter()
        .map(|(pid, (_, name))| (pid, name))
        .collect();
    let mut negative_pid_cache: HashSet<u32> = HashSet::new();

    let mut results = Vec::new();
    for t in targets {
        let mut seed_pids: Vec<u32> = Vec::new();
        if let Some(pid) = t.pid {
            match pid_names.entry(pid) {
                std::collections::hash_map::Entry::Occupied(_) => {
                    seed_pids.push(pid);
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    if !negative_pid_cache.contains(&pid) {
                        if let Some(name) = resolve_pid_image_name(pid) {
                            e.insert(name);
                            seed_pids.push(pid);
                        } else {
                            negative_pid_cache.insert(pid);
                        }
                    }
                }
            }
        } else if let Some(want_name) = t
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let want_low = want_name.to_ascii_lowercase();
            let want_stem = want_low.strip_suffix(".exe").unwrap_or(&want_low);
            for (&pid, name) in &pid_names {
                let low = name.to_ascii_lowercase();
                let stem = low.strip_suffix(".exe").unwrap_or(&low);
                if low == want_low || stem == want_stem {
                    seed_pids.push(pid);
                }
            }
        }

        if seed_pids.is_empty() {
            continue;
        }

        // Expand root PID(s) to full descendant process tree (catches Chrome NetworkService & terminal child CLIs!)
        let tree_pids = collect_descendant_pids(&seed_pids, &parent_map);
        let mut matched_pids: Vec<(u32, String)> = tree_pids
            .into_iter()
            .map(|pid| {
                let name = pid_names
                    .get(&pid)
                    .cloned()
                    .or_else(|| resolve_pid_image_name(pid))
                    .unwrap_or_else(|| format!("pid:{pid}"));
                (pid, name)
            })
            .collect();
        matched_pids.sort_by_key(|(pid, _)| *pid);

        let root_pid = t.pid.unwrap_or(matched_pids[0].0);
        let mut primary_pid = root_pid;
        let mut primary_name = pid_names
            .get(&root_pid)
            .cloned()
            .unwrap_or_else(|| matched_pids[0].1.clone());

        let mut via_gateway_count = 0usize;
        let mut total_leak_count = 0usize;
        let mut leaks = Vec::new();

        for (pid, name) in &matched_pids {
            let mut pid_hits = 0usize;
            for sock in sockets.iter().filter(|s| s.pid == *pid) {
                match classify_remote_socket(
                    sock.remote_ip,
                    sock.remote_port,
                    t.expected_port,
                    local_api_port,
                    t.cdp_port,
                    &t.disallowed_local_ports,
                ) {
                    SocketRouteClass::ViaExpectedGateway => {
                        via_gateway_count += 1;
                        pid_hits += 1;
                    }
                    SocketRouteClass::OtherLocalProxy => {
                        total_leak_count += 1;
                        if leaks.len() < 12 {
                            leaks.push(BypassSocketLeak {
                                protocol: sock.protocol.to_owned(),
                                remote_addr: sock.remote_ip.to_string(),
                                remote_port: sock.remote_port,
                                kind: "other_local_proxy".to_owned(),
                            });
                        }
                    }
                    SocketRouteClass::DirectPublicBypass => {
                        if t.exempt_domestic_direct && is_likely_domestic_cn_ipv4(sock.remote_ip) {
                            continue;
                        }
                        total_leak_count += 1;
                        if leaks.len() < 12 {
                            leaks.push(BypassSocketLeak {
                                protocol: sock.protocol.to_owned(),
                                remote_addr: sock.remote_ip.to_string(),
                                remote_port: sock.remote_port,
                                kind: "direct_public".to_owned(),
                            });
                        }
                    }
                    SocketRouteClass::LocalInternalIgnored => {}
                }
            }
            if pid_hits > 0 {
                primary_pid = *pid;
                primary_name = name.clone();
            }
        }

        let direct_bypass_count = total_leak_count;
        let status = if direct_bypass_count > 0 {
            "bypass_detected"
        } else if via_gateway_count > 0 {
            "verified_zero_bypass"
        } else {
            "idle_no_sockets"
        };

        results.push(ProcessBypassAudit {
            target_id: t.target_id.clone(),
            label: t.label.clone(),
            source: t.source.clone(),
            pid: primary_pid,
            matched_pids: matched_pids.iter().map(|(p, _)| *p).collect(),
            process_name: primary_name,
            line_id: t.line_id.clone(),
            line_name: t.line_name.clone(),
            expected_port: t.expected_port,
            via_gateway_count,
            direct_bypass_count,
            leaks,
            status: status.to_owned(),
            audited_at: now,
        });
    }

    results
}

/// Best-effort lookup of the local process (PID + image name) owning a loopback client socket.
#[cfg(windows)]
pub fn lookup_local_process(peer_addr: SocketAddr, local_port: u16) -> (Option<u32>, Option<String>) {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let SocketAddr::V4(peer_v4) = peer_addr else {
        return (None, None);
    };
    let want_local_ip = u32::from_ne_bytes(peer_v4.ip().octets());
    let want_local_port = peer_v4.port().to_be() as u32;
    let want_remote_port = local_port.to_be() as u32;

    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER || size == 0 {
        return (None, None);
    }

    let mut buffer = Vec::<u64>::new();
    let mut rc = ERROR_INSUFFICIENT_BUFFER;
    for _ in 0..2 {
        let cap_u64 = (size as usize).saturating_add(512).div_ceil(8);
        buffer = vec![0u64; cap_u64];
        let mut buf_bytes = (buffer.len() * 8) as u32;
        rc = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut buf_bytes,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER && buf_bytes > 0 {
            size = buf_bytes;
            continue;
        }
        break;
    }
    if rc != NO_ERROR || buffer.is_empty() {
        return (None, None);
    }

    let raw = buffer.as_ptr().cast::<u8>();
    let raw_len = buffer.len() * 8;
    let table_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    if raw_len < table_offset || row_size == 0 {
        return (None, None);
    }
    let count = unsafe { raw.cast::<u32>().read_unaligned() } as usize;
    let max_rows = (raw_len - table_offset) / row_size;
    let rows_ptr = unsafe { raw.add(table_offset).cast::<MIB_TCPROW_OWNER_PID>() };
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count.min(max_rows)) };

    let want_remote_ip = u32::from_ne_bytes([127, 0, 0, 1]);
    let pid = rows
        .iter()
        .find(|row| {
            row.dwOwningPid != 0
                && row.dwLocalAddr == want_local_ip
                && (!peer_v4.ip().is_loopback() || row.dwRemoteAddr == want_remote_ip)
                && (row.dwLocalPort & 0xFFFF) == want_local_port
                && (row.dwRemotePort & 0xFFFF) == want_remote_port
        })
        .map(|row| row.dwOwningPid);

    let Some(pid) = pid else {
        return (None, None);
    };

    (Some(pid), resolve_pid_image_name(pid))
}

/// Parses `lsof -nP -iTCP@127.0.0.1 -sTCP:ESTABLISHED -F pcn` output into a lookup table
/// keyed by `(client_ephemeral_port, gateway_listen_port) -> (pid, command_name)`.
/// Pure function tested on all platforms so macOS/Linux process attribution has zero unsafe ABI risk.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn parse_lsof_loopback_owners(
    output: &str,
) -> HashMap<(u16, u16), (u32, String)> {
    let mut map = HashMap::new();
    let mut cur_pid: u32 = 0;
    let mut cur_cmd = String::new();

    for line in output.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            cur_pid = rest.trim().parse().unwrap_or(0);
            cur_cmd.clear();
        } else if let Some(rest) = line.strip_prefix('c') {
            cur_cmd = rest.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix('n')
            && cur_pid > 0
            && let Some((left, right)) = rest.split_once("->")
            && let (Ok(local_sa), Ok(remote_sa)) = (
                left.trim().parse::<SocketAddr>(),
                right.trim().parse::<SocketAddr>(),
            )
            && local_sa.ip().is_loopback()
            && remote_sa.ip().is_loopback()
        {
            let name = if cur_cmd.is_empty() {
                format!("pid:{cur_pid}")
            } else {
                cur_cmd.clone()
            };
            map.insert((local_sa.port(), remote_sa.port()), (cur_pid, name));
        }
    }
    map
}

#[cfg(not(windows))]
pub fn lookup_local_process(peer_addr: SocketAddr, local_port: u16) -> (Option<u32>, Option<String>) {
    use parking_lot::Mutex;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    if !peer_addr.ip().is_loopback() {
        return (None, None);
    }

    type CacheEntry = (Instant, HashMap<(u16, u16), (u32, String)>);
    static CACHE: OnceLock<Mutex<Option<CacheEntry>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));

    let key = (peer_addr.port(), local_port);
    static REFRESH_LOCK: OnceLock<parking_lot::Mutex<()>> = OnceLock::new();
    let refresh_lock = REFRESH_LOCK.get_or_init(|| parking_lot::Mutex::new(()));

    let check_cache = || -> Option<(Option<(u32, String)>, bool)> {
        let guard = cache.lock();
        if let Some((at, ref map)) = *guard
            && at.elapsed() < Duration::from_millis(500)
        {
            if let Some(hit) = map.get(&key) {
                return Some((Some(hit.clone()), true));
            }
            if at.elapsed() < Duration::from_millis(250) {
                return Some((None, true));
            }
        }
        None
    };

    if let Some((hit, _)) = check_cache() {
        return match hit {
            Some((pid, name)) => (Some(pid), Some(name)),
            None => (None, None),
        };
    }

    // Serialize refreshes so concurrent connection bursts coalesce into a single `lsof` scan.
    let _refresh_guard = refresh_lock.lock();
    if let Some((hit, _)) = check_cache() {
        return match hit {
            Some((pid, name)) => (Some(pid), Some(name)),
            None => (None, None),
        };
    }

    let target = if peer_addr.is_ipv4() {
        "TCP@127.0.0.1"
    } else {
        "TCP@[::1]"
    };
    let mut combined = HashMap::new();
    if let Ok(output) = std::process::Command::new("lsof")
        .args(["-nP", "-i", target, "-sTCP:ESTABLISHED", "-F", "pcn"])
        .output()
        && !output.stdout.is_empty()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        combined.extend(parse_lsof_loopback_owners(&text));
    }

    let found = combined.get(&key).cloned();
    // Fixed 500ms replacement window: never reset `prev_at` across merges (prevents stale PID leaks).
    *cache.lock() = Some((Instant::now(), combined));
    match found {
        Some((pid, name)) => (Some(pid), Some(name)),
        None => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_bypass_classifier_distinguishes_gateway_other_proxy_and_public_leaks() {
        let lo4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let lo6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let mapped_lo = IpAddr::V6("::ffff:127.0.0.1".parse().unwrap());

        // Expected fixed gateway port -> verified!
        assert_eq!(
            classify_remote_socket(lo4, 18101, 18101, 18199, Some(9222), &[18102, 23456]),
            SocketRouteClass::ViaExpectedGateway
        );
        assert_eq!(
            classify_remote_socket(lo6, 18101, 18101, 18199, None, &[]),
            SocketRouteClass::ViaExpectedGateway
        );
        assert_eq!(
            classify_remote_socket(mapped_lo, 18101, 18101, 18199, None, &[]),
            SocketRouteClass::ViaExpectedGateway
        );

        // Connecting to Clash Verge (:7897), v2rayN (:10808), ANOTHER AnchorIP line (:18102),
        // or a custom detected OS upstream (:23456) instead of :18101 -> bypass!
        assert_eq!(
            classify_remote_socket(lo4, 7897, 18101, 18199, None, &[]),
            SocketRouteClass::OtherLocalProxy
        );
        assert_eq!(
            classify_remote_socket(lo4, 10808, 18101, 18199, None, &[]),
            SocketRouteClass::OtherLocalProxy
        );
        assert_eq!(
            classify_remote_socket(lo4, 18102, 18101, 18199, None, &[18102, 23456]),
            SocketRouteClass::OtherLocalProxy
        );
        assert_eq!(
            classify_remote_socket(lo4, 23456, 18101, 18199, None, &[18102, 23456]),
            SocketRouteClass::OtherLocalProxy
        );

        // Direct public IPv4 or IPv6 connection -> public leak!
        assert_eq!(
            classify_remote_socket("160.79.104.21".parse().unwrap(), 443, 18101, 18199, None, &[]),
            SocketRouteClass::DirectPublicBypass
        );
        assert_eq!(
            classify_remote_socket("2606:4700:4700::1111".parse().unwrap(), 443, 18101, 18199, None, &[]),
            SocketRouteClass::DirectPublicBypass
        );

        // Local API, CDP, RFC1918 LAN -> ignored cleanly
        assert_eq!(
            classify_remote_socket(lo4, 18199, 18101, 18199, Some(9222), &[18102]),
            SocketRouteClass::LocalInternalIgnored
        );
        assert_eq!(
            classify_remote_socket(lo4, 9222, 18101, 18199, Some(9222), &[18102]),
            SocketRouteClass::LocalInternalIgnored
        );
        assert_eq!(
            classify_remote_socket("192.168.1.5".parse().unwrap(), 445, 18101, 18199, None, &[]),
            SocketRouteClass::LocalInternalIgnored
        );
    }

    #[test]
    fn descendant_pid_closure_includes_browser_network_service_and_terminal_children_without_cycles() {
        let mut parents = HashMap::new();
        // Browser root 1000 -> GPU 1001, NetworkService 1002 -> helper 1003
        parents.insert(1000, 400);
        parents.insert(1001, 1000);
        parents.insert(1002, 1000);
        parents.insert(1003, 1002);
        // Unrelated process 2000
        parents.insert(2000, 400);
        // Degenerate recycled PID cycle 3000 <-> 3001
        parents.insert(3000, 3001);
        parents.insert(3001, 3000);

        let tree = collect_descendant_pids(&[1000], &parents);
        assert!(tree.contains(&1000));
        assert!(tree.contains(&1001));
        assert!(tree.contains(&1002));
        assert!(tree.contains(&1003));
        assert!(!tree.contains(&2000));

        let cycle_tree = collect_descendant_pids(&[3000], &parents);
        assert_eq!(cycle_tree.len(), 2);
    }

    #[test]
    fn parses_macos_lsof_loopback_socket_owners_for_ipv4_and_ipv6() {
        let sample = "\
p4120
cCursor Helper
n127.0.0.1:52341->127.0.0.1:18100
p8891
cGoogle Chrome
n[::1]:61002->[::1]:18101
n192.168.1.5:50000->1.1.1.1:443
";
        let owners = parse_lsof_loopback_owners(sample);
        assert_eq!(
            owners.get(&(52341, 18100)),
            Some(&(4120, "Cursor Helper".to_owned()))
        );
        assert_eq!(
            owners.get(&(61002, 18101)),
            Some(&(8891, "Google Chrome".to_owned()))
        );
        assert_eq!(owners.len(), 2);
    }

    #[test]
    fn running_app_radar_aggregates_antigravity_children_and_classifies_statuses() {
        let mut proc_snap = HashMap::new();
        // Antigravity root + child language_server_macos_arm64
        proc_snap.insert(100, (1, "Antigravity".to_owned()));
        proc_snap.insert(101, (100, "language_server_macos_arm64".to_owned()));
        // Cursor root -> fully routed through :18100
        proc_snap.insert(200, (1, "Cursor.exe".to_owned()));
        // Chrome root + NetworkService -> partial (claude via :18101, other site direct)
        proc_snap.insert(300, (1, "chrome.exe".to_owned()));
        proc_snap.insert(301, (300, "chrome.exe".to_owned()));
        // Telegram root -> idle (only loopback API)
        proc_snap.insert(400, (1, "Telegram".to_owned()));

        let lo4: IpAddr = "127.0.0.1".parse().unwrap();
        let pub4: IpAddr = "203.0.113.20".parse().unwrap();
        let sockets = vec![
            // Antigravity child bypassing to :7897 -> bypassing!
            OsTcpSocket { pid: 101, protocol: "tcp4", remote_ip: lo4, remote_port: 7897 },
            OsTcpSocket { pid: 101, protocol: "tcp4", remote_ip: pub4, remote_port: 443 },
            // Cursor routed through :18100 + ignored CDP :19222 -> routed!
            OsTcpSocket { pid: 200, protocol: "tcp4", remote_ip: lo4, remote_port: 18100 },
            OsTcpSocket { pid: 200, protocol: "tcp4", remote_ip: lo4, remote_port: 19222 },
            // Chrome partial_routed (:18101 + direct public + ignored local API :18199)
            OsTcpSocket { pid: 301, protocol: "tcp4", remote_ip: lo4, remote_port: 18101 },
            OsTcpSocket { pid: 301, protocol: "tcp4", remote_ip: pub4, remote_port: 443 },
            OsTcpSocket { pid: 301, protocol: "tcp4", remote_ip: lo4, remote_port: 18199 },
        ];

        let items = build_running_app_radar(&proc_snap, &sockets, &[18100, 18101], 18199);
        let by_id: HashMap<&str, &RunningAppRadarItem> =
            items.iter().map(|i| (i.app_id.as_str(), i)).collect();

        let ag = by_id["antigravity"];
        assert_eq!(ag.root_pid, 100);
        assert_eq!(ag.process_count, 2);
        assert_eq!(ag.via_anchor_count, 0);
        assert_eq!(ag.bypass_count, 2);
        assert_eq!(ag.status, "bypassing");

        let cur = by_id["cursor"];
        assert_eq!(cur.via_anchor_count, 1);
        assert_eq!(cur.bypass_count, 0);
        assert_eq!(cur.anchor_ports, vec![18100]);
        assert_eq!(cur.status, "routed");

        let ch = by_id["chrome"];
        assert_eq!(ch.root_pid, 300);
        assert_eq!(ch.via_anchor_count, 1);
        assert_eq!(ch.bypass_count, 1);
        assert_eq!(ch.anchor_ports, vec![18101]);
        assert_eq!(ch.status, "partial_routed");

        let tg = by_id["telegram"];
        assert_eq!(tg.status, "running_idle");
    }

    #[test]
    fn extracts_macos_electron_bundle_stem_and_detects_vscode() {
        assert_eq!(
            extract_unix_process_name("/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
            "Visual Studio Code"
        );
        assert_eq!(
            extract_unix_process_name("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            "Google Chrome"
        );
        assert_eq!(extract_unix_process_name("/usr/bin/curl"), "curl");

        let mut proc_snap = HashMap::new();
        proc_snap.insert(
            500,
            (
                1,
                extract_unix_process_name("/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
            ),
        );
        let items = build_running_app_radar(&proc_snap, &[], &[18100], 18199);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].app_id, "vscode");
        assert_eq!(items[0].status, "running_idle");
    }

    #[test]
    fn extracts_macos_native_bundles_exempts_domestic_cn_and_tracks_custom_apps() {
        assert_eq!(
            extract_unix_process_name("/Applications/Zed.app/Contents/MacOS/zed"),
            "Zed"
        );
        assert_eq!(
            extract_unix_process_name("/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"),
            "ChatGPT"
        );

        let mut proc_snap = HashMap::new();
        proc_snap.insert(1000, (1, "MyAgentApp.exe".to_owned()));
        let sockets = vec![
            // Domestic China IP (qq.com / AliDNS range) must NOT trigger bypass when exempt_domestic_direct = true
            OsTcpSocket {
                pid: 1000,
                protocol: "tcp4",
                remote_ip: IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
                remote_port: 443,
            },
        ];
        let custom_specs = vec![DynamicAppRadarSpec {
            app_id: "custom_myagent".to_owned(),
            display_name: "My Agent".to_owned(),
            category: "ai_client".to_owned(),
            match_stems: vec!["myagentapp.exe".to_owned()],
            is_custom: true,
            can_launch_fixed_ip: true,
        }];
        let mut recent_pids = HashSet::new();
        recent_pids.insert(1000);
        let items = build_running_app_radar_extended(
            &proc_snap,
            &sockets,
            &custom_specs,
            &[18100],
            &[7897],
            18199,
            &recent_pids,
            true,
        );
        assert_eq!(items.len(), 1);
        let it = &items[0];
        assert!(it.is_custom);
        assert!(it.can_launch_fixed_ip);
        // Non-browser AI clients route domestic sites through Smart Router (:18100), so a direct
        // domestic socket from the client PID MUST still be flagged as a bypass.
        assert_eq!(it.domestic_direct_count, 0);
        assert_eq!(it.bypass_count, 1);
        assert_eq!(it.via_anchor_count, 1);
        assert_eq!(it.status, "partial_routed");

        // Browser processes paired with the extension MAY exempt domestic CN direct sockets.
        let browser_specs = vec![DynamicAppRadarSpec {
            app_id: "custom_browser".to_owned(),
            display_name: "My Browser".to_owned(),
            category: "browser".to_owned(),
            match_stems: vec!["myagentapp.exe".to_owned()],
            is_custom: true,
            can_launch_fixed_ip: false,
        }];
        let browser_items = build_running_app_radar_extended(
            &proc_snap,
            &sockets,
            &browser_specs,
            &[18100],
            &[7897],
            18199,
            &recent_pids,
            true,
        );
        assert_eq!(browser_items[0].domestic_direct_count, 1);
        assert_eq!(browser_items[0].bypass_count, 0);
        assert_eq!(browser_items[0].status, "routed");

        // Disallowed local upstream port (Surge 6152) MUST still count as bypass!
        let surge_socks = vec![OsTcpSocket {
            pid: 1000,
            protocol: "tcp4",
            remote_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote_port: 6152,
        }];
        let items_bypass = build_running_app_radar_extended(
            &proc_snap,
            &surge_socks,
            &custom_specs,
            &[18100],
            &[6152],
            18199,
            &HashSet::new(),
            true,
        );
        assert_eq!(items_bypass[0].bypass_count, 1);
        assert_eq!(items_bypass[0].status, "bypassing");
    }
}
