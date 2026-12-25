use std::net::SocketAddr;

/// Best-effort lookup of the local process (PID + image name) owning a loopback client socket.
#[cfg(windows)]
pub fn lookup_local_process(peer_addr: SocketAddr, local_port: u16) -> (Option<u32>, Option<String>) {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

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

    let mut buffer = vec![0u8; size as usize];
    let rc = unsafe {
        GetExtendedTcpTable(
            buffer.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != NO_ERROR {
        return (None, None);
    }

    let table = unsafe { &*(buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let rows_ptr = std::ptr::addr_of!(table.table) as *const MIB_TCPROW_OWNER_PID;
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count) };

    let pid = rows
        .iter()
        .find(|row| {
            row.dwLocalAddr == want_local_ip
                && (row.dwLocalPort & 0xFFFF) == want_local_port
                && (row.dwRemotePort & 0xFFFF) == want_remote_port
        })
        .map(|row| row.dwOwningPid);

    let Some(pid) = pid else {
        return (None, None);
    };

    let name = unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            None
        } else {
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
    };

    (Some(pid), name)
}

#[cfg(not(windows))]
pub fn lookup_local_process(_peer_addr: SocketAddr, _local_port: u16) -> (Option<u32>, Option<String>) {
    (None, None)
}
