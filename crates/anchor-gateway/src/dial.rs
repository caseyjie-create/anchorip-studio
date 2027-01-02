use crate::domain_guard::{
    is_loopback_host, is_non_canonical_numeric_ipv4, normalize_target_host, validate_socks_domain,
};
use crate::types::{ChainMode, LineSpec, ProxyEndpoint, ProxyProtocol, UpstreamConfig};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket, lookup_host};
use tokio::time::timeout;

const HOP_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const DIRECT_NIC_CACHE_TTL: Duration = Duration::from_secs(15);
const DIRECT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DIRECT_DNS_CACHE_MAX: usize = 512;

#[derive(Debug, Clone, Copy)]
struct PhysicalEgressNic {
    local_ip: Ipv4Addr,
    #[cfg_attr(not(windows), allow(dead_code))]
    if_index: u32,
    gateway_ip: Option<Ipv4Addr>,
}

type NicCacheSlot = parking_lot::Mutex<Option<(Instant, Option<PhysicalEgressNic>)>>;
type DnsCacheMap = parking_lot::Mutex<HashMap<String, (Instant, Vec<Ipv4Addr>)>>;

fn direct_nic_cache() -> &'static NicCacheSlot {
    static CACHE: OnceLock<NicCacheSlot> = OnceLock::new();
    CACHE.get_or_init(|| parking_lot::Mutex::new(None))
}

fn direct_dns_cache() -> &'static DnsCacheMap {
    static CACHE: OnceLock<DnsCacheMap> = OnceLock::new();
    CACHE.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

#[cfg(windows)]
fn is_virtual_or_tun_adapter_desc(desc_lower: &str) -> bool {
    const SKIP: &[&str] = &[
        "wintun",
        "clash",
        "mihomo",
        "sing-box",
        "tun",
        "tap-",
        "tap ",
        "wireguard",
        "tailscale",
        "zerotier",
        "wsl",
        "docker",
        "hyper-v",
        "vmware",
        "virtualbox",
        "loopback",
        "npcap",
    ];
    SKIP.iter().any(|k| desc_lower.contains(k))
}

#[cfg(windows)]
fn utf16_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 1024 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
            .trim()
            .to_owned()
    }
}

#[cfg(windows)]
fn discover_physical_egress_nic_uncached() -> Option<PhysicalEgressNic> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 16 * 1024;
    let mut buf = Vec::<u64>::new();
    let mut rc = ERROR_BUFFER_OVERFLOW;
    for _ in 0..3 {
        let cap_u64 = (size as usize).saturating_add(512).div_ceil(8);
        buf = vec![0u64; cap_u64];
        let mut buf_bytes = (buf.len() * 8) as u32;
        rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_bytes,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW && buf_bytes > 0 {
            size = buf_bytes;
            continue;
        }
        break;
    }
    if rc != NO_ERROR || buf.is_empty() {
        return None;
    }

    let mut best: Option<(u32, PhysicalEgressNic)> = None;
    let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !ptr.is_null() {
        let adapter = unsafe { &*ptr };
        let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        if adapter.OperStatus == IfOperStatusUp && adapter.IfType != 24 && if_index > 0 {
            let desc_lower = utf16_ptr_to_string(adapter.Description).to_ascii_lowercase();
            let friendly_lower = utf16_ptr_to_string(adapter.FriendlyName).to_ascii_lowercase();
            if !is_virtual_or_tun_adapter_desc(&desc_lower)
                && !is_virtual_or_tun_adapter_desc(&friendly_lower)
            {
                let mut gw_ip: Option<Ipv4Addr> = None;
                let mut gw_ptr = adapter.FirstGatewayAddress;
                while !gw_ptr.is_null() {
                    let gw = unsafe { &*gw_ptr };
                    let sa = gw.Address.lpSockaddr;
                    if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET {
                        let sin = unsafe { &*sa.cast::<SOCKADDR_IN>() };
                        let ip = Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
                        if !ip.is_unspecified()
                            && !ip.is_loopback()
                            && !is_fake_ip_tun_range(IpAddr::V4(ip))
                        {
                            gw_ip = Some(ip);
                            break;
                        }
                    }
                    gw_ptr = gw.Next;
                }
                if let Some(gw) = gw_ip {
                    let mut uni_ptr = adapter.FirstUnicastAddress;
                    while !uni_ptr.is_null() {
                        let uni = unsafe { &*uni_ptr };
                        let sa = uni.Address.lpSockaddr;
                        if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET {
                            let sin = unsafe { &*sa.cast::<SOCKADDR_IN>() };
                            let ip =
                                Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
                            if !ip.is_loopback()
                                && !ip.is_unspecified()
                                && !ip.is_link_local()
                                && !is_fake_ip_tun_range(IpAddr::V4(ip))
                            {
                                let candidate = PhysicalEgressNic {
                                    local_ip: ip,
                                    if_index,
                                    gateway_ip: Some(gw),
                                };
                                let metric = adapter.Ipv4Metric;
                                if best.as_ref().is_none_or(|(m, _)| metric < *m) {
                                    best = Some((metric, candidate));
                                }
                                break;
                            }
                        }
                        uni_ptr = uni.Next;
                    }
                }
            }
        }
        ptr = adapter.Next;
    }
    best.map(|(_, nic)| nic)
}

#[cfg(target_os = "macos")]
fn discover_physical_egress_nic_uncached() -> Option<PhysicalEgressNic> {
    use std::ffi::CStr;
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return None;
    }
    const SKIP_PREFIXES: &[&str] = &[
        "utun", "tun", "tap", "ppp", "ipsec", "gif", "stf", "bridge", "awdl", "llw", "lo",
        "vmenet",
    ];
    let mut best: Option<(u8, PhysicalEgressNic)> = None;
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let flags = ifa.ifa_flags as i32;
        let is_up_running =
            (flags & (libc::IFF_UP | libc::IFF_RUNNING)) == (libc::IFF_UP | libc::IFF_RUNNING);
        let is_loop_or_p2p = (flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT)) != 0;
        if is_up_running
            && !is_loop_or_p2p
            && !ifa.ifa_name.is_null()
            && !ifa.ifa_addr.is_null()
            && unsafe { (*ifa.ifa_addr).sa_family } == libc::AF_INET as libc::sa_family_t
        {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .to_ascii_lowercase();
            if !SKIP_PREFIXES.iter().any(|p| name.starts_with(p)) {
                let sin = unsafe { &*ifa.ifa_addr.cast::<libc::sockaddr_in>() };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let if_index = unsafe { libc::if_nametoindex(ifa.ifa_name) };
                if if_index > 0 && crate::is_usable_lan_ipv4(ip) {
                    let priority = if name == "en0" {
                        0
                    } else if name.starts_with("en") {
                        1
                    } else {
                        2
                    };
                    let cand = PhysicalEgressNic {
                        local_ip: ip,
                        if_index,
                        gateway_ip: None,
                    };
                    if best.as_ref().is_none_or(|(p, _)| priority < *p) {
                        best = Some((priority, cand));
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    best.map(|(_, nic)| nic)
}

#[cfg(target_os = "macos")]
fn apply_macos_bound_if(raw_fd: std::os::fd::RawFd, if_index: u32) {
    if if_index == 0 {
        return;
    }
    const IP_BOUND_IF: libc::c_int = 25;
    let idx: libc::c_uint = if_index;
    unsafe {
        let _ = libc::setsockopt(
            raw_fd,
            libc::IPPROTO_IP,
            IP_BOUND_IF,
            (&idx as *const libc::c_uint).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn discover_physical_egress_nic_uncached() -> Option<PhysicalEgressNic> {
    None
}

pub(crate) fn discover_physical_lan_ipv4() -> Option<Ipv4Addr> {
    discover_physical_egress_nic().map(|n| n.local_ip)
}

fn discover_physical_egress_nic() -> Option<PhysicalEgressNic> {
    let mut cache = direct_nic_cache().lock();
    if let Some((ts, cached)) = *cache
        && ts.elapsed() < DIRECT_NIC_CACHE_TTL
    {
        return cached;
    }
    let fresh = discover_physical_egress_nic_uncached();
    *cache = Some((Instant::now(), fresh));
    fresh
}

#[cfg(windows)]
fn apply_windows_unicast_if(raw_sock: std::os::windows::io::RawSocket, if_index: u32) {
    use windows_sys::Win32::Networking::WinSock::{IPPROTO_IP, setsockopt};
    const IP_UNICAST_IF: i32 = 31;
    // Windows expects IP_UNICAST_IF interface index in network byte order (big-endian).
    let idx_be = if_index.to_be();
    unsafe {
        let _ = setsockopt(
            raw_sock as _,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&idx_be as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as i32,
        );
    }
}

/// Builds a minimal RFC 1035 DNS A query packet (pure Rust, zero external deps).
pub(crate) fn build_dns_a_query(domain: &str, txid: u16) -> Option<Vec<u8>> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(clean.len() + 20);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard recursive query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Some(pkt)
}

fn skip_dns_name(buf: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0u8;
    let mut jumped = false;
    let mut end_offset = 0usize;
    loop {
        let len = *buf.get(offset)?;
        if len == 0 {
            return Some(if jumped { end_offset } else { offset + 1 });
        }
        if (len & 0xC0) == 0xC0 {
            if jumps >= 10 {
                return None;
            }
            let b2 = *buf.get(offset + 1)?;
            let ptr = (((len & 0x3F) as usize) << 8) | (b2 as usize);
            if ptr >= buf.len() {
                return None;
            }
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        offset = offset.checked_add(1 + len as usize)?;
        if offset > buf.len() {
            return None;
        }
    }
}

#[derive(Debug, Default)]
struct DnsParseOutcome {
    ips: Vec<Ipv4Addr>,
    truncated: bool,
    definitive_empty: bool,
}

fn decode_dns_name(buf: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumps = 0u8;
    let mut jumped = false;
    let mut end_offset = 0usize;
    loop {
        let len = *buf.get(offset)?;
        if len == 0 {
            let next = if jumped { end_offset } else { offset + 1 };
            return Some((labels.join("."), next));
        }
        if (len & 0xC0) == 0xC0 {
            if jumps >= 10 {
                return None;
            }
            let b2 = *buf.get(offset + 1)?;
            let ptr = (((len & 0x3F) as usize) << 8) | (b2 as usize);
            if ptr >= buf.len() {
                return None;
            }
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let start = offset + 1;
        let end = start.checked_add(len as usize)?;
        if end > buf.len() {
            return None;
        }
        labels.push(std::str::from_utf8(&buf[start..end]).ok()?.to_ascii_lowercase());
        offset = end;
    }
}

fn parse_dns_a_response_checked(
    buf: &[u8],
    expected_txid: u16,
    expected_qname: Option<&str>,
) -> DnsParseOutcome {
    if buf.len() < 12 {
        return DnsParseOutcome::default();
    }
    let txid = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qr = (flags & 0x8000) != 0;
    let truncated = (flags & 0x0200) != 0;
    let rcode = flags & 0x000F;
    if txid != expected_txid || !qr {
        return DnsParseOutcome::default();
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut offset = 12usize;
    let mut first_qname: Option<String> = None;
    for i in 0..qdcount {
        let Some((qname, next)) = decode_dns_name(buf, offset) else {
            return DnsParseOutcome::default();
        };
        if i == 0 {
            first_qname = Some(qname);
        }
        offset = match next.checked_add(4) {
            Some(v) if v <= buf.len() => v,
            _ => return DnsParseOutcome::default(),
        };
    }
    if let Some(exp) = expected_qname {
        let exp_norm = exp.trim().trim_end_matches('.').to_ascii_lowercase();
        if qdcount == 0 || first_qname.as_deref() != Some(exp_norm.as_str()) {
            return DnsParseOutcome::default();
        }
    }
    if rcode == 3 {
        return DnsParseOutcome {
            ips: Vec::new(),
            truncated,
            definitive_empty: !truncated,
        };
    }
    if rcode != 0 {
        return DnsParseOutcome {
            ips: Vec::new(),
            truncated,
            definitive_empty: false,
        };
    }

    let mut out = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(buf, offset) else {
            break;
        };
        if next + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        let rclass = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
        let rdlen = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > buf.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                buf[rdata_start],
                buf[rdata_start + 1],
                buf[rdata_start + 2],
                buf[rdata_start + 3],
            );
            // Reject ALL non-public IPs (Fake-IP, RFC1918 private LAN, link-local metadata 169.254.169.254,
            // CGNAT, loopback, unspecified) to eliminate DNS Rebinding SSRF.
            if !is_non_public_ip(IpAddr::V4(ip)) {
                out.push(ip);
            }
        }
        offset = rdata_end;
    }
    let definitive_empty = !truncated && ancount == 0;
    DnsParseOutcome {
        ips: out,
        truncated,
        definitive_empty,
    }
}

/// Safely parses A records from an RFC 1035 DNS response, dropping Fake-IP (`198.18.0.0/15`),
/// private/link-local/CGNAT, loopback, and unspecified addresses. Zero `unsafe` code; strictly bounds-checked.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_dns_a_response(buf: &[u8], expected_txid: u16) -> Vec<Ipv4Addr> {
    parse_dns_a_response_checked(buf, expected_txid, None).ips
}

async fn query_dns_udp_via_nic(
    nic: PhysicalEgressNic,
    server: Ipv4Addr,
    qname: &str,
    query: &[u8],
    txid: u16,
) -> DnsParseOutcome {
    let Ok(sock) = UdpSocket::bind(SocketAddr::from((nic.local_ip, 0))).await else {
        return DnsParseOutcome::default();
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        apply_windows_unicast_if(sock.as_raw_socket(), nic.if_index);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        apply_macos_bound_if(sock.as_raw_fd(), nic.if_index);
    }
    let dst = SocketAddr::from((server, 53));
    if sock.connect(dst).await.is_err() || sock.send(query).await.is_err() {
        return DnsParseOutcome::default();
    }
    let mut buf = [0u8; 1500];
    match timeout(Duration::from_millis(1000), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => parse_dns_a_response_checked(&buf[..n], txid, Some(qname)),
        _ => DnsParseOutcome::default(),
    }
}

async fn query_dns_tcp_via_nic(
    nic: PhysicalEgressNic,
    server: Ipv4Addr,
    qname: &str,
    query: &[u8],
    txid: u16,
) -> Vec<Ipv4Addr> {
    let Ok(sock) = TcpSocket::new_v4() else {
        return Vec::new();
    };
    if sock.bind(SocketAddr::from((nic.local_ip, 0))).is_err() {
        return Vec::new();
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        apply_windows_unicast_if(sock.as_raw_socket(), nic.if_index);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        apply_macos_bound_if(sock.as_raw_fd(), nic.if_index);
    }
    let dst = SocketAddr::from((server, 53));
    let Ok(Ok(mut stream)) = timeout(Duration::from_millis(1500), sock.connect(dst)).await else {
        return Vec::new();
    };
    let len_prefix = (query.len() as u16).to_be_bytes();
    match timeout(Duration::from_millis(1200), async {
        stream.write_all(&len_prefix).await?;
        stream.write_all(query).await?;
        let mut resp_len_buf = [0u8; 2];
        stream.read_exact(&mut resp_len_buf).await?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if !(12..=4096).contains(&resp_len) {
            return Ok(Vec::new());
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok::<Vec<Ipv4Addr>, std::io::Error>(
            parse_dns_a_response_checked(&resp, txid, Some(qname)).ips,
        )
    })
    .await
    {
        Ok(Ok(ips)) => ips,
        _ => Vec::new(),
    }
}

async fn resolve_direct_bypassing_fake_ip(
    clean_host: &str,
    target_port: u16,
    nic: Option<PhysicalEgressNic>,
) -> Result<Vec<SocketAddr>> {
    let cache_key = clean_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(nic) = nic {
        {
            let cache = direct_dns_cache().lock();
            if let Some((ts, ips)) = cache.get(&cache_key)
                && ts.elapsed() < DIRECT_DNS_CACHE_TTL
                && !ips.is_empty()
            {
                return Ok(ips
                    .iter()
                    .map(|ip| SocketAddr::from((*ip, target_port)))
                    .collect());
            }
        }

        // Query public domestic DNS servers first so non-DNS gateways don't stall resolution.
        let mut servers = vec![
            Ipv4Addr::new(223, 5, 5, 5),
            Ipv4Addr::new(119, 29, 29, 29),
        ];
        if let Some(gw) = nic.gateway_ip
            && !servers.contains(&gw)
        {
            servers.push(gw);
        }

        let mut ips = Vec::new();
        let mut need_tcp = false;
        let mut definitive_empty = false;
        for srv in servers {
            let txid = (uuid::Uuid::new_v4().as_u128() & 0xFFFF) as u16;
            let Some(query) = build_dns_a_query(&cache_key, txid) else {
                break;
            };
            let outcome = query_dns_udp_via_nic(nic, srv, &cache_key, &query, txid).await;
            if outcome.truncated {
                need_tcp = true;
                break;
            }
            if !outcome.ips.is_empty() {
                ips = outcome.ips;
                break;
            }
            if outcome.definitive_empty {
                definitive_empty = true;
                break;
            }
        }
        if ips.is_empty() && !definitive_empty {
            for srv in [Ipv4Addr::new(223, 5, 5, 5), Ipv4Addr::new(119, 29, 29, 29)] {
                let txid = (uuid::Uuid::new_v4().as_u128() & 0xFFFF) as u16;
                if let Some(query) = build_dns_a_query(&cache_key, txid) {
                    let got = query_dns_tcp_via_nic(nic, srv, &cache_key, &query, txid).await;
                    if !got.is_empty() {
                        ips = got;
                        break;
                    }
                    if !need_tcp {
                        break;
                    }
                }
            }
        }
        if !ips.is_empty() {
            let mut cache = direct_dns_cache().lock();
            if cache.len() >= DIRECT_DNS_CACHE_MAX {
                cache.retain(|_, (ts, _)| ts.elapsed() < DIRECT_DNS_CACHE_TTL);
                if cache.len() >= DIRECT_DNS_CACHE_MAX {
                    cache.clear();
                }
            }
            cache.insert(cache_key, (Instant::now(), ips.clone()));
            return Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::from((ip, target_port)))
                .collect());
        }
    }

    let resolved: Vec<SocketAddr> = timeout(
        HOP_CONNECT_TIMEOUT,
        lookup_host((clean_host, target_port)),
    )
    .await
    .with_context(|| format!("物理直连域名解析超时: {clean_host}:{target_port}"))?
    .with_context(|| format!("物理直连域名解析失败: {clean_host}:{target_port}"))?
    .collect();
    let non_fake: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|sa| !is_fake_ip_tun_range(sa.ip()))
        .collect();
    if non_fake.is_empty() {
        bail!(
            "物理直连域名解析被 TUN Fake-IP (198.18.0.0/15) 拦截且物理网卡直连 DNS 未返回可用公网地址: {clean_host}"
        );
    }
    Ok(non_fake)
}

async fn connect_via_physical_nic(
    nic: PhysicalEgressNic,
    sa: SocketAddr,
) -> std::io::Result<TcpStream> {
    let sock = TcpSocket::new_v4()?;
    sock.bind(SocketAddr::from((nic.local_ip, 0)))?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        apply_windows_unicast_if(sock.as_raw_socket(), nic.if_index);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        apply_macos_bound_if(sock.as_raw_fd(), nic.if_index);
    }
    match timeout(Duration::from_secs(6), sock.connect(sa)).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "physical nic connect timeout",
        )),
    }
}

pub struct DialOutcome {
    pub stream: TcpStream,
    pub via_upstream: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HopTimingSegment {
    pub role: String,
    pub label: String,
    pub connect_ms: u64,
    pub handshake_ms: u64,
    pub total_ms: u64,
}

pub struct TimedDialOutcome {
    pub stream: TcpStream,
    pub via_upstream: Option<String>,
    pub segments: Vec<HopTimingSegment>,
}

/// LoopGuard invariant: rejects any proxy endpoint that points back to one of AnchorIP Studio's
/// own local listening ports (preventing infinite recursion / FD exhaustion deadlocks),
/// including `localhost.`, `*.localhost`, `[::ffff:127.0.0.1]`, `0.0.0.0`, and `::`.
pub fn ensure_no_self_loop(endpoint: &ProxyEndpoint, reserved_local_ports: &[u16]) -> Result<()> {
    let raw_trimmed = endpoint
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if is_non_canonical_numeric_ipv4(raw_trimmed) {
        bail!(
            "检测到非规范数字 IPv4 代理地址 ({})：请使用标准点分十进制 IP 或域名",
            endpoint.redacted_label()
        );
    }
    let norm = normalize_target_host(&endpoint.host);
    if is_loopback_host(&norm) && reserved_local_ports.contains(&endpoint.port) {
        bail!(
            "检测到代理自环配置 ({})：上游或出口不能指向 AnchorIP Studio 自身监听端口",
            endpoint.redacted_label()
        );
    }
    Ok(())
}

fn is_fake_ip_tun_range(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| is_fake_ip_tun_range(IpAddr::V4(v4))),
    }
}

fn is_known_dns_rebinding_domain(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    const SUFFIXES: &[&str] = &[
        "lvh.me",
        "localtest.me",
        "vcap.me",
        "nip.io",
        "sslip.io",
        "xip.io",
        "traefik.me",
    ];
    SUFFIXES
        .iter()
        .any(|s| h == *s || h.ends_with(&format!(".{s}")))
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // RFC 4193 ULA
                || (seg0 & 0xffc0) == 0xfe80 // Link-local
        }
    }
}

fn is_loopback_or_unspecified_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_unspecified()
            } else {
                v6.is_loopback() || v6.is_unspecified()
            }
        }
    }
}

/// Dials a target via the local upstream proxy (primary -> backup failover) when configured,
/// or direct TCP when no local upstream exists (used strictly by Smart Router unmatched/bypass traffic).
/// Enforces LoopGuard + non-canonical numeric IPv4 + private-LAN SSRF checks on BOTH upstream and direct paths.
pub async fn dial_upstream_or_direct(
    upstream: &UpstreamConfig,
    reserved_local_ports: &[u16],
    target_host: &str,
    target_port: u16,
    allow_private_lan: bool,
) -> Result<DialOutcome> {
    let clean_host = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');

    if is_non_canonical_numeric_ipv4(clean_host) {
        bail!(
            "安全拦截：拒绝非规范数字/八进制/十六进制 IPv4 目标 ({target_host}:{target_port}) 以防止回环与内网绕过"
        );
    }
    let norm_host = crate::domain_guard::normalize_target_host(clean_host);
    if crate::domain_guard::is_loopback_host(&norm_host) {
        bail!(
            "安全拦截：默认分流目标 ({target_host}:{target_port}) 指向本机回环地址，已拒绝穿透"
        );
    }
    if clean_host.parse::<IpAddr>().is_err() && is_known_dns_rebinding_domain(clean_host) {
        bail!(
            "安全拦截：拒绝已知回环解析域 ({target_host}:{target_port}) 以防 SSRF 绕过"
        );
    }
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if is_loopback_or_unspecified_ip(ip) {
            bail!(
                "安全拦截：默认分流目标 ({target_host}:{target_port}) 指向本机回环地址，已拒绝穿透"
            );
        }
        if !allow_private_lan && is_non_public_ip(ip) {
            bail!(
                "安全拦截：外部局域网 / SNI 嗅探请求禁止穿透内网或保留地址 ({ip})"
            );
        }
    }

    let candidates: Vec<(&str, &ProxyEndpoint)> = [
        upstream.primary.as_ref().map(|e| ("primary", e)),
        upstream.backup.as_ref().map(|e| ("backup", e)),
    ]
    .into_iter()
    .flatten()
    .collect();

    if !candidates.is_empty() {
        let is_protected_port = reserved_local_ports.contains(&target_port)
            || (19222..=19299).contains(&target_port);
        if clean_host.parse::<IpAddr>().is_err() && (!allow_private_lan || is_protected_port) {
            if is_known_dns_rebinding_domain(clean_host) {
                bail!(
                    "安全拦截：拒绝已知回环解析域 ({target_host}:{target_port}) 以防 SSRF 绕过"
                );
            }
            if !allow_private_lan && is_protected_port {
                bail!(
                    "安全拦截：外部局域网 / SNI 嗅探请求禁止访问宿主机受保护端口 ({target_host}:{target_port})"
                );
            }
            match timeout(
                Duration::from_millis(1500),
                lookup_host((clean_host, target_port)),
            )
            .await
            {
                Ok(Ok(addrs)) => {
                    for sa in addrs {
                        let ip = sa.ip();
                        if is_fake_ip_tun_range(ip) {
                            continue;
                        }
                        if is_loopback_or_unspecified_ip(ip) {
                            bail!(
                                "安全拦截：域名 ({target_host}:{target_port} -> {ip}) 解析至本机回环地址，已拒绝经上游穿透"
                            );
                        }
                        if !allow_private_lan && is_non_public_ip(ip) {
                            bail!(
                                "安全拦截：外部局域网 / SNI 嗅探请求禁止穿透内网或保留地址 ({target_host} -> {ip})"
                            );
                        }
                    }
                }
                _ if !allow_private_lan || is_protected_port => {
                    bail!(
                        "安全拦截：域名 ({target_host}:{target_port}) 预检解析超时或失败，已拒绝穿透以防 SSRF 绕过"
                    );
                }
                _ => {}
            }
        }
        let mut last_err = None;
        for (slot, up) in candidates {
            ensure_no_self_loop(up, reserved_local_ports)?;
            match dial_hops(std::slice::from_ref(up), target_host, target_port).await {
                Ok(stream) => {
                    return Ok(DialOutcome {
                        stream,
                        via_upstream: Some(format!("{slot}:{}", up.redacted_label())),
                    });
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        // Unmatched Smart Router fallback traffic gracefully degrades to direct broadband when
        // the optional local upstream proxy is offline (note: `dial_for_line` stays strictly Fail-Closed).
        let _ = last_err;
    }

    dial_direct_only_inner(reserved_local_ports, clean_host, target_host, target_port, allow_private_lan, "direct").await
}

/// Strictly dials a target directly over local broadband without traversing any upstream proxy.
/// Used exclusively by Smart Router `DirectDomestic` traffic (`.cn` / Tencent / Alibaba / Feishu etc.)
/// so domestic services always see the user's real local broadband IP even when an upstream proxy is global.
pub async fn dial_direct_only(
    reserved_local_ports: &[u16],
    target_host: &str,
    target_port: u16,
    allow_private_lan: bool,
) -> Result<DialOutcome> {
    let clean_host = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');

    if is_non_canonical_numeric_ipv4(clean_host) {
        bail!(
            "安全拦截：拒绝非规范数字/八进制/十六进制 IPv4 目标 ({target_host}:{target_port}) 以防止回环与内网绕过"
        );
    }
    let norm_host = crate::domain_guard::normalize_target_host(clean_host);
    if crate::domain_guard::is_loopback_host(&norm_host) {
        bail!(
            "安全拦截：国内直连目标 ({target_host}:{target_port}) 指向本机回环地址，已拒绝穿透"
        );
    }
    if clean_host.parse::<IpAddr>().is_err() && is_known_dns_rebinding_domain(clean_host) {
        bail!(
            "安全拦截：拒绝已知回环解析域 ({target_host}:{target_port}) 以防 SSRF 绕过"
        );
    }
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if is_loopback_or_unspecified_ip(ip) {
            bail!(
                "安全拦截：国内直连目标 ({target_host}:{target_port}) 指向本机回环地址，已拒绝穿透"
            );
        }
        if !allow_private_lan && is_non_public_ip(ip) {
            bail!(
                "安全拦截：外部局域网 / SNI 嗅探请求禁止穿透内网或保留地址 ({ip})"
            );
        }
    }

    dial_direct_only_inner(
        reserved_local_ports,
        clean_host,
        target_host,
        target_port,
        allow_private_lan,
        "direct-domestic",
    )
    .await
}

async fn dial_direct_only_inner(
    reserved_local_ports: &[u16],
    clean_host: &str,
    target_host: &str,
    target_port: u16,
    allow_private_lan: bool,
    via_label: &str,
) -> Result<DialOutcome> {
    let is_physical_direct = via_label == "direct-domestic";
    let nic = is_physical_direct.then(discover_physical_egress_nic).flatten();

    let resolved: Vec<SocketAddr> = if is_physical_direct && clean_host.parse::<IpAddr>().is_err() {
        resolve_direct_bypassing_fake_ip(clean_host, target_port, nic).await?
    } else {
        timeout(
            HOP_CONNECT_TIMEOUT,
            lookup_host((clean_host, target_port)),
        )
        .await
        .with_context(|| format!("默认直连域名解析超时: {target_host}:{target_port}"))?
        .with_context(|| format!("默认直连域名解析失败: {target_host}:{target_port}"))?
        .collect()
    };

    if resolved.is_empty() {
        bail!("默认直连未解析到任何目标地址: {target_host}:{target_port}");
    }

    for sa in &resolved {
        if is_loopback_or_unspecified_ip(sa.ip()) {
            bail!(
                "安全拦截：默认分流目标 ({target_host}:{target_port} -> {}) 解析至本机回环地址，已拒绝穿透",
                sa.ip()
            );
        }
        if reserved_local_ports.contains(&sa.port())
            && (is_loopback_or_unspecified_ip(sa.ip())
                || nic.is_some_and(|n| IpAddr::V4(n.local_ip) == sa.ip()))
        {
            bail!("检测到自环目标端口: {}", sa.port());
        }
        if is_physical_direct
            && clean_host.parse::<IpAddr>().is_err()
            && is_non_public_ip(sa.ip())
        {
            bail!(
                "安全拦截：物理直连公网域名 ({target_host}) 解析至内网/保留/Fake-IP 地址 ({})，已拒绝连接以防 DNS Rebinding",
                sa.ip()
            );
        }
        if !allow_private_lan && is_non_public_ip(sa.ip()) {
            bail!(
                "安全拦截：外部局域网 / SNI 嗅探请求禁止直连内网或保留地址 ({})",
                sa.ip()
            );
        }
    }

    let mut last_conn_err = None;
    for sa in resolved {
        if is_physical_direct
            && let SocketAddr::V4(v4_dest) = sa
            && !is_fake_ip_tun_range(IpAddr::V4(*v4_dest.ip()))
            && let Some(physical_nic) = nic
        {
            match connect_via_physical_nic(physical_nic, sa).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(DialOutcome {
                        stream,
                        via_upstream: Some(via_label.to_owned()),
                    });
                }
                Err(e) => {
                    last_conn_err = Some(anyhow!("物理网卡直连失败 ({sa}): {e}"));
                    continue;
                }
            }
        }
        match timeout(HOP_CONNECT_TIMEOUT, TcpStream::connect(sa)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(DialOutcome {
                    stream,
                    via_upstream: Some(via_label.to_owned()),
                });
            }
            Ok(Err(e)) => last_conn_err = Some(anyhow!(e)),
            Err(_) => last_conn_err = Some(anyhow!("直连超时: {sa}")),
        }
    }
    Err(last_conn_err.unwrap_or_else(|| anyhow!("默认直连失败: {target_host}:{target_port}")))
}

fn check_line_self_loop(spec: &LineSpec, upstream: &UpstreamConfig) -> Result<()> {
    if spec.local_port == 0 {
        return Ok(());
    }
    let own = [spec.local_port];
    ensure_no_self_loop(&spec.exit, &own)?;
    if let Some(ref j) = spec.jump {
        ensure_no_self_loop(j, &own)?;
    }
    let uses_upstream = match spec.chain_mode {
        ChainMode::Direct => false,
        ChainMode::UpstreamChain => true,
        ChainMode::JumpChain => spec
            .jump
            .as_ref()
            .is_none_or(|j| !is_loopback_host(&normalize_target_host(&j.host))),
    };
    if uses_upstream {
        if let Some(ref p) = upstream.primary {
            ensure_no_self_loop(p, &own)?;
        }
        if let Some(ref b) = upstream.backup {
            ensure_no_self_loop(b, &own)?;
        }
    }
    Ok(())
}

/// Dials through the strict proxy chain for a line while recording per-hop connect & handshake timings.
pub async fn dial_for_line_timed(
    spec: &LineSpec,
    upstream: &UpstreamConfig,
    target_host: &str,
    target_port: u16,
) -> Result<TimedDialOutcome> {
    check_line_self_loop(spec, upstream)?;
    match spec.chain_mode {
        ChainMode::Direct => {
            let hops = vec![("exit".to_owned(), spec.exit.clone())];
            let (stream, segments) = dial_hops_timed(&hops, target_host, target_port).await?;
            Ok(TimedDialOutcome {
                stream,
                via_upstream: None,
                segments,
            })
        }
        ChainMode::UpstreamChain => {
            let candidates: Vec<(&str, &ProxyEndpoint)> = [
                upstream.primary.as_ref().map(|e| ("primary", e)),
                upstream.backup.as_ref().map(|e| ("backup", e)),
            ]
            .into_iter()
            .flatten()
            .collect();
            if candidates.is_empty() {
                bail!("未配置上游本地代理，已阻断连接以防直连泄漏");
            }
            let mut last_err = None;
            for (slot, up) in candidates {
                let hops = vec![
                    ("upstream".to_owned(), up.clone()),
                    ("exit".to_owned(), spec.exit.clone()),
                ];
                match dial_hops_timed(&hops, target_host, target_port).await {
                    Ok((stream, segments)) => {
                        return Ok(TimedDialOutcome {
                            stream,
                            via_upstream: Some(format!("{slot}:{}", up.redacted_label())),
                            segments,
                        });
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow!("上游本地代理连接失败")))
        }
        ChainMode::JumpChain => {
            let jump = spec
                .jump
                .as_ref()
                .ok_or_else(|| anyhow!("三跳模式缺少跳板代理配置"))?;
            // CRITICAL INVARIANT: When `jump` is a local loopback bridge (such as `SshJumpSupervisor`
            // on `127.0.0.1:<bridge_port>`, which already handles `via_local_proxy` upstream routing
            // internally), NEVER dial `127.0.0.1:<bridge_port>` through `upstream.primary`/`backup`!
            let jump_is_loopback = is_loopback_host(&normalize_target_host(&jump.host));
            type TimedJumpCandidate = (Option<String>, Vec<(String, ProxyEndpoint)>);
            let mut candidates: Vec<TimedJumpCandidate> = Vec::new();
            if !jump_is_loopback {
                if let Some(p) = &upstream.primary {
                    candidates.push((
                        Some(format!("primary:{}", p.redacted_label())),
                        vec![
                            ("upstream".to_owned(), p.clone()),
                            ("jump".to_owned(), jump.clone()),
                            ("exit".to_owned(), spec.exit.clone()),
                        ],
                    ));
                }
                if let Some(b) = &upstream.backup {
                    candidates.push((
                        Some(format!("backup:{}", b.redacted_label())),
                        vec![
                            ("upstream".to_owned(), b.clone()),
                            ("jump".to_owned(), jump.clone()),
                            ("exit".to_owned(), spec.exit.clone()),
                        ],
                    ));
                }
            }
            if candidates.is_empty() {
                candidates.push((
                    None,
                    vec![
                        ("jump".to_owned(), jump.clone()),
                        ("exit".to_owned(), spec.exit.clone()),
                    ],
                ));
            }
            let mut last_err = None;
            for (via, hops) in candidates {
                match dial_hops_timed(&hops, target_host, target_port).await {
                    Ok((stream, segments)) => {
                        return Ok(TimedDialOutcome {
                            stream,
                            via_upstream: via,
                            segments,
                        });
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow!("三跳链路连接失败")))
        }
    }
}

pub async fn dial_hops_timed(
    hops: &[(String, ProxyEndpoint)],
    target_host: &str,
    target_port: u16,
) -> Result<(TcpStream, Vec<HopTimingSegment>)> {
    if hops.is_empty() {
        bail!("proxy hop chain cannot be empty");
    }
    let first = &hops[0].1;
    let tcp_started = Instant::now();
    let mut stream = timeout(
        HOP_CONNECT_TIMEOUT,
        TcpStream::connect((first.dial_host(), first.port)),
    )
    .await
    .with_context(|| format!("连接首跳代理超时: {}", first.redacted_label()))?
    .with_context(|| format!("连接首跳代理失败: {}", first.redacted_label()))?;
    let first_tcp_ms = tcp_started.elapsed().as_millis() as u64;
    let _ = stream.set_nodelay(true);

    let mut segments = Vec::with_capacity(hops.len());
    for (idx, (role, hop)) in hops.iter().enumerate() {
        let (next_host, next_port) = if idx + 1 < hops.len() {
            (hops[idx + 1].1.dial_host(), hops[idx + 1].1.port)
        } else {
            (target_host, target_port)
        };
        let hs_started = Instant::now();
        timeout(
            HOP_CONNECT_TIMEOUT,
            handshake_hop(&mut stream, hop, next_host, next_port),
        )
        .await
        .with_context(|| {
            format!(
                "代理握手超时 ({} -> {next_host}:{next_port})",
                hop.redacted_label()
            )
        })?
        .with_context(|| {
            format!(
                "代理握手失败 ({} -> {next_host}:{next_port})",
                hop.redacted_label()
            )
        })?;
        let hs_ms = hs_started.elapsed().as_millis() as u64;
        let conn_ms = if idx == 0 { first_tcp_ms } else { 0 };
        segments.push(HopTimingSegment {
            role: role.clone(),
            label: hop.redacted_label(),
            connect_ms: conn_ms,
            handshake_ms: hs_ms,
            total_ms: conn_ms.saturating_add(hs_ms),
        });
    }
    Ok((stream, segments))
}

/// Dials through the strict proxy chain for a line.
/// FAIL-CLOSED: never opens a direct connection to the target host; every hop must succeed.
pub async fn dial_for_line(
    spec: &LineSpec,
    upstream: &UpstreamConfig,
    target_host: &str,
    target_port: u16,
) -> Result<DialOutcome> {
    check_line_self_loop(spec, upstream)?;
    match spec.chain_mode {
        ChainMode::Direct => {
            let hops = [spec.exit.clone()];
            let stream = dial_hops(&hops, target_host, target_port).await?;
            Ok(DialOutcome {
                stream,
                via_upstream: None,
            })
        }
        ChainMode::UpstreamChain => {
            let candidates: Vec<(&str, &ProxyEndpoint)> = [
                upstream.primary.as_ref().map(|e| ("primary", e)),
                upstream.backup.as_ref().map(|e| ("backup", e)),
            ]
            .into_iter()
            .flatten()
            .collect();

            if candidates.is_empty() {
                bail!("未配置上游本地代理，已阻断连接以防直连泄漏");
            }

            let mut last_err = None;
            for (slot, up) in candidates {
                let hops = [up.clone(), spec.exit.clone()];
                match dial_hops(&hops, target_host, target_port).await {
                    Ok(stream) => {
                        return Ok(DialOutcome {
                            stream,
                            via_upstream: Some(format!("{slot}:{}", up.redacted_label())),
                        });
                    }
                    Err(err) => {
                        last_err = Some(err);
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow!("上游本地代理连接失败")))
        }
        ChainMode::JumpChain => {
            let jump = spec
                .jump
                .as_ref()
                .ok_or_else(|| anyhow!("三跳模式缺少跳板代理配置"))?;

            let jump_is_loopback = is_loopback_host(&normalize_target_host(&jump.host));
            let mut candidates: Vec<(Option<String>, Vec<ProxyEndpoint>)> = Vec::new();
            if !jump_is_loopback {
                if let Some(p) = &upstream.primary {
                    candidates.push((
                        Some(format!("primary:{}", p.redacted_label())),
                        vec![p.clone(), jump.clone(), spec.exit.clone()],
                    ));
                }
                if let Some(b) = &upstream.backup {
                    candidates.push((
                        Some(format!("backup:{}", b.redacted_label())),
                        vec![b.clone(), jump.clone(), spec.exit.clone()],
                    ));
                }
            }
            if candidates.is_empty() {
                candidates.push((None, vec![jump.clone(), spec.exit.clone()]));
            }

            let mut last_err = None;
            for (via, hops) in candidates {
                match dial_hops(&hops, target_host, target_port).await {
                    Ok(stream) => {
                        return Ok(DialOutcome {
                            stream,
                            via_upstream: via,
                        });
                    }
                    Err(err) => {
                        last_err = Some(err);
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow!("三跳链路连接失败")))
        }
    }
}

pub async fn dial_hops(
    hops: &[ProxyEndpoint],
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    if hops.is_empty() {
        bail!("proxy hop chain cannot be empty");
    }

    let first = &hops[0];
    let mut stream = timeout(
        HOP_CONNECT_TIMEOUT,
        TcpStream::connect((first.dial_host(), first.port)),
    )
    .await
    .with_context(|| format!("连接首跳代理超时: {}", first.redacted_label()))?
    .with_context(|| format!("连接首跳代理失败: {}", first.redacted_label()))?;

    let _ = stream.set_nodelay(true);

    for (idx, hop) in hops.iter().enumerate() {
        let (next_host, next_port) = if idx + 1 < hops.len() {
            (hops[idx + 1].dial_host(), hops[idx + 1].port)
        } else {
            (target_host, target_port)
        };

        timeout(
            HOP_CONNECT_TIMEOUT,
            handshake_hop(&mut stream, hop, next_host, next_port),
        )
        .await
        .with_context(|| {
            format!(
                "代理握手超时 ({} -> {next_host}:{next_port})",
                hop.redacted_label()
            )
        })?
        .with_context(|| {
            format!(
                "代理握手失败 ({} -> {next_host}:{next_port})",
                hop.redacted_label()
            )
        })?;
    }

    Ok(stream)
}

async fn handshake_hop<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    hop: &ProxyEndpoint,
    dest_host: &str,
    dest_port: u16,
) -> Result<()> {
    match hop.protocol {
        ProxyProtocol::Socks5 => socks5_handshake(stream, hop, dest_host, dest_port).await,
        ProxyProtocol::Http => http_connect_handshake(stream, hop, dest_host, dest_port).await,
    }
}

async fn socks5_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    hop: &ProxyEndpoint,
    dest_host: &str,
    dest_port: u16,
) -> Result<()> {
    let clean_dest = dest_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let has_auth = hop
        .username
        .as_deref()
        .is_some_and(|u| !u.is_empty());

    // Method greeting
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        bail!("SOCKS5 协议版本异常: {}", method_resp[0]);
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let user = hop.username.as_deref().unwrap_or("");
            let pass = hop.password.as_deref().unwrap_or("");
            let ubytes = user.as_bytes();
            let pbytes = pass.as_bytes();
            if ubytes.len() > 255 || pbytes.len() > 255 {
                bail!("SOCKS5 凭据长度超过 255 字节限制");
            }
            let mut auth_req = Vec::with_capacity(3 + ubytes.len() + pbytes.len());
            auth_req.push(0x01);
            auth_req.push(ubytes.len() as u8);
            auth_req.extend_from_slice(ubytes);
            auth_req.push(pbytes.len() as u8);
            auth_req.extend_from_slice(pbytes);
            stream.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                bail!("SOCKS5 账号密码认证被拒绝 (code={})", auth_resp[1]);
            }
        }
        0xFF => bail!("SOCKS5 服务端拒绝了所有认证方式"),
        other => bail!("不支持的 SOCKS5 认证方式: {other}"),
    }

    // CONNECT request
    let mut req = Vec::with_capacity(6 + clean_dest.len() + 2);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = clean_dest.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let valid_domain = validate_socks_domain(clean_dest)
            .map_err(|e| anyhow!("目标域名包含非法字符 ({e}): {dest_host}"))?;
        let host_bytes = valid_domain.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            bail!("目标域名无效: {dest_host}");
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&dest_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("SOCKS5 响应版本异常");
    }
    if hdr[1] != 0x00 {
        bail!("SOCKS5 CONNECT 被拒绝 (reply=0x{:02x})", hdr[1]);
    }
    // Drain bound address
    match hdr[3] {
        0x01 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut buf = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut buf).await?;
        }
        0x04 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
        }
        other => bail!("SOCKS5 未知绑定地址类型: {other}"),
    }

    Ok(())
}

async fn http_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    hop: &ProxyEndpoint,
    dest_host: &str,
    dest_port: u16,
) -> Result<()> {
    let clean_dest = dest_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if clean_dest.is_empty()
        || clean_dest.bytes().any(|b| {
            b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b'[' | b']')
        })
    {
        bail!("拒绝非法 HTTP CONNECT 目标主机名: {dest_host}");
    }
    let authority = if clean_dest.contains(':') {
        if clean_dest.parse::< std::net::Ipv6Addr >().is_err() {
            bail!("拒绝非法冒号主机名: {dest_host}");
        }
        format!("[{clean_dest}]:{dest_port}")
    } else {
        format!("{clean_dest}:{dest_port}")
    };

    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(user) = hop.username.as_deref().filter(|u| !u.is_empty()) {
        let pass = hop.password.as_deref().unwrap_or("");
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;

    let resp = read_http_header_block(stream).await?;
    let status_line = resp.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    if code == 407 {
        bail!("HTTP 代理认证失败 (407 Proxy Authentication Required)");
    }
    if !(200..300).contains(&code) {
        bail!("HTTP CONNECT 失败: {status_line}");
    }
    Ok(())
}

pub async fn read_http_header_block<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while buf.len() < 16 * 1024 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            bail!("对端在响应头结束前关闭了连接");
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
    }
    bail!("HTTP 响应头超过 16 KiB 限制")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_a_query_and_response_parser_filters_fake_ip_and_handles_compression_and_truncation() {
        let txid = 0x4A5B;
        let query = build_dns_a_query("dl.115cdn.net", txid).expect("valid domain query");
        assert_eq!(&query[0..2], &txid.to_be_bytes());
        assert_eq!(&query[query.len() - 4..], &[0, 1, 0, 1]);

        // Reject invalid labels
        assert!(build_dns_a_query("", txid).is_none());
        assert!(build_dns_a_query(&"a".repeat(64), txid).is_none());

        // Craft response: QR=1, QD=1, AN=3 (CNAME -> Fake-IP 198.18.0.209 -> Real 119.29.29.29)
        let mut resp = Vec::new();
        resp.extend_from_slice(&txid.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RA=1, RCODE=0
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&3u16.to_be_bytes()); // ANCOUNT=3
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        // Question: dl.115cdn.net (offset 12)
        resp.extend_from_slice(&[2, b'd', b'l', 6, b'1', b'1', b'5', b'c', b'd', b'n', 3, b'n', b'e', b't', 0]);
        resp.extend_from_slice(&[0, 1, 0, 1]);
        // Answer 1: pointer to offset 12, CNAME (type 5) -> "edge.115cdn.net"
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 17]);
        resp.extend_from_slice(&[4, b'e', b'd', b'g', b'e', 6, b'1', b'1', b'5', b'c', b'd', b'n', 3, b'n', b'e', b't', 0]);
        // Answer 2: pointer, A (type 1) -> Fake-IP 198.18.0.209 (MUST be dropped!)
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 18, 0, 209]);
        // Answer 3: pointer, A (type 1) -> real public IP 119.29.29.29
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 119, 29, 29, 29]);

        let parsed = parse_dns_a_response(&resp, txid);
        assert_eq!(parsed, vec![Ipv4Addr::new(119, 29, 29, 29)]);
        assert!(parse_dns_a_response(&resp, txid ^ 1).is_empty());
        assert!(parse_dns_a_response(&resp[..10], txid).is_empty());

        // Reject private / link-local metadata / CGNAT answers (DNS Rebinding SSRF guard)
        let mut rebind = Vec::new();
        rebind.extend_from_slice(&txid.to_be_bytes());
        rebind.extend_from_slice(&0x8180u16.to_be_bytes());
        rebind.extend_from_slice(&1u16.to_be_bytes());
        rebind.extend_from_slice(&3u16.to_be_bytes());
        rebind.extend_from_slice(&0u16.to_be_bytes());
        rebind.extend_from_slice(&0u16.to_be_bytes());
        rebind.extend_from_slice(&[3, b'a', b'b', b'c', 2, b'c', b'n', 0, 0, 1, 0, 1]);
        rebind.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 169, 254, 169, 254]);
        rebind.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 1, 1]);
        rebind.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 100, 64, 0, 1]);
        assert!(parse_dns_a_response_checked(&rebind, txid, Some("abc.cn")).ips.is_empty());
        assert!(parse_dns_a_response_checked(&rebind, txid, Some("other.cn")).ips.is_empty());

        // Detect TC=1 truncation flag
        let mut tc = resp.clone();
        tc[2] |= 0x02;
        assert!(parse_dns_a_response_checked(&tc, txid, Some("dl.115cdn.net")).truncated);
    }
}
