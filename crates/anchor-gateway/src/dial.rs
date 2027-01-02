use crate::domain_guard::{
    is_loopback_host, is_non_canonical_numeric_ipv4, normalize_target_host, validate_socks_domain,
};
use crate::types::{ChainMode, LineSpec, ProxyEndpoint, ProxyProtocol, UpstreamConfig};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;

const HOP_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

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
            if let Ok(Ok(addrs)) = timeout(
                Duration::from_millis(1500),
                lookup_host((clean_host, target_port)),
            )
            .await
            {
                for sa in addrs {
                    let ip = sa.ip();
                    if is_fake_ip_tun_range(ip) {
                        continue;
                    }
                    if is_loopback_or_unspecified_ip(ip)
                        && (is_protected_port
                            || (!allow_private_lan && target_port != 80 && target_port != 443))
                    {
                        bail!(
                            "安全拦截：域名 ({target_host}:{target_port} -> {ip}) 解析至本机回环地址，已拒绝经上游穿透"
                        );
                    }
                    if !allow_private_lan && is_non_public_ip(ip) && !is_loopback_or_unspecified_ip(ip) {
                        bail!(
                            "安全拦截：外部局域网 / SNI 嗅探请求禁止穿透内网或保留地址 ({target_host} -> {ip})"
                        );
                    }
                }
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
    let resolved: Vec<SocketAddr> = timeout(
        HOP_CONNECT_TIMEOUT,
        lookup_host((clean_host, target_port)),
    )
    .await
    .with_context(|| format!("默认直连域名解析超时: {target_host}:{target_port}"))?
    .with_context(|| format!("默认直连域名解析失败: {target_host}:{target_port}"))?
    .collect();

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
        if reserved_local_ports.contains(&sa.port()) && is_loopback_or_unspecified_ip(sa.ip()) {
            bail!("检测到自环目标端口: {}", sa.port());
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
