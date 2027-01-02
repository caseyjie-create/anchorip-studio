use crate::dial::dial_for_line;
use crate::domain_guard::{DomainGuardDecision, normalize_target_host, validate_socks_domain};
use crate::manager::LineRuntime;
use crate::process::lookup_local_process;
use crate::types::{ConnectionRecord, LineGateState, LineSpec, UpstreamConfig};
use anyhow::{Result, bail};
use base64::Engine;
use chrono::Utc;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub(crate) const INBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

// A dial can finish concurrently with a pause or lease release. These writes precede
// tunnel registration, so the relay's cancellation and idle watchdogs cannot cover them.
pub(crate) async fn write_before_relay(
    stream: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
    gate: &CancellationToken,
    extra: Option<&CancellationToken>,
) -> Result<()> {
    let revoked = async {
        match extra {
            Some(token) => token.cancelled().await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        _ = gate.cancelled() => bail!("line paused before relay"),
        _ = revoked => bail!("request cancelled before relay"),
        result = timeout(INBOUND_HANDSHAKE_TIMEOUT, stream.write_all(bytes)) => result??,
    }
    Ok(())
}

pub async fn handle_inbound_client(
    client: TcpStream,
    peer_addr: SocketAddr,
    runtime: Arc<LineRuntime>,
    spec: LineSpec,
    upstream: UpstreamConfig,
    tunnel_cancel: CancellationToken,
) {
    // SECURITY INVARIANT: Loopback connections stay zero-friction; non-loopback LAN clients MUST authenticate.
    let require_auth = spec.lan_share && !peer_addr.ip().is_loopback();
    handle_inbound_client_with_policy(
        client,
        peer_addr,
        runtime,
        spec,
        upstream,
        tunnel_cancel,
        require_auth,
    )
    .await;
}

pub(crate) async fn handle_inbound_client_with_policy(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    runtime: Arc<LineRuntime>,
    spec: LineSpec,
    upstream: UpstreamConfig,
    tunnel_cancel: CancellationToken,
    require_auth: bool,
) {
    let _ = client.set_nodelay(true);

    // Check Fail-Closed gate immediately before even accepting proxy handshake
    let gate = runtime.gate_state();
    if gate != LineGateState::Active {
        runtime.blocked_connections.fetch_add(1, Ordering::Relaxed);
        let reason = runtime
            .pause_reason
            .read()
            .clone()
            .unwrap_or_else(|| "专线已暂停，连接已拦截".to_owned());
        let (pid, proc_name) = lookup_local_process(peer_addr, spec.local_port);
        runtime.record_blocked(&spec, pid, proc_name, reason);
        let _ = client.shutdown().await;
        return;
    }

    let mut first = [0u8; 1];
    let peek_ok = tokio::select! {
        _ = tunnel_cancel.cancelled() => false,
        res = timeout(INBOUND_HANDSHAKE_TIMEOUT, client.peek(&mut first)) => matches!(res, Ok(Ok(_))),
    };
    if !peek_ok {
        return;
    }

    let (client_pid, client_process) = if peer_addr.ip().is_loopback() {
        lookup_local_process(peer_addr, spec.local_port)
    } else {
        (None, Some(format!("LAN:{}", peer_addr.ip())))
    };

    if first[0] == 0x05 {
        let _ = handle_socks5(
            client,
            runtime,
            spec,
            upstream,
            tunnel_cancel,
            client_pid,
            client_process,
            require_auth,
        )
        .await;
    } else {
        let _ = handle_http(
            client,
            runtime,
            spec,
            upstream,
            tunnel_cancel,
            client_pid,
            client_process,
            require_auth,
        )
        .await;
    }
}

fn check_lan_credentials(spec: &LineSpec, user: &str, pass: &str) -> bool {
    let expected_user = spec.lan_username.as_deref().unwrap_or("");
    let expected_pass = spec.lan_password.as_deref().unwrap_or("");
    !expected_user.is_empty()
        && !expected_pass.is_empty()
        && user == expected_user
        && pass == expected_pass
}

pub(crate) fn extract_basic_proxy_credentials(raw_head: &str) -> Option<(String, String)> {
    for line in raw_head.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("proxy-authorization")
        {
            let trimmed = v.trim();
            if trimmed
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case("basic "))
                && let Some(rest) = trimmed.get(6..)
                && let Ok(decoded) =
                    base64::engine::general_purpose::STANDARD.decode(rest.trim())
                && let Ok(cred) = String::from_utf8(decoded)
                && let Some((u, p)) = cred.split_once(':')
            {
                return Some((u.to_owned(), p.to_owned()));
            }
        }
    }
    None
}

fn verify_http_proxy_auth(spec: &LineSpec, raw_head: &str) -> bool {
    extract_basic_proxy_credentials(raw_head)
        .is_some_and(|(u, p)| check_lan_credentials(spec, &u, &p))
}

/// Rewrites a plain-HTTP proxy request (`GET http://host/path HTTP/1.1`) into origin-form,
/// rejecting bare-LF header smuggling, verifying `Host` consistency with request-target (RFC 9112 §3.2.2),
/// stripping all `Proxy-*` / `Connection` / `Upgrade` headers regardless of key whitespace,
/// and synthesizing a single canonical `Host` + `Connection: close`.
pub(crate) fn rewrite_plain_http_request(
    method: &str,
    path_and_query: &str,
    version: &str,
    target_host: &str,
    target_port: u16,
    header_lines: std::str::Split<'_, &str>,
) -> Result<String> {
    if !version.eq_ignore_ascii_case("HTTP/1.1") && !version.eq_ignore_ascii_case("HTTP/1.0") {
        bail!("unsupported HTTP version");
    }
    let expected_norm_host = normalize_target_host(target_host);
    if expected_norm_host.is_empty() {
        bail!("invalid request-target host");
    }

    let mut raw_headers: Vec<(&str, &str, &str)> = Vec::new();
    let mut hop_by_hop: HashSet<String> = HashSet::new();

    for line in header_lines {
        if line.is_empty() {
            break;
        }
        if line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            bail!("bare CR/LF/NUL in HTTP header line");
        }
        let Some((k, v)) = line.split_once(':') else {
            bail!("malformed HTTP header line");
        };
        let key = k.trim();
        if key.is_empty() || key.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            bail!("invalid HTTP header name");
        }
        if key.eq_ignore_ascii_case("host") {
            let Ok((client_host, _)) = parse_host_port(v.trim(), target_port) else {
                bail!("invalid Host header");
            };
            if normalize_target_host(&client_host) != expected_norm_host {
                bail!("Host header does not match request-target authority");
            }
        } else if key.eq_ignore_ascii_case("connection")
            || key.eq_ignore_ascii_case("proxy-connection")
        {
            for tok in v.split(',') {
                let clean_tok = tok.trim().to_ascii_lowercase();
                if !clean_tok.is_empty() {
                    hop_by_hop.insert(clean_tok);
                }
            }
        }
        raw_headers.push((line, key, v));
    }

    let clean_host = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let host_hdr = if clean_host.contains(':') {
        if target_port == 80 {
            format!("[{clean_host}]")
        } else {
            format!("[{clean_host}]:{target_port}")
        }
    } else if target_port == 80 {
        clean_host.to_owned()
    } else {
        format!("{clean_host}:{target_port}")
    };

    let mut rebuilt = format!("{method} {path_and_query} {version}\r\nHost: {host_hdr}\r\n");
    for (orig_line, key, _val) in raw_headers {
        let low = key.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "host"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "proxy-connection"
                | "connection"
                | "keep-alive"
                | "upgrade"
                | "te"
                | "trailer"
        ) || hop_by_hop.contains(&low)
        {
            continue;
        }
        rebuilt.push_str(orig_line);
        rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("Connection: close\r\n\r\n");
    Ok(rebuilt)
}

#[allow(clippy::too_many_arguments)]
async fn handle_socks5(
    mut client: TcpStream,
    runtime: Arc<LineRuntime>,
    spec: LineSpec,
    upstream: UpstreamConfig,
    tunnel_cancel: CancellationToken,
    client_pid: Option<u32>,
    client_process: Option<String>,
    require_auth: bool,
) -> Result<()> {
    let (target_host, target_port) = tokio::select! {
        _ = tunnel_cancel.cancelled() => bail!("cancelled during SOCKS5 handshake"),
        res = timeout(INBOUND_HANDSHAKE_TIMEOUT, async {
            let mut head = [0u8; 2];
            client.read_exact(&mut head).await?;
            if head[0] != 0x05 {
                bail!("invalid SOCKS version");
            }
            let mut methods = vec![0u8; head[1] as usize];
            client.read_exact(&mut methods).await?;

            if require_auth {
                if !methods.contains(&0x02) {
                    let _ = client.write_all(&[0x05, 0xFF]).await;
                    bail!("LAN SOCKS5 client did not offer username/password auth");
                }
                client.write_all(&[0x05, 0x02]).await?;

                let mut ver_ulen = [0u8; 2];
                client.read_exact(&mut ver_ulen).await?;
                if ver_ulen[0] != 0x01 {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    bail!("invalid RFC 1929 auth version");
                }
                let mut ubuf = vec![0u8; ver_ulen[1] as usize];
                client.read_exact(&mut ubuf).await?;
                let mut plen = [0u8; 1];
                client.read_exact(&mut plen).await?;
                let mut pbuf = vec![0u8; plen[0] as usize];
                client.read_exact(&mut pbuf).await?;

                let user = String::from_utf8_lossy(&ubuf);
                let pass = String::from_utf8_lossy(&pbuf);
                if !check_lan_credentials(&spec, &user, &pass) {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    runtime.blocked_connections.fetch_add(1, Ordering::Relaxed);
                    runtime.record_blocked(
                        &spec,
                        client_pid,
                        client_process.clone(),
                        "局域网代理鉴权失败".to_owned(),
                    );
                    bail!("LAN SOCKS5 authentication failed");
                }
                client.write_all(&[0x01, 0x00]).await?;
            } else {
                client.write_all(&[0x05, 0x00]).await?;
            }

            let mut req = [0u8; 4];
            client.read_exact(&mut req).await?;
            if req[0] != 0x05 || req[1] != 0x01 {
                let _ = client
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                bail!("unsupported SOCKS5 command {}", req[1]);
            }

            let host = match req[3] {
                0x01 => {
                    let mut ip = [0u8; 4];
                    client.read_exact(&mut ip).await?;
                    Ipv4Addr::from(ip).to_string()
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    client.read_exact(&mut len).await?;
                    let mut domain = vec![0u8; len[0] as usize];
                    client.read_exact(&mut domain).await?;
                    let raw_dom = std::str::from_utf8(&domain)
                        .map_err(|_| anyhow::anyhow!("non-UTF8 SOCKS5 domain"))?;
                    match validate_socks_domain(raw_dom) {
                        Ok(valid) => valid,
                        Err(e) => {
                            let _ = client
                                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                            bail!("invalid SOCKS5 domain: {e}");
                        }
                    }
                }
                0x04 => {
                    let mut ip = [0u8; 16];
                    client.read_exact(&mut ip).await?;
                    Ipv6Addr::from(ip).to_string()
                }
                other => bail!("unsupported SOCKS5 atyp {other}"),
            };
            let mut port_buf = [0u8; 2];
            client.read_exact(&mut port_buf).await?;
            Ok::<(String, u16), anyhow::Error>((host, u16::from_be_bytes(port_buf)))
        }) => res.map_err(|_| anyhow::anyhow!("SOCKS5 handshake timed out"))??,
    };

    // Re-check Fail-Closed gate right before dialing outbound
    if runtime.gate_state() != LineGateState::Active {
        runtime.blocked_connections.fetch_add(1, Ordering::Relaxed);
        let reason = runtime
            .pause_reason
            .read()
            .clone()
            .unwrap_or_else(|| "专线已暂停，连接已拦截".to_owned());
        runtime.record_blocked_target(
            &spec,
            target_host,
            target_port,
            client_pid,
            client_process,
            reason,
        );
        let _ = client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    // Per-line Domain Guard check (RFC 1928 rule-set rejection `0x02`, zero MITM, never mutates last_error or Fail-Closed gate)
    let guard_decision = runtime.domain_guard.read().evaluate(&spec.id, &target_host);
    if let DomainGuardDecision::Block { reason, .. } = guard_decision {
        runtime.blocked_connections.fetch_add(1, Ordering::Relaxed);
        runtime.record_guard_blocked(
            &spec,
            target_host,
            target_port,
            client_pid,
            client_process,
            reason,
        );
        let _ = client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let conn_id = Uuid::new_v4().to_string();
    let started_at = Utc::now();

    let dial_res = tokio::select! {
        biased;
        _ = tunnel_cancel.cancelled() => {
            let _ = client.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
        res = dial_for_line(&spec, &upstream, &target_host, target_port) => res,
    };

    let outcome = match dial_res {
        Ok(o) => o,
        Err(err) => {
            let msg = err.to_string();
            *runtime.last_error.write() = Some(msg.clone());
            runtime.push_connection(ConnectionRecord {
                id: conn_id,
                line_id: spec.id.clone(),
                line_name: spec.name.clone(),
                target_host,
                target_port,
                inbound_protocol: "socks5".to_owned(),
                client_pid,
                client_process,
                bytes_up: 0,
                bytes_down: 0,
                up_bps: 0,
                down_bps: 0,
                started_at,
                closed_at: Some(Utc::now()),
                active: false,
                via_upstream: None,
                error: Some(msg),
            });
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(err);
        }
    };

    *runtime.last_error.write() = None;
    *runtime.active_upstream.write() = outcome.via_upstream.clone();

    write_before_relay(
        &mut client, &[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0], &tunnel_cancel, None,
    ).await?;

    relay_and_track(
        client,
        outcome.stream,
        runtime,
        spec,
        conn_id,
        target_host,
        target_port,
        "socks5",
        client_pid,
        client_process,
        outcome.via_upstream,
        started_at,
        tunnel_cancel,
    )
    .await;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_http(
    mut client: TcpStream,
    runtime: Arc<LineRuntime>,
    spec: LineSpec,
    upstream: UpstreamConfig,
    tunnel_cancel: CancellationToken,
    client_pid: Option<u32>,
    client_process: Option<String>,
    require_auth: bool,
) -> Result<()> {
    let raw_head = tokio::select! {
        _ = tunnel_cancel.cancelled() => bail!("cancelled during HTTP header read"),
        res = timeout(INBOUND_HANDSHAKE_TIMEOUT, read_request_header(&mut client)) => {
            res.map_err(|_| anyhow::anyhow!("HTTP header read timed out"))??
        }
    };
    if require_auth && !verify_http_proxy_auth(&spec, &raw_head) {
        runtime.blocked_connections.fetch_add(1, Ordering::Relaxed);
        runtime.record_blocked(&spec, client_pid, client_process, "局域网 HTTP 代理鉴权失败".to_owned());
        let _ = client
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"AnchorIP Studio LAN\"\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }
    let mut lines = raw_head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.is_empty() || target.is_empty() || parts.next().is_some() {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    let (target_host, target_port, rewritten_req) = if is_connect {
        let Ok((h, p)) = parse_host_port(target, 443) else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        (h, p, None)
    } else {
        let Ok((h, p, path_and_query)) = parse_http_url(target) else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        let Ok(rebuilt) = rewrite_plain_http_request(method, &path_and_query, version, &h, p, lines) else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        (h, p, Some(rebuilt))
    };

    if runtime.gate_state() != LineGateState::Active {
        runtime.blocked_connections.fetch_add(1, Ordering::Relaxed);
        let reason = runtime
            .pause_reason
            .read()
            .clone()
            .unwrap_or_else(|| "专线已暂停，连接已拦截".to_owned());
        runtime.record_blocked_target(
            &spec,
            target_host,
            target_port,
            client_pid,
            client_process,
            reason,
        );
        let _ = client
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: lock-paused\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    // Per-line Domain Guard check (RFC 9110 `403 Forbidden`, zero MITM, never mutates last_error or Fail-Closed gate)
    let guard_decision = runtime.domain_guard.read().evaluate(&spec.id, &target_host);
    if let DomainGuardDecision::Block { reason, .. } = guard_decision {
        runtime.blocked_connections.fetch_add(1, Ordering::Relaxed);
        runtime.record_guard_blocked(
            &spec,
            target_host,
            target_port,
            client_pid,
            client_process,
            reason,
        );
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: domain-guard\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    let conn_id = Uuid::new_v4().to_string();
    let started_at = Utc::now();

    let dial_res = tokio::select! {
        biased;
        _ = tunnel_cancel.cancelled() => {
            let _ = client
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: lock-paused\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
        res = dial_for_line(&spec, &upstream, &target_host, target_port) => res,
    };

    let mut outcome = match dial_res {
        Ok(o) => o,
        Err(err) => {
            let msg = err.to_string();
            *runtime.last_error.write() = Some(msg.clone());
            runtime.push_connection(ConnectionRecord {
                id: conn_id,
                line_id: spec.id.clone(),
                line_name: spec.name.clone(),
                target_host,
                target_port,
                inbound_protocol: if is_connect { "https-connect" } else { "http" }.to_owned(),
                client_pid,
                client_process,
                bytes_up: 0,
                bytes_down: 0,
                up_bps: 0,
                down_bps: 0,
                started_at,
                closed_at: Some(Utc::now()),
                active: false,
                via_upstream: None,
                error: Some(msg),
            });
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(err);
        }
    };

    *runtime.last_error.write() = None;
    *runtime.active_upstream.write() = outcome.via_upstream.clone();

    let mut initial_up = 0u64;
    if is_connect {
        write_before_relay(
            &mut client, b"HTTP/1.1 200 Connection Established\r\n\r\n", &tunnel_cancel, None,
        ).await?;
    } else if let Some(req_bytes) = rewritten_req {
        initial_up = req_bytes.len() as u64;
        write_before_relay(&mut outcome.stream, req_bytes.as_bytes(), &tunnel_cancel, None).await?;
    }

    relay_and_track_with_options(
        client,
        outcome.stream,
        runtime,
        spec,
        conn_id,
        target_host,
        target_port,
        if is_connect { "https-connect" } else { "http" },
        client_pid,
        client_process,
        outcome.via_upstream,
        started_at,
        tunnel_cancel,
        None,
        initial_up,
        None,
    )
    .await;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_and_track(
    client: TcpStream,
    upstream: TcpStream,
    runtime: Arc<LineRuntime>,
    spec: LineSpec,
    conn_id: String,
    target_host: String,
    target_port: u16,
    inbound_protocol: &str,
    client_pid: Option<u32>,
    client_process: Option<String>,
    via_upstream: Option<String>,
    started_at: chrono::DateTime<Utc>,
    tunnel_cancel: CancellationToken,
) {
    relay_and_track_with_options(
        client,
        upstream,
        runtime,
        spec,
        conn_id,
        target_host,
        target_port,
        inbound_protocol,
        client_pid,
        client_process,
        via_upstream,
        started_at,
        tunnel_cancel,
        None,
        0,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_and_track_with_options(
    client: TcpStream,
    upstream: TcpStream,
    runtime: Arc<LineRuntime>,
    spec: LineSpec,
    conn_id: String,
    target_host: String,
    target_port: u16,
    inbound_protocol: &str,
    client_pid: Option<u32>,
    client_process: Option<String>,
    via_upstream: Option<String>,
    started_at: chrono::DateTime<Utc>,
    tunnel_cancel: CancellationToken,
    extra_cancel: Option<CancellationToken>,
    initial_bytes_up: u64,
    lease_guard: Option<Arc<crate::lease_proxy::LeaseBudgetGuard>>,
) {
    runtime.active_connections.fetch_add(1, Ordering::Relaxed);
    runtime.total_connections.fetch_add(1, Ordering::Relaxed);
    if initial_bytes_up > 0 {
        runtime
            .bytes_up
            .fetch_add(initial_bytes_up, Ordering::Relaxed);
    }

    let up_counter = Arc::new(AtomicU64::new(initial_bytes_up));
    let down_counter = Arc::new(AtomicU64::new(0));
    let conn_cancel = CancellationToken::new();
    // INVARIANT: Register live counters in `active_tunnels` BEFORE inserting `active: true` into
    // `connections` so concurrent readers never observe an active record without live byte counters.
    runtime.register_active_tunnel(
        &conn_id,
        &target_host,
        target_port,
        inbound_protocol.starts_with("smart-"),
        Arc::clone(&up_counter),
        Arc::clone(&down_counter),
        conn_cancel.clone(),
    );

    runtime.push_connection(ConnectionRecord {
        id: conn_id.clone(),
        line_id: spec.id.clone(),
        line_name: spec.name.clone(),
        target_host: target_host.clone(),
        target_port,
        inbound_protocol: inbound_protocol.to_owned(),
        client_pid,
        client_process: client_process.clone(),
        bytes_up: initial_bytes_up,
        bytes_down: 0,
        up_bps: 0,
        down_bps: 0,
        started_at,
        closed_at: None,
        active: true,
        via_upstream: via_upstream.clone(),
        error: None,
    });

    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();

    let peer_abort = CancellationToken::new();
    let half_closed = CancellationToken::new();
    let started = Instant::now();
    let last_activity = Arc::new(AtomicU64::new(0));

    let rt_up = Arc::clone(&runtime);
    let c_up = Arc::clone(&up_counter);
    let lg_up = lease_guard.clone();
    let pa_up = peer_abort.clone();
    let hc_up = half_closed.clone();
    let act_up = Arc::clone(&last_activity);

    let rt_down = Arc::clone(&runtime);
    let c_down = Arc::clone(&down_counter);
    let lg_down = lease_guard.clone();
    let pa_down = peer_abort.clone();
    let hc_down = half_closed.clone();
    let act_down = Arc::clone(&last_activity);

    // A ready socket can serve multiple chunks in one poll before the outer select runs again.
    let cancelled = || {
        tunnel_cancel.is_cancelled()
            || conn_cancel.is_cancelled()
            || peer_abort.is_cancelled()
            || extra_cancel.as_ref().is_some_and(CancellationToken::is_cancelled)
    };
    let c2u = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = cr.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                hc_up.cancel();
                let _ = uw.shutdown().await;
                break;
            }
            if cancelled() {
                break;
            }
            act_up.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            if uw.write_all(&buf[..n]).await.is_err() {
                pa_up.cancel();
                let _ = uw.shutdown().await;
                break;
            }
            c_up.fetch_add(n as u64, Ordering::Relaxed);
            rt_up.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
            if let Some(ref lg) = lg_up
                && lg.record_chunk(n as u64)
            {
                pa_up.cancel();
                let _ = uw.shutdown().await;
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };

    let u2c = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = ur.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                hc_down.cancel();
                let _ = cw.shutdown().await;
                break;
            }
            if cancelled() {
                break;
            }
            act_down.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            if cw.write_all(&buf[..n]).await.is_err() {
                pa_down.cancel();
                let _ = cw.shutdown().await;
                break;
            }
            c_down.fetch_add(n as u64, Ordering::Relaxed);
            rt_down.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
            if let Some(ref lg) = lg_down
                && lg.record_chunk(n as u64)
            {
                pa_down.cancel();
                let _ = cw.shutdown().await;
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };

    enum TunnelExit {
        Natural,
        GateKilled,
        ManualClosed,
    }

    let extra_cancel_fut = async {
        if let Some(tok) = &extra_cancel {
            tok.cancelled().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    let exit_kind = tokio::select! {
        biased;
        _ = tunnel_cancel.cancelled() => TunnelExit::GateKilled,
        _ = conn_cancel.cancelled() => TunnelExit::ManualClosed,
        _ = extra_cancel_fut => TunnelExit::ManualClosed,
        _ = peer_abort.cancelled() => TunnelExit::Natural,
        _ = relay_deadline(&half_closed, started, &last_activity) => TunnelExit::Natural,
        _ = async {
            let _ = tokio::join!(c2u, u2c);
        } => TunnelExit::Natural,
    };

    let gate_err = match exit_kind {
        TunnelExit::GateKilled => {
            if runtime.gate_state() == LineGateState::Stopped {
                None
            } else {
                Some(
                    runtime
                        .pause_reason
                        .read()
                        .clone()
                        .unwrap_or_else(|| "已由精确锁定熔断中止".to_owned()),
                )
            }
        }
        TunnelExit::ManualClosed | TunnelExit::Natural => None,
    };
    runtime.active_connections.fetch_sub(1, Ordering::Relaxed);
    runtime.finish_connection(
        &conn_id,
        up_counter.load(Ordering::Relaxed),
        down_counter.load(Ordering::Relaxed),
        gate_err,
    );
}

const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);
const BIDIRECTIONAL_IDLE_TIMEOUT_SECS: u64 = 1800;

// Keep deadlines outside both pumps: either direction may already be blocked on a write.
async fn relay_deadline(half_closed: &CancellationToken, started: Instant, last_activity: &AtomicU64) {
    let idle = Duration::from_secs(BIDIRECTIONAL_IDLE_TIMEOUT_SECS);
    loop {
        let last = started + Duration::from_millis(last_activity.load(Ordering::Relaxed));
        tokio::select! {
            biased;
            _ = half_closed.cancelled() => {
                tokio::time::sleep(HALF_CLOSE_DRAIN_TIMEOUT).await;
                return;
            }
            _ = tokio::time::sleep_until(last + idle) => {
                let latest = Duration::from_millis(last_activity.load(Ordering::Relaxed));
                if started.elapsed().saturating_sub(latest) >= idle {
                    return;
                }
            }
        }
    }
}

/// Relays two arbitrary async streams with write-error peer abort, bounded half-close drain (60s),
/// and bidirectional idle timeout (30 min) so dead/half-closed tunnels never leak sockets or SSH channels.
pub async fn relay_streams_bounded<A, B>(a: A, b: B, cancel: CancellationToken)
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let peer_abort = CancellationToken::new();
    let half_closed = CancellationToken::new();
    let started = Instant::now();
    let last_activity = Arc::new(AtomicU64::new(0));

    let pa1 = peer_abort.clone();
    let tunnel_gate = &cancel;
    let hc1 = half_closed.clone();
    let act1 = Arc::clone(&last_activity);
    let a2b = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = ar.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                hc1.cancel();
                let _ = bw.shutdown().await;
                break;
            }
            if tunnel_gate.is_cancelled() || pa1.is_cancelled() {
                break;
            }
            act1.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            if bw.write_all(&buf[..n]).await.is_err() {
                pa1.cancel();
                let _ = bw.shutdown().await;
                break;
            }
        }
    };

    let pa2 = peer_abort.clone();
    let hc2 = half_closed.clone();
    let act2 = Arc::clone(&last_activity);
    let b2a = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = br.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                hc2.cancel();
                let _ = aw.shutdown().await;
                break;
            }
            if tunnel_gate.is_cancelled() || pa2.is_cancelled() {
                break;
            }
            act2.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            if aw.write_all(&buf[..n]).await.is_err() {
                pa2.cancel();
                let _ = aw.shutdown().await;
                break;
            }
        }
    };

    tokio::select! {
        biased;
        _ = cancel.cancelled() => {}
        _ = peer_abort.cancelled() => {}
        _ = relay_deadline(&half_closed, started, &last_activity) => {}
        _ = async {
            let _ = tokio::join!(a2b, b2a);
        } => {}
    }
}

pub(crate) async fn read_request_header<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut b = [0u8; 1];
    while buf.len() < 16 * 1024 {
        let n = stream.read(&mut b).await?;
        if n == 0 {
            bail!("EOF before HTTP headers completed");
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
    }
    bail!("HTTP request header too large")
}

pub(crate) fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| matches!(c, '@' | '/' | '?' | '#') || c.is_whitespace())
    {
        bail!("invalid authority");
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let host = host.trim();
            if host.is_empty() {
                bail!("invalid authority");
            }
            let port = if after.is_empty() {
                default_port
            } else if let Some(p_str) = after.strip_prefix(':') {
                let p = p_str
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("invalid authority"))?;
                if p == 0 {
                    bail!("invalid authority");
                }
                p
            } else {
                bail!("invalid authority");
            };
            return Ok((host.to_owned(), port));
        }
        bail!("invalid authority");
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let host = host.trim();
        if host.is_empty() {
            bail!("invalid authority");
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| anyhow::anyhow!("invalid authority"))?;
        if port == 0 {
            bail!("invalid authority");
        }
        return Ok((host.to_owned(), port));
    }
    Ok((trimmed.to_owned(), default_port))
}

pub(crate) fn parse_http_url(target: &str) -> Result<(String, u16, String)> {
    let trimmed = target.trim();
    // SECURITY INVARIANT: Plain-HTTP proxy requests MUST NOT accept `https://` URLs (which would
    // downgrade TLS requests into cleartext TCP over port 443); HTTPS requires `CONNECT`.
    let (rest, default_port) =
        if trimmed.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
            (&trimmed[7..], 80u16)
        } else {
            bail!("invalid or unsupported plain-HTTP scheme");
        };

    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let without_frag = tail.split('#').next().unwrap_or("");
            let norm_path = if without_frag.is_empty() {
                "/".to_owned()
            } else if without_frag.starts_with('/') {
                without_frag.to_owned()
            } else {
                // Direct `?query` after authority -> prepend `'/'` (`/?query`)
                format!("/{without_frag}")
            };
            (auth, norm_path)
        }
        None => (rest, "/".to_owned()),
    };
    let (host, port) = parse_host_port(authority, default_port)?;
    Ok((host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn pause_or_lease_release_cancels_initial_writes_before_registration() {
        let (mut writer, mut peer) = tokio::io::duplex(1);
        let gate = CancellationToken::new();
        let lease = CancellationToken::new();
        let blocked = write_before_relay(&mut writer, b"xy", &gate, Some(&lease));
        let revoke = async {
            tokio::task::yield_now().await;
            lease.cancel();
        };
        let started = Instant::now();
        assert!(tokio::join!(blocked, revoke).0.is_err());
        assert!(started.elapsed() < INBOUND_HANDSHAKE_TIMEOUT);
        assert_eq!(peer.read_u8().await.unwrap(), b'x');
        gate.cancel();
        assert!(write_before_relay(&mut writer, b"z", &gate, None).await.is_err());
        drop(writer);
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn traffic_in_either_direction_renews_the_shared_idle_deadline() {
        let (mut client, inbound) = tokio::io::duplex(1);
        let (outbound, mut server) = tokio::io::duplex(1);
        let relay = tokio::spawn(relay_streams_bounded(inbound, outbound, CancellationToken::new()));
        let almost_idle = Duration::from_secs(BIDIRECTIONAL_IDLE_TIMEOUT_SECS - 1);
        client.write_all(b"a").await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'a');
        tokio::time::advance(almost_idle).await;
        server.write_all(b"b").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'b');
        tokio::time::advance(almost_idle).await;
        client.write_all(b"c").await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'c');
        let started = Instant::now();
        relay.await.unwrap();
        assert_eq!(started.elapsed().as_secs(), BIDIRECTIONAL_IDLE_TIMEOUT_SECS);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timeout_reclaims_a_relay_when_both_writers_are_blocked() {
        let (mut client, inbound) = tokio::io::duplex(1);
        let (outbound, mut server) = tokio::io::duplex(1);
        let relay = tokio::spawn(relay_streams_bounded(inbound, outbound, CancellationToken::new()));
        // Neither peer reads. Fill both write buffers, then stall both pumps on their next writes.
        client.write_all(b"ab").await.unwrap();
        server.write_all(b"cd").await.unwrap();
        tokio::task::yield_now().await;
        timeout(Duration::from_secs(BIDIRECTIONAL_IDLE_TIMEOUT_SECS + 1), relay)
            .await.expect("blocked writes should not prevent idle expiry").unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn half_close_starts_drain_while_peer_read_is_already_pending() {
        let (mut client, inbound) = tokio::io::duplex(64);
        let (outbound, mut server) = tokio::io::duplex(64);
        let relay = tokio::spawn(relay_streams_bounded(inbound, outbound, CancellationToken::new()));
        client.write_all(b"x").await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'x');
        tokio::time::advance(Duration::from_secs(3)).await;
        client.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
        let started = tokio::time::Instant::now();
        relay.await.unwrap();
        assert_eq!(started.elapsed(), HALF_CLOSE_DRAIN_TIMEOUT);
    }

    #[test]
    fn parse_host_port_rejects_userinfo_query_slashes_and_empty_hosts() {
        assert!(parse_host_port("user@tiktok.com:443", 443).is_err());
        assert!(parse_host_port("user:pass@tiktok.com:443", 443).is_err());
        assert!(parse_host_port("tiktok.com/path:443", 443).is_err());
        assert!(parse_host_port("tiktok.com?x=.claude.ai", 443).is_err());
        assert!(parse_host_port("tiktok.com#.claude.ai", 443).is_err());
        assert!(parse_host_port("tiktok.com :443", 443).is_err());
        assert!(parse_host_port("", 443).is_err());
        assert!(parse_host_port(":443", 443).is_err());
        assert!(parse_host_port("[]:443", 443).is_err());
        assert!(parse_host_port("tiktok.com:0", 443).is_err());

        assert_eq!(
            parse_host_port("claude.ai:443", 443).unwrap(),
            ("claude.ai".to_owned(), 443)
        );
        assert_eq!(
            parse_host_port("[::ffff:127.0.0.1]:8080", 80).unwrap(),
            ("::ffff:127.0.0.1".to_owned(), 8080)
        );
    }

    #[test]
    fn parse_http_url_prevents_query_authority_confusion_and_handles_uppercase_schemes() {
        // Query-without-slash whitelist confusion attack: `GET http://tiktok.com?x=.claude.ai`
        let (h1, p1, path1) = parse_http_url("http://tiktok.com?x=.claude.ai").unwrap();
        assert_eq!(h1, "tiktok.com");
        assert_eq!(p1, 80);
        assert_eq!(path1, "/?x=.claude.ai");

        // Fragment-without-slash confusion attack
        let (h2, p2, path2) = parse_http_url("http://tiktok.com#.claude.ai").unwrap();
        assert_eq!(h2, "tiktok.com");
        assert_eq!(p2, 80);
        assert_eq!(path2, "/");

        // Case-insensitive scheme matching
        let (h3, p3, path3) = parse_http_url("HTTP://EXAMPLE.COM:8080?a=1").unwrap();
        assert_eq!(h3, "EXAMPLE.COM");
        assert_eq!(p3, 8080);
        assert_eq!(path3, "/?a=1");

        // Reject `https://` cleartext downgrade on non-CONNECT requests
        assert!(parse_http_url("HTTPS://claude.ai/v1/messages").is_err());

        // Reject userinfo & origin-form without scheme & empty host
        assert!(parse_http_url("http://user@tiktok.com/foo").is_err());
        assert!(parse_http_url("/origin-form-without-scheme").is_err());
        assert!(parse_http_url("http:///empty-host").is_err());
        assert!(parse_http_url("http://?only-query").is_err());
    }

    #[test]
    fn extract_basic_proxy_credentials_handles_multibyte_utf8_without_panicking() {
        let non_ascii_req = "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: a中文\r\n\r\n";
        assert_eq!(extract_basic_proxy_credentials(non_ascii_req), None);

        let valid_req = "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic YW5jaG9yOnBhc3M=\r\n\r\n";
        assert_eq!(
            extract_basic_proxy_credentials(valid_req),
            Some(("anchor".to_owned(), "pass".to_owned()))
        );
    }
}
