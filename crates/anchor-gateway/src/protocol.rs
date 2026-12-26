use crate::dial::dial_for_line;
use crate::domain_guard::DomainGuardDecision;
use crate::manager::LineRuntime;
use crate::process::lookup_local_process;
use crate::types::{ConnectionRecord, LineGateState, LineSpec, UpstreamConfig};
use anyhow::{Result, bail};
use base64::Engine;
use chrono::Utc;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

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
    if client.peek(&mut first).await.is_err() {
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

fn verify_http_proxy_auth(spec: &LineSpec, raw_head: &str) -> bool {
    for line in raw_head.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("proxy-authorization")
        {
            let trimmed = v.trim();
            if let Some(b64) = trimmed
                .strip_prefix("Basic ")
                .or_else(|| trimmed.strip_prefix("basic "))
                && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
                && let Ok(cred) = String::from_utf8(decoded)
                && let Some((u, p)) = cred.split_once(':')
            {
                return check_lan_credentials(spec, u, p);
            }
        }
    }
    false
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

        // RFC 1929 Username/Password authentication subnegotiation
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
            runtime.record_blocked(&spec, client_pid, client_process, "局域网代理鉴权失败".to_owned());
            bail!("LAN SOCKS5 authentication failed");
        }
        client.write_all(&[0x01, 0x00]).await?;
    } else {
        // Local loopback listener accepts No-Auth (0x00)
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

    let target_host = match req[3] {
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
            String::from_utf8_lossy(&domain).into_owned()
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
    let target_port = u16::from_be_bytes(port_buf);

    // Re-check Fail-Closed gate right before dialing outbound
    if runtime.gate_state() != LineGateState::Active {
        runtime.blocked_connections.fetch_add(1, Ordering::Relaxed);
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

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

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
    let raw_head = read_request_header(&mut client).await?;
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

    if method.is_empty() || target.is_empty() {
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
        let mut rebuilt = format!("{method} {path_and_query} {version}\r\n");
        let mut has_host = false;
        let mut has_upgrade = false;
        for line in lines {
            if line.is_empty() {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("proxy-connection:")
                || lower.starts_with("proxy-authorization:")
                || lower.starts_with("connection:")
            {
                continue;
            }
            if lower.starts_with("upgrade:") {
                has_upgrade = true;
            }
            if lower.starts_with("host:") {
                has_host = true;
            }
            rebuilt.push_str(line);
            rebuilt.push_str("\r\n");
        }
        if !has_host {
            if p == 80 {
                rebuilt.push_str(&format!("Host: {h}\r\n"));
            } else {
                rebuilt.push_str(&format!("Host: {h}:{p}\r\n"));
            }
        }
        // SECURITY INVARIANT: Plain HTTP proxy requests rewrite only the first request header block
        // before entering raw TCP relay; force `Connection: close` (unless WebSocket Upgrade) so a
        // reused keep-alive socket can never misroute a second request or leak Proxy-Authorization.
        if has_upgrade {
            rebuilt.push_str("Connection: Upgrade\r\n\r\n");
        } else {
            rebuilt.push_str("Connection: close\r\n\r\n");
        }
        (h, p, Some(rebuilt))
    };

    if runtime.gate_state() != LineGateState::Active {
        runtime.blocked_connections.fetch_add(1, Ordering::Relaxed);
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

    if is_connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
    } else if let Some(req_bytes) = rewritten_req {
        outcome.stream.write_all(req_bytes.as_bytes()).await?;
    }

    relay_and_track(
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
    )
    .await;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn relay_and_track(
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
    runtime.active_connections.fetch_add(1, Ordering::Relaxed);
    runtime.total_connections.fetch_add(1, Ordering::Relaxed);

    runtime.push_connection(ConnectionRecord {
        id: conn_id.clone(),
        line_id: spec.id.clone(),
        line_name: spec.name.clone(),
        target_host: target_host.clone(),
        target_port,
        inbound_protocol: inbound_protocol.to_owned(),
        client_pid,
        client_process: client_process.clone(),
        bytes_up: 0,
        bytes_down: 0,
        started_at,
        closed_at: None,
        active: true,
        via_upstream: via_upstream.clone(),
        error: None,
    });

    let up_counter = Arc::new(AtomicU64::new(0));
    let down_counter = Arc::new(AtomicU64::new(0));

    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();

    let rt_up = Arc::clone(&runtime);
    let c_up = Arc::clone(&up_counter);
    let rt_down = Arc::clone(&runtime);
    let c_down = Arc::clone(&down_counter);

    let c2u = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                let _ = uw.shutdown().await;
                break;
            }
            uw.write_all(&buf[..n]).await?;
            c_up.fetch_add(n as u64, Ordering::Relaxed);
            rt_up.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok::<(), std::io::Error>(())
    };

    let u2c = async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = ur.read(&mut buf).await?;
            if n == 0 {
                let _ = cw.shutdown().await;
                break;
            }
            cw.write_all(&buf[..n]).await?;
            c_down.fetch_add(n as u64, Ordering::Relaxed);
            rt_down.bytes_down.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok::<(), std::io::Error>(())
    };

    let killed = tokio::select! {
        _ = tunnel_cancel.cancelled() => true,
        _ = async {
            let _ = tokio::join!(c2u, u2c);
        } => false,
    };

    runtime.active_connections.fetch_sub(1, Ordering::Relaxed);
    runtime.finish_connection(
        &conn_id,
        up_counter.load(Ordering::Relaxed),
        down_counter.load(Ordering::Relaxed),
        if killed {
            Some("已由精确锁定熔断中止".to_owned())
        } else {
            None
        },
    );
}

async fn read_request_header<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String> {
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
    let (rest, default_port) =
        if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
            (&trimmed[7..], 80u16)
        } else if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
            (&trimmed[8..], 443u16)
        } else {
            bail!("invalid authority");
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

        let (h4, p4, path4) = parse_http_url("HTTPS://claude.ai/v1/messages").unwrap();
        assert_eq!(h4, "claude.ai");
        assert_eq!(p4, 443);
        assert_eq!(path4, "/v1/messages");

        // Reject userinfo & origin-form without scheme & empty host
        assert!(parse_http_url("http://user@tiktok.com/foo").is_err());
        assert!(parse_http_url("/origin-form-without-scheme").is_err());
        assert!(parse_http_url("http:///empty-host").is_err());
        assert!(parse_http_url("http://?only-query").is_err());
    }
}
