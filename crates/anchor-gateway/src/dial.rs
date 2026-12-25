use crate::types::{ChainMode, LineSpec, ProxyEndpoint, ProxyProtocol, UpstreamConfig};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const HOP_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

pub struct DialOutcome {
    pub stream: TcpStream,
    pub via_upstream: Option<String>,
}

/// Dials through the strict proxy chain for a line.
/// FAIL-CLOSED: never opens a direct connection to the target host; every hop must succeed.
pub async fn dial_for_line(
    spec: &LineSpec,
    upstream: &UpstreamConfig,
    target_host: &str,
    target_port: u16,
) -> Result<DialOutcome> {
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

            let mut candidates: Vec<(Option<String>, Vec<ProxyEndpoint>)> = Vec::new();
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
        TcpStream::connect((first.host.trim(), first.port)),
    )
    .await
    .with_context(|| format!("连接首跳代理超时: {}", first.redacted_label()))?
    .with_context(|| format!("连接首跳代理失败: {}", first.redacted_label()))?;

    let _ = stream.set_nodelay(true);

    for (idx, hop) in hops.iter().enumerate() {
        let (next_host, next_port) = if idx + 1 < hops.len() {
            (hops[idx + 1].host.trim(), hops[idx + 1].port)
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
    let mut req = Vec::with_capacity(6 + dest_host.len() + 2);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = dest_host.parse::<IpAddr>() {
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
        let host_bytes = dest_host.as_bytes();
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
    let authority = if dest_host.contains(':') && !dest_host.starts_with('[') {
        format!("[{dest_host}]:{dest_port}")
    } else {
        format!("{dest_host}:{dest_port}")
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
