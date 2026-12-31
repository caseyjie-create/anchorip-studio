//! Per-Lease Ephemeral Loopback Sandbox Proxy (`127.0.0.1:0`) for AI Agent Orchestration.
//!
//! ZERO-BUG INVARIANTS:
//! - Gives each leased AI Agent browser its OWN dedicated loopback proxy port backed IN-PROCESS
//!   by the target fixed residential line (`LineRuntime`), so Agent domain whitelists and byte
//!   budgets NEVER interfere with the user's own Chrome/PAC tabs on `:18101+`.
//! - Enforces inline chunk-level byte accounting inside `relay_and_track_with_options` (<= 16 KiB
//!   precision), cancelling the lease token the instant `budget_bytes` is reached.
//! - Still strictly obeys the underlying line's Fail-Closed `LineGateState` and `tunnel_cancel`,
//!   and credits the underlying line's real traffic quota & ledger without double counting.

use crate::dial::dial_for_line;
use crate::domain_guard::{
    DomainGuardDecision, normalize_rule_pattern, normalize_target_host, rule_matches_host,
    validate_socks_domain,
};
use crate::manager::RunningLine;
use crate::process::lookup_local_process;
use crate::protocol::{
    INBOUND_HANDSHAKE_TIMEOUT, parse_host_port, parse_http_url, read_request_header,
    relay_and_track_with_options, rewrite_plain_http_request, write_before_relay,
};
use crate::types::{ConnectionRecord, LineGateState, UpstreamConfig};
use anyhow::{Context, Result, bail};
use chrono::Utc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseProxySnapshot {
    pub lease_id: String,
    pub workspace_id: String,
    pub line_id: String,
    pub listen_port: u16,
    pub budget_bytes: u64,
    pub used_bytes: u64,
    pub budget_exceeded: bool,
    pub blocked_requests: u64,
    pub allowed_domains: Vec<String>,
}

pub struct LeaseBudgetGuard {
    pub lease_id: String,
    pub workspace_id: String,
    pub line_id: String,
    pub budget_bytes: u64,
    pub used_bytes: AtomicU64,
    pub budget_exceeded: AtomicBool,
    pub blocked_requests: AtomicU64,
    pub allowed_domains: Vec<String>,
    pub cancel: CancellationToken,
}

impl LeaseBudgetGuard {
    /// Inline chunk accounting called on every <=16 KiB relay chunk.
    /// Returns `true` if the budget was just exceeded and the lease token was cancelled.
    pub fn record_chunk(&self, n: u64) -> bool {
        let total = self.used_bytes.fetch_add(n, Ordering::Relaxed).saturating_add(n);
        if self.budget_bytes > 0 && total >= self.budget_bytes {
            self.budget_exceeded.store(true, Ordering::Release);
            self.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn is_domain_allowed(&self, raw_host: &str) -> bool {
        if self.allowed_domains.is_empty() {
            return true;
        }
        let host = normalize_target_host(raw_host);
        if host.is_empty() {
            return false;
        }
        self.allowed_domains
            .iter()
            .any(|rule| rule_matches_host(&host, rule))
    }
}

pub(crate) struct RunningLeaseProxy {
    pub listen_port: u16,
    pub guard: Arc<LeaseBudgetGuard>,
    pub listener_cancel: CancellationToken,
    pub task: JoinHandle<()>,
}

impl RunningLeaseProxy {
    pub fn snapshot(&self) -> LeaseProxySnapshot {
        LeaseProxySnapshot {
            lease_id: self.guard.lease_id.clone(),
            workspace_id: self.guard.workspace_id.clone(),
            line_id: self.guard.line_id.clone(),
            listen_port: self.listen_port,
            budget_bytes: self.guard.budget_bytes,
            used_bytes: self.guard.used_bytes.load(Ordering::Relaxed),
            budget_exceeded: self.guard.budget_exceeded.load(Ordering::Acquire),
            blocked_requests: self.guard.blocked_requests.load(Ordering::Relaxed),
            allowed_domains: self.guard.allowed_domains.clone(),
        }
    }

    pub fn stop(&self) {
        self.guard.cancel.cancel();
        self.listener_cancel.cancel();
        self.task.abort();
    }
}

pub(crate) async fn spawn_lease_proxy(
    lease_id: String,
    workspace_id: String,
    line_id: String,
    budget_bytes: u64,
    raw_allowed_domains: Vec<String>,
    lines: Arc<RwLock<HashMap<String, RunningLine>>>,
    upstream: Arc<RwLock<UpstreamConfig>>,
) -> Result<RunningLeaseProxy> {
    // Verify line exists and is Active before binding an ephemeral lease port
    {
        let map = lines.read();
        let Some(running) = map.get(&line_id) else {
            bail!("目标固定专线未运行，无法签发 AI Agent 租借通道");
        };
        if running.runtime.gate_state() != LineGateState::Active {
            bail!("目标固定专线处于熔断或暂停状态，已按 Fail-Closed 拒绝签发 Agent 租借通道");
        }
    }

    let had_non_empty_raw = raw_allowed_domains.iter().any(|r| !r.trim().is_empty());
    let allowed_domains: Vec<String> = raw_allowed_domains
        .into_iter()
        .map(|r| normalize_rule_pattern(&r))
        .filter(|r| !r.is_empty())
        .collect();
    if had_non_empty_raw && allowed_domains.is_empty() {
        bail!("AI Agent 租借域名白名单格式无效，已按 Fail-Closed 拒绝创建沙盒通道");
    }

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("无法为 AI Agent 租借绑定本地回环端口")?;
    let listen_port = listener.local_addr()?.port();

    let lease_cancel = CancellationToken::new();
    let listener_cancel = CancellationToken::new();
    let guard = Arc::new(LeaseBudgetGuard {
        lease_id,
        workspace_id,
        line_id,
        budget_bytes,
        used_bytes: AtomicU64::new(0),
        budget_exceeded: AtomicBool::new(false),
        blocked_requests: AtomicU64::new(0),
        allowed_domains,
        cancel: lease_cancel,
    });

    let task_guard = Arc::clone(&guard);
    let task_cancel = listener_cancel.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = task_cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let (socket, peer_addr) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            if !matches!(
                                err.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::Interrupted
                            ) {
                                tokio::select! {
                                    _ = task_cancel.cancelled() => break,
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                                }
                            }
                            continue;
                        }
                    };
                    if !peer_addr.ip().is_loopback() {
                        continue;
                    }
                    let lg = Arc::clone(&task_guard);
                    let ls = Arc::clone(&lines);
                    let up = Arc::clone(&upstream);
                    tokio::spawn(async move {
                        handle_lease_client(socket, peer_addr, listen_port, lg, ls, up).await;
                    });
                }
            }
        }
    });

    Ok(RunningLeaseProxy {
        listen_port,
        guard,
        listener_cancel,
        task,
    })
}

async fn handle_lease_client(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    listen_port: u16,
    lease: Arc<LeaseBudgetGuard>,
    lines: Arc<RwLock<HashMap<String, RunningLine>>>,
    upstream_lock: Arc<RwLock<UpstreamConfig>>,
) {
    let _ = client.set_nodelay(true);
    if lease.budget_exceeded.load(Ordering::Acquire) || lease.cancel.is_cancelled() {
        lease.blocked_requests.fetch_add(1, Ordering::Relaxed);
        let _ = client.shutdown().await;
        return;
    }

    let mut first = [0u8; 1];
    let peek_ok = tokio::select! {
        _ = lease.cancel.cancelled() => false,
        res = timeout(INBOUND_HANDSHAKE_TIMEOUT, client.peek(&mut first)) => matches!(res, Ok(Ok(_))),
    };
    if !peek_ok {
        return;
    }
    let (client_pid, client_process) = lookup_local_process(peer_addr, listen_port);
    let proc_label = client_process.or_else(|| Some(format!("AgentLease:{}", lease.workspace_id)));

    if first[0] == 0x05 {
        let _ = handle_lease_socks5(client, lease, lines, upstream_lock, client_pid, proc_label).await;
    } else {
        let _ = handle_lease_http(client, lease, lines, upstream_lock, client_pid, proc_label).await;
    }
}

async fn handle_lease_socks5(
    mut client: TcpStream,
    lease: Arc<LeaseBudgetGuard>,
    lines: Arc<RwLock<HashMap<String, RunningLine>>>,
    upstream_lock: Arc<RwLock<UpstreamConfig>>,
    client_pid: Option<u32>,
    client_process: Option<String>,
) -> Result<()> {
    let (target_host, target_port) = tokio::select! {
        _ = lease.cancel.cancelled() => bail!("lease cancelled during SOCKS5 handshake"),
        res = timeout(INBOUND_HANDSHAKE_TIMEOUT, async {
            let mut head = [0u8; 2];
            client.read_exact(&mut head).await?;
            if head[0] != 0x05 {
                bail!("invalid socks version");
            }
            let mut methods = vec![0u8; head[1] as usize];
            client.read_exact(&mut methods).await?;
            client.write_all(&[0x05, 0x00]).await?;

            let mut req = [0u8; 4];
            client.read_exact(&mut req).await?;
            if req[0] != 0x05 || req[1] != 0x01 {
                let _ = client
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                bail!("unsupported socks command");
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
                        .map_err(|_| anyhow::anyhow!("non-UTF8 socks domain"))?;
                    match validate_socks_domain(raw_dom) {
                        Ok(valid) => valid,
                        Err(e) => {
                            let _ = client
                                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                            bail!("invalid socks domain: {e}");
                        }
                    }
                }
                0x04 => {
                    let mut ip = [0u8; 16];
                    client.read_exact(&mut ip).await?;
                    Ipv6Addr::from(ip).to_string()
                }
                other => bail!("unsupported atyp {other}"),
            };
            let mut port_buf = [0u8; 2];
            client.read_exact(&mut port_buf).await?;
            Ok::<(String, u16), anyhow::Error>((host, u16::from_be_bytes(port_buf)))
        }) => res.map_err(|_| anyhow::anyhow!("lease SOCKS5 handshake timed out"))??,
    };

    forward_lease_request(
        client,
        lease,
        lines,
        upstream_lock,
        target_host,
        target_port,
        "agent-socks5",
        Vec::new(),
        true,
        false,
        client_pid,
        client_process,
    )
    .await
}

async fn handle_lease_http(
    mut client: TcpStream,
    lease: Arc<LeaseBudgetGuard>,
    lines: Arc<RwLock<HashMap<String, RunningLine>>>,
    upstream_lock: Arc<RwLock<UpstreamConfig>>,
    client_pid: Option<u32>,
    client_process: Option<String>,
) -> Result<()> {
    let raw_head = tokio::select! {
        _ = lease.cancel.cancelled() => bail!("lease cancelled during HTTP header read"),
        res = timeout(INBOUND_HANDSHAKE_TIMEOUT, read_request_header(&mut client)) => {
            res.map_err(|_| anyhow::anyhow!("lease HTTP header read timed out"))??
        }
    };
    let mut req_lines = raw_head.split("\r\n");
    let request_line = req_lines.next().unwrap_or("");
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
    let (target_host, target_port, prefix_buf) = if is_connect {
        let Ok((h, p)) = parse_host_port(target, 443) else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        (h, p, Vec::new())
    } else {
        let Ok((h, p, path_and_query)) = parse_http_url(target) else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        let Ok(rebuilt) =
            rewrite_plain_http_request(method, &path_and_query, version, &h, p, req_lines)
        else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        (h, p, rebuilt.into_bytes())
    };

    forward_lease_request(
        client,
        lease,
        lines,
        upstream_lock,
        target_host,
        target_port,
        if is_connect { "agent-https" } else { "agent-http" },
        prefix_buf,
        false,
        is_connect,
        client_pid,
        client_process,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn forward_lease_request(
    mut client: TcpStream,
    lease: Arc<LeaseBudgetGuard>,
    lines: Arc<RwLock<HashMap<String, RunningLine>>>,
    upstream_lock: Arc<RwLock<UpstreamConfig>>,
    target_host: String,
    target_port: u16,
    inbound_proto: &str,
    prefix_buf: Vec<u8>,
    is_socks: bool,
    is_http_connect: bool,
    client_pid: Option<u32>,
    client_process: Option<String>,
) -> Result<()> {
    let reject = |mut s: TcpStream, http_resp: &'static [u8], socks_rep: u8| async move {
        if is_socks {
            let _ = s
                .write_all(&[0x05, socks_rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        } else {
            let _ = s.write_all(http_resp).await;
        }
        let _ = s.shutdown().await;
    };

    let target_line = {
        let map = lines.read();
        map.get(&lease.line_id).map(|r| {
            (
                Arc::clone(&r.runtime),
                r.spec.clone(),
                r.runtime.tunnel_cancel.read().clone(),
            )
        })
    };
    let Some((target_rt, target_spec, target_cancel)) = target_line else {
        lease.blocked_requests.fetch_add(1, Ordering::Relaxed);
        reject(
            client,
            b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: line-stopped\r\nContent-Length: 0\r\n\r\n",
            0x02,
        )
        .await;
        return Ok(());
    };

    // 1. Check lease budget/cancellation
    if lease.budget_exceeded.load(Ordering::Acquire) || lease.cancel.is_cancelled() {
        lease.blocked_requests.fetch_add(1, Ordering::Relaxed);
        target_rt.record_guard_blocked(
            &target_spec,
            target_host,
            target_port,
            client_pid,
            client_process,
            "AI Agent 租借流量预算已耗尽，通道已硬切断".to_owned(),
        );
        reject(
            client,
            b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: agent-budget-exceeded\r\nContent-Length: 0\r\n\r\n",
            0x02,
        )
        .await;
        return Ok(());
    }

    // 2. Check underlying line Fail-Closed gate
    if target_rt.gate_state() != LineGateState::Active {
        lease.blocked_requests.fetch_add(1, Ordering::Relaxed);
        target_rt.blocked_connections.fetch_add(1, Ordering::Relaxed);
        let reason = target_rt
            .pause_reason
            .read()
            .clone()
            .unwrap_or_else(|| "专线已熔断暂停，AI Agent 通道已阻断".to_owned());
        target_rt.record_blocked_target(
            &target_spec,
            target_host,
            target_port,
            client_pid,
            client_process,
            reason,
        );
        reject(
            client,
            b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: lock-paused\r\nContent-Length: 0\r\n\r\n",
            0x02,
        )
        .await;
        return Ok(());
    }

    // 3. Check Per-Lease Agent allowedDomains sandbox
    if !lease.is_domain_allowed(&target_host) {
        lease.blocked_requests.fetch_add(1, Ordering::Relaxed);
        target_rt.record_guard_blocked(
            &target_spec,
            target_host,
            target_port,
            client_pid,
            client_process,
            "AI Agent 租借域名沙盒拦截：目标不在本次授权白名单内".to_owned(),
        );
        reject(
            client,
            b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: agent-domain-sandbox\r\nContent-Length: 0\r\n\r\n",
            0x02,
        )
        .await;
        return Ok(());
    }

    // 4. Also honor line-level DomainGuard (evaluate into local so RwLockReadGuard drops before `.await`)
    let dg_decision = target_rt
        .domain_guard
        .read()
        .evaluate(&target_spec.id, &target_host);
    if let DomainGuardDecision::Block { reason, .. } = dg_decision {
        lease.blocked_requests.fetch_add(1, Ordering::Relaxed);
        target_rt.blocked_connections.fetch_add(1, Ordering::Relaxed);
        target_rt.record_guard_blocked(
            &target_spec,
            target_host,
            target_port,
            client_pid,
            client_process,
            reason,
        );
        reject(
            client,
            b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: domain-guard\r\nContent-Length: 0\r\n\r\n",
            0x02,
        )
        .await;
        return Ok(());
    }

    let upstream = upstream_lock.read().clone();
    let conn_id = Uuid::new_v4().to_string();
    let started_at = Utc::now();
    let dial_res = tokio::select! {
        biased;
        _ = target_cancel.cancelled() => {
            reject(
                client,
                b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: lock-paused\r\nContent-Length: 0\r\n\r\n",
                0x02,
            ).await;
            return Ok(());
        }
        _ = lease.cancel.cancelled() => {
            reject(
                client,
                b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: agent-lease-closed\r\nContent-Length: 0\r\n\r\n",
                0x02,
            ).await;
            return Ok(());
        }
        res = dial_for_line(&target_spec, &upstream, &target_host, target_port) => res,
    };

    let mut outcome = match dial_res {
        Ok(o) => o,
        Err(err) => {
            let msg = err.to_string();
            target_rt.push_connection(ConnectionRecord {
                id: conn_id,
                line_id: target_spec.id.clone(),
                line_name: target_spec.name.clone(),
                target_host,
                target_port,
                inbound_protocol: inbound_proto.to_owned(),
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
            reject(
                client,
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                0x05,
            )
            .await;
            return Err(err);
        }
    };

    let reply: &[u8] = if is_socks {
        &[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
    } else if is_http_connect {
        b"HTTP/1.1 200 Connection Established\r\n\r\n"
    } else {
        &[]
    };
    if !reply.is_empty() {
        write_before_relay(&mut client, reply, &target_cancel, Some(&lease.cancel)).await?;
    }
    let initial_up = prefix_buf.len() as u64;
    if !prefix_buf.is_empty() {
        write_before_relay(&mut outcome.stream, &prefix_buf, &target_cancel, Some(&lease.cancel)).await?;
        let _ = lease.record_chunk(initial_up);
    }

    relay_and_track_with_options(
        client,
        outcome.stream,
        target_rt,
        target_spec,
        conn_id,
        target_host,
        target_port,
        inbound_proto,
        client_pid,
        client_process,
        outcome.via_upstream,
        started_at,
        target_cancel.child_token(),
        Some(lease.cancel.clone()),
        initial_up,
        Some(lease),
    )
    .await;
    Ok(())
}
