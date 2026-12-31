//! Zero-install in-process OpenSSH 3-Hop Jump Supervisor powered by `russh` (`direct-tcpip`).
//!
//! ZERO-BUG & SECURITY INVARIANTS:
//! - Reuses `src-tauri`'s already-linked `russh` + `zeroize` crates (0 KB installer bloat,
//!   zero subprocesses, zero black console flashes, zero orphan processes on crash).
//! - Reuses `vps_deploy`'s RFC 4253 TOFU SHA-256 host-key pinning (`vps_known_hosts.json`)
//!   BEFORE sending any SSH password or private key.
//! - Keeps each line's internal loopback SOCKS5 bridge on a STABLE ephemeral port across SSH
//!   reconnects so `GatewayManager::sync_lines` never bounces `:18101+`.
//! - Authenticates the internal loopback bridge with a random 32-byte per-session credential so
//!   unrelated local processes cannot hitchhike on the SSH jump tunnel.
//! - Uses a per-line `tokio::sync::Mutex` single-flight reconnect lock so 20 concurrent browser
//!   sockets trigger at most ONE SSH handshake.

use crate::model::{FixedLineConfig, SshAuthMethod, SshJumpConfig};
use crate::vps_deploy::{
    DeploySshHandler, canonicalize_deploy_host, format_host_port, open_ssh_stream_strict,
    random_alnum,
};
use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol, UpstreamConfig};
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use parking_lot::{Mutex, RwLock};
use russh::client;
use russh::keys::{PrivateKeyWithHashAlg, decode_secret_key};
use serde::Serialize;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(16);
const SSH_DIRECT_TCPIP_TIMEOUT: Duration = Duration::from_secs(12);
const INTERNAL_BRIDGE_USER: &str = "anchor_ssh_jump";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshJumpStatus {
    pub line_id: String,
    pub host: String,
    pub port: u16,
    pub connected: bool,
    pub bridge_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshJumpTestResult {
    pub ok: bool,
    pub host: String,
    pub port: u16,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_upstream: Option<String>,
    pub message: String,
}

struct RunningSshBridge {
    cfg: SshJumpConfig,
    bridge_port: u16,
    bridge_secret: String,
    connected: Arc<AtomicBool>,
    via_upstream: Arc<RwLock<Option<String>>>,
    last_error: Arc<RwLock<Option<String>>>,
    connected_at: Arc<RwLock<Option<DateTime<Utc>>>>,
    session: Arc<tokio::sync::RwLock<Option<Arc<client::Handle<DeploySshHandler>>>>>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl RunningSshBridge {
    fn listening(&self) -> bool {
        !self.cancel.is_cancelled() && !self.task.is_finished()
    }

    fn stop(&self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

pub struct SshJumpSupervisor {
    sync_lock: tokio::sync::Mutex<()>,
    upstream: Arc<RwLock<UpstreamConfig>>,
    bridges: RwLock<HashMap<String, RunningSshBridge>>,
}

impl Default for SshJumpSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl SshJumpSupervisor {
    pub fn new() -> Self {
        Self {
            sync_lock: tokio::sync::Mutex::new(()),
            upstream: Arc::new(RwLock::new(UpstreamConfig::default())),
            bridges: RwLock::new(HashMap::new()),
        }
    }

    pub fn set_upstream(&self, upstream: UpstreamConfig) {
        *self.upstream.write() = upstream;
    }

    /// Reconciles active SSH jump bridges against `lines`. Unchanged SSH configs keep their
    /// existing loopback bridge port and live SSH session untouched.
    pub async fn sync_lines(&self, lines: &[FixedLineConfig]) -> Result<()> {
        let _sync_guard = self.sync_lock.lock().await;
        let mut desired: HashMap<String, SshJumpConfig> = HashMap::new();
        for l in lines {
            if l.enabled
                && !l.standby
                && l.local_port > 0
                && l.chain_mode == ChainMode::JumpChain
                && let Some(ssh) = l.ssh_jump.as_ref()
                && !ssh.host.trim().is_empty()
            {
                desired.insert(l.id.clone(), ssh.clone());
            }
        }

        let mut to_stop = Vec::new();
        let mut to_start = Vec::new();
        {
            let mut guard = self.bridges.write();
            let existing_ids: Vec<String> = guard.keys().cloned().collect();
            for id in existing_ids {
                match desired.get(&id) {
                    Some(next) if guard.get(&id).is_some_and(|b| b.cfg == *next && b.listening()) => {}
                    _ => {
                        if let Some(old) = guard.remove(&id) {
                            // Stop every detached listener and its workers before any await.
                            // A cancelled sync cannot recover them from the map.
                            old.stop();
                            to_stop.push(old);
                        }
                    }
                }
            }
            for (id, cfg) in desired {
                if !guard.contains_key(&id) {
                    to_start.push((id, cfg));
                }
            }
        }

        for old in to_stop {
            let _ = timeout(Duration::from_millis(500), old.task).await;
            if let Some(handle) = old.session.write().await.take() {
                let _ = handle
                    .disconnect(russh::Disconnect::ByApplication, "config changed", "en")
                    .await;
            }
        }

        for (line_id, cfg) in to_start {
            self.start_bridge(line_id, cfg).await?;
        }
        Ok(())
    }

    async fn start_bridge(&self, line_id: String, cfg: SshJumpConfig) -> Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("无法为 OpenSSH 三跳绑定本地回环桥接端口")?;
        let bridge_port = listener.local_addr()?.port();
        let bridge_secret = random_alnum(32);

        let connected = Arc::new(AtomicBool::new(false));
        let via_upstream = Arc::new(RwLock::new(None));
        let last_error = Arc::new(RwLock::new(None));
        let connected_at = Arc::new(RwLock::new(None));
        let session: Arc<tokio::sync::RwLock<Option<Arc<client::Handle<DeploySshHandler>>>>> =
            Arc::new(tokio::sync::RwLock::new(None));
        let connect_lock = Arc::new(tokio::sync::Mutex::new(()));
        let cancel = CancellationToken::new();

        let ctx = Arc::new(BridgeWorkerCtx {
            cfg: cfg.clone(),
            upstream: Arc::clone(&self.upstream),
            bridge_secret: bridge_secret.clone(),
            connected: Arc::clone(&connected),
            via_upstream: Arc::clone(&via_upstream),
            last_error: Arc::clone(&last_error),
            connected_at: Arc::clone(&connected_at),
            session: Arc::clone(&session),
            connect_lock,
        });

        let task_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = task_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (socket, peer) = match accepted {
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
                                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                    }
                                }
                                continue;
                            }
                        };
                        if !peer.ip().is_loopback() {
                            continue;
                        }
                        let worker_ctx = Arc::clone(&ctx);
                        let conn_cancel = task_cancel.child_token();
                        tokio::spawn(async move {
                            let _ = handle_bridge_socks5(socket, worker_ctx, conn_cancel).await;
                        });
                    }
                }
            }
        });

        self.bridges.write().insert(
            line_id,
            RunningSshBridge {
                cfg,
                bridge_port,
                bridge_secret,
                connected,
                via_upstream,
                last_error,
                connected_at,
                session,
                cancel,
                task,
            },
        );
        Ok(())
    }

    /// Spins up a short-lived single-line loopback SSH jump bridge for isolated verification
    /// of Standby Pool or disabled SSH-jump lines (shut down automatically on `Drop`).
    pub async fn start_ephemeral_single_bridge(
        cfg: SshJumpConfig,
        upstream: UpstreamConfig,
    ) -> Result<(Self, ProxyEndpoint)> {
        let sup = Self::new();
        sup.set_upstream(upstream);
        sup.start_bridge("__ephemeral__".to_owned(), cfg).await?;
        let ep = sup
            .resolve_jump_endpoint("__ephemeral__")
            .ok_or_else(|| anyhow!("临时 SSH 跳板桥接端口初始化失败"))?;
        Ok((sup, ep))
    }

    /// Returns the internal loopback SOCKS5 endpoint for an SSH-jump line so `GatewayManager`
    /// can dial it transparently as `LineSpec.jump` without bouncing `:18101+`.
    pub fn resolve_jump_endpoint(&self, line_id: &str) -> Option<ProxyEndpoint> {
        self.resolve_endpoint(line_id, None)
    }

    pub(crate) fn resolve_matching_jump_endpoint(
        &self,
        line_id: &str,
        expected: &SshJumpConfig,
    ) -> Option<ProxyEndpoint> {
        self.resolve_endpoint(line_id, Some(expected))
    }

    fn resolve_endpoint(
        &self,
        line_id: &str,
        expected: Option<&SshJumpConfig>,
    ) -> Option<ProxyEndpoint> {
        // Check and copy under the same lock so a rebind cannot swap in another bridge.
        let guard = self.bridges.read();
        let b = guard.get(line_id)?;
        if expected.is_some_and(|cfg| cfg != &b.cfg) || !b.listening() {
            return None;
        }
        Some(ProxyEndpoint {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_owned(),
            port: b.bridge_port,
            username: Some(INTERNAL_BRIDGE_USER.to_owned()),
            password: Some(b.bridge_secret.clone()),
        })
    }

    pub fn statuses(&self) -> Vec<SshJumpStatus> {
        self.bridges
            .read()
            .iter()
            .map(|(line_id, b)| {
                let mut is_conn = b.connected.load(Ordering::Relaxed);
                if is_conn
                    && let Ok(sess_guard) = b.session.try_read()
                    && sess_guard.as_ref().is_none_or(|h| h.is_closed())
                {
                    b.connected.store(false, Ordering::Relaxed);
                    is_conn = false;
                }
                SshJumpStatus {
                    line_id: line_id.clone(),
                    host: b.cfg.host.clone(),
                    port: b.cfg.port,
                    connected: is_conn,
                    bridge_port: b.bridge_port,
                    via_upstream: b.via_upstream.read().clone(),
                    last_error: b.last_error.read().clone(),
                    connected_at: *b.connected_at.read(),
                }
            })
            .collect()
    }

    pub fn shutdown_all(&self) {
        let mut guard = self.bridges.write();
        for (_, old) in guard.drain() {
            old.stop();
            if let Ok(sess_guard) = old.session.try_write()
                && let Some(handle) = sess_guard.clone()
            {
                tokio::spawn(async move {
                    let _ = handle
                        .disconnect(russh::Disconnect::ByApplication, "bridge shutdown", "en")
                        .await;
                });
            }
        }
    }
}

impl Drop for SshJumpSupervisor {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

struct BridgeWorkerCtx {
    cfg: SshJumpConfig,
    upstream: Arc<RwLock<UpstreamConfig>>,
    bridge_secret: String,
    connected: Arc<AtomicBool>,
    via_upstream: Arc<RwLock<Option<String>>>,
    last_error: Arc<RwLock<Option<String>>>,
    connected_at: Arc<RwLock<Option<DateTime<Utc>>>>,
    session: Arc<tokio::sync::RwLock<Option<Arc<client::Handle<DeploySshHandler>>>>>,
    connect_lock: Arc<tokio::sync::Mutex<()>>,
}

fn load_ssh_secret_material(cfg: &SshJumpConfig) -> Result<(Zeroizing<String>, Option<Zeroizing<String>>)> {
    let passphrase = cfg
        .key_passphrase
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));

    if cfg.auth_method == SshAuthMethod::PrivateKey
        && let Some(path) = cfg.key_path.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("读取 SSH 私钥文件失败: {path}"))?;
        if content.trim().is_empty() {
            bail!("SSH 私钥文件内容为空");
        }
        return Ok((Zeroizing::new(content), passphrase));
    }

    let secret = cfg
        .secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("请填写 SSH 登录密码或私钥"))?;
    Ok((Zeroizing::new(secret.to_owned()), passphrase))
}

fn collect_upstream_fallbacks(cfg: &SshJumpConfig, up: &UpstreamConfig) -> Vec<ProxyEndpoint> {
    if !cfg.via_local_proxy {
        return Vec::new();
    }
    [up.primary.clone(), up.backup.clone()]
        .into_iter()
        .flatten()
        .collect()
}

async fn establish_ssh_session(
    cfg: &SshJumpConfig,
    upstreams: &[ProxyEndpoint],
) -> Result<(client::Handle<DeploySshHandler>, Option<String>)> {
    let host = canonicalize_deploy_host(&cfg.host)?;
    let port = if cfg.port == 0 { 22 } else { cfg.port };
    let username = cfg.username.trim();
    if username.is_empty() || username.len() > 64 {
        bail!("SSH 用户名无效");
    }
    let (secret, passphrase) = load_ssh_secret_material(cfg)?;
    let (stream, via_label) =
        open_ssh_stream_strict(&host, port, upstreams, cfg.via_local_proxy).await?;

    let ssh_config = Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        ..Default::default()
    });
    let rejection = Arc::new(Mutex::new(None));
    let handler = DeploySshHandler {
        host_key_id: format_host_port(&host, port),
        expected_fingerprint: cfg.expected_host_fingerprint.clone(),
        rejection: Arc::clone(&rejection),
    };

    let mut session = match timeout(
        SSH_CONNECT_TIMEOUT,
        client::connect_stream(ssh_config, stream, handler),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            if let Some(rej) = rejection.lock().take() {
                return Err(rej.to_error());
            }
            return Err(err).context("SSH 跳板协议握手失败");
        }
        Err(_) => bail!("SSH 跳板协议握手超时"),
    };

    let auth_result = match cfg.auth_method {
        SshAuthMethod::Password => timeout(
            SSH_CONNECT_TIMEOUT,
            session.authenticate_password(username, secret.as_str()),
        )
        .await
        .map_err(|_| anyhow!("SSH 密码认证超时"))?
        .context("SSH 密码认证失败")?,
        SshAuthMethod::PrivateKey => {
            let key = decode_secret_key(
                secret.as_str(),
                passphrase.as_deref().map(String::as_str),
            )
            .context("解析 OpenSSH 私钥失败（请确认 PEM 格式与口令）")?;
            let hash_alg = timeout(SSH_CONNECT_TIMEOUT, session.best_supported_rsa_hash())
                .await
                .map_err(|_| anyhow!("协商 RSA 签名算法超时"))?
                .context("协商 RSA 签名算法失败")?
                .flatten();
            timeout(
                SSH_CONNECT_TIMEOUT,
                session.authenticate_publickey(
                    username,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                ),
            )
            .await
            .map_err(|_| anyhow!("SSH 公钥认证超时"))?
            .context("SSH 公钥认证失败")?
        }
    };
    drop(secret);
    drop(passphrase);

    if !auth_result.success() {
        bail!("SSH 登录认证被跳板服务器拒绝（请核对用户名、密码或私钥）");
    }

    Ok((session, via_label))
}

async fn get_or_connect_session(
    ctx: &BridgeWorkerCtx,
) -> Result<Arc<client::Handle<DeploySshHandler>>> {
    if let Some(existing) = ctx.session.read().await.as_ref()
        && !existing.is_closed()
    {
        return Ok(Arc::clone(existing));
    }

    // Single-flight reconnect lock: prevents thundering herd when many sockets open at once.
    let _guard = ctx.connect_lock.lock().await;
    if let Some(existing) = ctx.session.read().await.as_ref()
        && !existing.is_closed()
    {
        return Ok(Arc::clone(existing));
    }

    let upstreams = {
        let up = ctx.upstream.read();
        collect_upstream_fallbacks(&ctx.cfg, &up)
    };
    match establish_ssh_session(&ctx.cfg, &upstreams).await {
        Ok((handle, via_label)) => {
            let arc = Arc::new(handle);
            *ctx.session.write().await = Some(Arc::clone(&arc));
            ctx.connected.store(true, Ordering::Relaxed);
            *ctx.via_upstream.write() = via_label;
            *ctx.last_error.write() = None;
            *ctx.connected_at.write() = Some(Utc::now());
            Ok(arc)
        }
        Err(err) => {
            ctx.connected.store(false, Ordering::Relaxed);
            *ctx.last_error.write() = Some(err.to_string());
            Err(err)
        }
    }
}

async fn handle_bridge_socks5(
    mut client: TcpStream,
    ctx: Arc<BridgeWorkerCtx>,
    cancel: CancellationToken,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    // 1–2. Bound internal bridge SOCKS5 auth + CONNECT parsing by timeout AND cancel token
    //      so stalled local sockets never leak `BridgeWorkerCtx` or SSH handles on shutdown.
    let (dest_host, dest_port) = tokio::select! {
        _ = cancel.cancelled() => bail!("SSH 跳板桥接已停止"),
        res = timeout(Duration::from_secs(10), async {
            let mut head = [0u8; 2];
            client.read_exact(&mut head).await?;
            if head[0] != 0x05 {
                bail!("invalid internal bridge socks version");
            }
            let mut methods = vec![0u8; head[1] as usize];
            client.read_exact(&mut methods).await?;
            if !methods.contains(&0x02) {
                let _ = client.write_all(&[0x05, 0xFF]).await;
                bail!("internal bridge requires auth");
            }
            client.write_all(&[0x05, 0x02]).await?;

            let mut ver_ulen = [0u8; 2];
            client.read_exact(&mut ver_ulen).await?;
            if ver_ulen[0] != 0x01 {
                let _ = client.write_all(&[0x01, 0x01]).await;
                bail!("invalid auth sub-version");
            }
            let mut ubuf = vec![0u8; ver_ulen[1] as usize];
            client.read_exact(&mut ubuf).await?;
            let mut plen = [0u8; 1];
            client.read_exact(&mut plen).await?;
            let mut pbuf = vec![0u8; plen[0] as usize];
            client.read_exact(&mut pbuf).await?;

            let user = String::from_utf8_lossy(&ubuf);
            let pass = String::from_utf8_lossy(&pbuf);
            if user != INTERNAL_BRIDGE_USER || pass != ctx.bridge_secret {
                let _ = client.write_all(&[0x01, 0x01]).await;
                bail!("internal bridge auth rejected");
            }
            client.write_all(&[0x01, 0x00]).await?;

            let mut req = [0u8; 4];
            client.read_exact(&mut req).await?;
            if req[0] != 0x05 || req[1] != 0x01 {
                let _ = client
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                bail!("unsupported bridge command");
            }
            let dest_host = match req[3] {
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
                other => bail!("unsupported atyp {other}"),
            };
            let mut port_buf = [0u8; 2];
            client.read_exact(&mut port_buf).await?;
            Ok::<(String, u16), anyhow::Error>((dest_host, u16::from_be_bytes(port_buf)))
        }) => res.map_err(|_| anyhow!("internal bridge SOCKS5 handshake timed out"))??,
    };

    // 3. Open multiplexed `direct-tcpip` channel over persistent SSH handle (retry once if handle went stale).
    let channel = tokio::select! {
        _ = cancel.cancelled() => {
            bail!("SSH 跳板桥接已停止");
        }
        res = open_direct_tcpip_with_retry(&ctx, &dest_host, dest_port) => match res {
            Ok(ch) => ch,
            Err(err) => {
                *ctx.last_error.write() = Some(err.to_string());
                let _ = client
                    .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(err);
            }
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    let ssh_stream = channel.into_stream();
    anchor_gateway::protocol::relay_streams_bounded(client, ssh_stream, cancel).await;
    Ok(())
}

async fn open_direct_tcpip_with_retry(
    ctx: &BridgeWorkerCtx,
    dest_host: &str,
    dest_port: u16,
) -> Result<russh::Channel<client::Msg>> {
    for attempt in 0..2 {
        let handle = get_or_connect_session(ctx).await?;
        match timeout(
            SSH_DIRECT_TCPIP_TIMEOUT,
            handle.channel_open_direct_tcpip(dest_host, u32::from(dest_port), "127.0.0.1", 0),
        )
        .await
        {
            Ok(Ok(ch)) => return Ok(ch),
            Ok(Err(err)) => {
                // Keep healthy SSH session alive when remote sshd cleanly refuses a single target port.
                if !handle.is_closed()
                    && matches!(
                        err,
                        russh::Error::ChannelOpenFailure(
                            russh::ChannelOpenFailure::ConnectFailed
                                | russh::ChannelOpenFailure::UnknownChannelType
                        )
                    )
                {
                    return Err(anyhow!("SSH direct-tcpip 转发失败 ({dest_host}:{dest_port}): {err}"));
                }
                if attempt == 0 {
                    // Drop ONLY if the session slot still points to this exact stale handle (prevents ABA clobber).
                    let evicted = {
                        let mut guard = ctx.session.write().await;
                        if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &handle)) {
                            ctx.connected.store(false, Ordering::Relaxed);
                            guard.take()
                        } else {
                            None
                        }
                    };
                    if let Some(old) = evicted {
                        tokio::spawn(async move {
                            let _ = old
                                .disconnect(russh::Disconnect::ByApplication, "stale handle", "en")
                                .await;
                        });
                    }
                    continue;
                }
                return Err(anyhow!("SSH direct-tcpip 转发失败 ({dest_host}:{dest_port}): {err}"));
            }
            Err(_) => {
                if attempt == 0 {
                    let evicted = {
                        let mut guard = ctx.session.write().await;
                        if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &handle)) {
                            ctx.connected.store(false, Ordering::Relaxed);
                            guard.take()
                        } else {
                            None
                        }
                    };
                    if let Some(old) = evicted {
                        tokio::spawn(async move {
                            let _ = old
                                .disconnect(russh::Disconnect::ByApplication, "channel open timeout", "en")
                                .await;
                        });
                    }
                    continue;
                }
                bail!("SSH direct-tcpip 打开通道超时 ({dest_host}:{dest_port})");
            }
        }
    }
    bail!("SSH 跳板隧道不可用")
}

/// Interactive verification command: performs RFC 4253 TOFU host-key verification and SSH auth,
/// returning `SSH_HOST_KEY_VERIFY_REQUIRED|...` on first connect so UI displays the fingerprint card.
pub async fn test_ssh_jump(
    cfg: SshJumpConfig,
    upstream: &UpstreamConfig,
) -> Result<SshJumpTestResult> {
    let started = Instant::now();
    let upstreams = collect_upstream_fallbacks(&cfg, upstream);
    let host = canonicalize_deploy_host(&cfg.host)?;
    let port = if cfg.port == 0 { 22 } else { cfg.port };
    let (session, via_upstream) = establish_ssh_session(&cfg, &upstreams).await?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "verify complete", "en")
        .await;
    Ok(SshJumpTestResult {
        ok: true,
        host,
        port,
        latency_ms,
        via_upstream,
        message: format!("OpenSSH 跳板连接与密钥校验通过 ({latency_ms}ms)，无需在 VPS 安装任何软件"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProtectionMode;

    fn sample_ssh_line(id: &str, host: &str) -> FixedLineConfig {
        FixedLineConfig {
            id: id.to_owned(),
            name: "SSH Jump Line".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18105,
            enabled: true,
            chain_mode: ChainMode::JumpChain,
            jump: None,
            ssh_jump: Some(SshJumpConfig {
                host: host.to_owned(),
                port: 22,
                username: "root".to_owned(),
                auth_method: SshAuthMethod::Password,
                secret: Some("demo-pass".to_owned()),
                key_path: None,
                key_passphrase: None,
                via_local_proxy: false,
                expected_host_fingerprint: None,
            }),
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.20".to_owned(),
                port: 1080,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: None,
            locked_country_code: None,
            provider_name: None,
            expires_at: None,
            monthly_cost_usd: None,
            daily_traffic_limit_mb: None,
            pause_on_traffic_limit: true,
            billing_cycle_limit_gb: None,
            billing_cycle_reset_day: None,
            pause_on_cycle_limit: true,
            tags: Vec::new(),
            standby: false,
            domain_guard: anchor_gateway::LineDomainGuard::default(),
            sticky_session: None,
            auto_failover_standby: false,
            failover_consecutive_threshold: 3,
            created_at: None,
            note: String::new(),
        }
    }

    #[tokio::test]
    async fn matching_endpoint_rejects_a_previous_configuration_for_the_same_line() {
        let sup = SshJumpSupervisor::new();
        let mut line = sample_ssh_line("bridge", "127.0.0.1");
        let original = line.ssh_jump.clone().unwrap();
        sup.sync_lines(std::slice::from_ref(&line)).await.unwrap();
        let mut next = original.clone();
        next.secret = Some("synthetic-new".into());
        assert!(sup.resolve_matching_jump_endpoint(&line.id, &original).is_some());
        assert!(sup.resolve_matching_jump_endpoint(&line.id, &next).is_none());
        line.ssh_jump = Some(next.clone());
        sup.sync_lines(std::slice::from_ref(&line)).await.unwrap();
        assert!(sup.resolve_matching_jump_endpoint(&line.id, &original).is_none());
        assert!(sup.resolve_matching_jump_endpoint(&line.id, &next).is_some());
        sup.bridges.read().get(&line.id).unwrap().stop();
        assert!(sup.resolve_matching_jump_endpoint(&line.id, &next).is_none());
        sup.sync_lines(std::slice::from_ref(&line)).await.unwrap();
        assert!(sup.resolve_matching_jump_endpoint(&line.id, &next).is_some());
    }

    #[tokio::test]
    async fn cancelling_sync_revokes_all_removed_bridges_before_waiting() {
        let sup = SshJumpSupervisor::new();
        let lines = [
            sample_ssh_line("first", "127.0.0.1"),
            sample_ssh_line("second", "127.0.0.1"),
        ];
        sup.sync_lines(&lines).await.unwrap();
        let workers: Vec<_> = sup
            .bridges
            .read()
            .values()
            .map(|bridge| bridge.cancel.child_token())
            .collect();
        assert_eq!(workers.len(), 2);
        tokio::select! {
            biased;
            res = sup.sync_lines(&[]) => res.unwrap(),
            _ = std::future::ready(()) => {}
        }
        assert!(sup.statuses().is_empty());
        assert!(workers.iter().all(CancellationToken::is_cancelled));
    }

    #[tokio::test]
    async fn supervisor_keeps_bridge_port_stable_and_enforces_random_bridge_auth() {
        let sup = SshJumpSupervisor::new();
        let line = sample_ssh_line("ssh-1", "198.51.100.10");
        sup.sync_lines(std::slice::from_ref(&line)).await.unwrap();

        let ep1 = sup
            .resolve_jump_endpoint("ssh-1")
            .expect("bridge endpoint must be allocated");
        assert_eq!(ep1.host, "127.0.0.1");
        assert!(ep1.port > 0);
        assert_eq!(ep1.password.as_deref().map(str::len), Some(32));

        // Re-sync with identical SSH config -> MUST preserve the exact same bridge port!
        sup.sync_lines(std::slice::from_ref(&line)).await.unwrap();
        let ep2 = sup.resolve_jump_endpoint("ssh-1").unwrap();
        assert_eq!(ep1.port, ep2.port);
        assert_eq!(ep1.password, ep2.password);

        // Unauthorized local client trying to connect with wrong password MUST be rejected
        let mut rogue = TcpStream::connect(("127.0.0.1", ep1.port)).await.unwrap();
        rogue.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut mresp = [0u8; 2];
        rogue.read_exact(&mut mresp).await.unwrap();
        assert_eq!(mresp, [0x05, 0x02]);
        let mut bad_auth = vec![0x01, 4];
        bad_auth.extend_from_slice(b"evil");
        bad_auth.push(4);
        bad_auth.extend_from_slice(b"nope");
        rogue.write_all(&bad_auth).await.unwrap();
        let mut aresp = [0u8; 2];
        rogue.read_exact(&mut aresp).await.unwrap();
        assert_eq!(aresp, [0x01, 0x01], "rogue local client must be rejected");

        sup.shutdown_all();
    }
}
