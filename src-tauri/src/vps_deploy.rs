//! Clean-room 1-Click SSH Jump-VPS Deployer for standard RFC 1928 SOCKS5 (go-gost/gost v3.0.0).
//!
//! COMPLIANCE & SECURITY INVARIANTS:
//! - Strictly deploys a standard RFC 1928 authenticated SOCKS5 proxy for 3-Hop static residential IP
//!   whitelisting ONLY — zero circumvention protocols, zero TUN, zero traffic obfuscation.
//! - Verifies SSH Server Host Key (RFC 4253 TOFU SHA-256 pinned in `vps_known_hosts.json`) BEFORE
//!   transmitting any SSH password or private key.
//! - Wraps SSH passwords and private keys in `Zeroizing<String>` and drops them immediately after auth.

use crate::storage;
use anchor_gateway::{ProxyEndpoint, ProxyProtocol};
use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use parking_lot::Mutex;
use rand::Rng;
use rand::rngs::OsRng;
use russh::ChannelMsg;
use russh::client;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

const GOST_VERSION: &str = "3.0.0";
const TOTAL_STAGES: u8 = 5;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(14);
const CMD_TIMEOUT: Duration = Duration::from_secs(90);
const KNOWN_HOSTS_FILENAME: &str = "vps_known_hosts.json";
pub const VPS_DEPLOY_LOG_EVENT: &str = "anchorip://vps-deploy-log";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VpsAuthMethod {
    #[default]
    Password,
    PrivateKey,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpsDeployRequest {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    #[serde(default = "default_ssh_user")]
    pub username: String,
    #[serde(default)]
    pub auth_method: VpsAuthMethod,
    pub secret: String,
    #[serde(default)]
    pub key_passphrase: Option<String>,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
    #[serde(default = "default_true")]
    pub via_local_proxy: bool,
    #[serde(default)]
    pub expected_host_fingerprint: Option<String>,
}

impl fmt::Debug for VpsDeployRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VpsDeployRequest")
            .field("host", &self.host)
            .field("ssh_port", &self.ssh_port)
            .field("username", &self.username)
            .field("auth_method", &self.auth_method)
            .field("secret", &"<redacted>")
            .field(
                "key_passphrase",
                &self.key_passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("socks_port", &self.socks_port)
            .field("via_local_proxy", &self.via_local_proxy)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpsDeployLogEvent {
    pub stage: u8,
    pub total_stages: u8,
    pub status: String,
    pub line: String,
    pub finished: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpsDeployResult {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub protocol: ProxyProtocol,
}

impl fmt::Debug for VpsDeployResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VpsDeployResult")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("protocol", &self.protocol)
            .finish()
    }
}

const fn default_ssh_port() -> u16 {
    22
}

fn default_ssh_user() -> String {
    "root".to_owned()
}

const fn default_socks_port() -> u16 {
    20880
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KnownHostEntry {
    algorithm: String,
    fingerprint: String,
    pinned_at: String,
}

#[derive(Debug, Clone)]
pub(crate) enum HostKeyRejection {
    FirstConnect {
        host_key_id: String,
        algorithm: String,
        fingerprint: String,
    },
    Mismatch {
        host_key_id: String,
        algorithm: String,
        expected: String,
        presented: String,
    },
}

impl HostKeyRejection {
    pub(crate) fn to_error(&self) -> anyhow::Error {
        match self {
            Self::FirstConnect {
                host_key_id,
                algorithm,
                fingerprint,
            } => anyhow!(
                "SSH_HOST_KEY_VERIFY_REQUIRED|host={host_key_id}|alg={algorithm}|fingerprint={fingerprint}|首次连接该跳板 VPS，请核对服务器 SSH 公钥指纹（{algorithm} {fingerprint}）确认无误后再继续（尚未发送任何密码或私钥）。"
            ),
            Self::Mismatch {
                host_key_id,
                algorithm,
                expected,
                presented,
            } => anyhow!(
                "SSH_HOST_KEY_MISMATCH|host={host_key_id}|alg={algorithm}|expected={expected}|fingerprint={presented}|安全警告：服务器 {host_key_id} 的 SSH 主机密钥与历史记录不一致（原指纹 {expected}，当前 {presented}），可能重装了系统或存在中间人风险，已中止发送凭据！"
            ),
        }
    }
}

fn known_hosts_mutex() -> &'static Mutex<()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn load_known_hosts() -> BTreeMap<String, KnownHostEntry> {
    let Ok(dir) = storage::data_dir() else {
        return BTreeMap::new();
    };
    std::fs::read_to_string(dir.join(KNOWN_HOSTS_FILENAME))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_known_hosts(hosts: &BTreeMap<String, KnownHostEntry>) -> Result<()> {
    let path = storage::data_dir()?.join(KNOWN_HOSTS_FILENAME);
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(hosts)?;
    std::fs::write(&tmp, json)?;
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

pub(crate) fn verify_or_pin_host_key(
    host_key_id: &str,
    algorithm: &str,
    presented_fingerprint: &str,
    expected_fingerprint: Option<&str>,
    hosts: &mut BTreeMap<String, KnownHostEntry>,
) -> std::result::Result<bool, HostKeyRejection> {
    let normalized_expected = expected_fingerprint
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(pinned) = hosts.get(host_key_id) {
        if pinned.fingerprint == presented_fingerprint {
            return Ok(false);
        }
        if normalized_expected == Some(presented_fingerprint) {
            hosts.insert(
                host_key_id.to_owned(),
                KnownHostEntry {
                    algorithm: algorithm.to_owned(),
                    fingerprint: presented_fingerprint.to_owned(),
                    pinned_at: Utc::now().to_rfc3339(),
                },
            );
            return Ok(true);
        }
        return Err(HostKeyRejection::Mismatch {
            host_key_id: host_key_id.to_owned(),
            algorithm: algorithm.to_owned(),
            expected: pinned.fingerprint.clone(),
            presented: presented_fingerprint.to_owned(),
        });
    }

    if let Some(expected) = normalized_expected {
        if expected == presented_fingerprint {
            hosts.insert(
                host_key_id.to_owned(),
                KnownHostEntry {
                    algorithm: algorithm.to_owned(),
                    fingerprint: presented_fingerprint.to_owned(),
                    pinned_at: Utc::now().to_rfc3339(),
                },
            );
            return Ok(true);
        }
        return Err(HostKeyRejection::Mismatch {
            host_key_id: host_key_id.to_owned(),
            algorithm: algorithm.to_owned(),
            expected: expected.to_owned(),
            presented: presented_fingerprint.to_owned(),
        });
    }

    Err(HostKeyRejection::FirstConnect {
        host_key_id: host_key_id.to_owned(),
        algorithm: algorithm.to_owned(),
        fingerprint: presented_fingerprint.to_owned(),
    })
}

pub(crate) struct DeploySshHandler {
    pub(crate) host_key_id: String,
    pub(crate) expected_fingerprint: Option<String>,
    pub(crate) rejection: Arc<Mutex<Option<HostKeyRejection>>>,
}

impl client::Handler for DeploySshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pk = server_public_key.public_key();
        let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
        let algorithm = pk.algorithm().to_string();
        let _guard = known_hosts_mutex().lock();
        let mut hosts = load_known_hosts();
        match verify_or_pin_host_key(
            &self.host_key_id,
            &algorithm,
            &fingerprint,
            self.expected_fingerprint.as_deref(),
            &mut hosts,
        ) {
            Ok(updated) => {
                if updated && let Err(err) = save_known_hosts(&hosts) {
                    *self.rejection.lock() = Some(HostKeyRejection::Mismatch {
                        host_key_id: self.host_key_id.clone(),
                        algorithm,
                        expected: format!("persist-failed: {err}"),
                        presented: fingerprint,
                    });
                    return Ok(false);
                }
                Ok(true)
            }
            Err(rejection) => {
                *self.rejection.lock() = Some(rejection);
                Ok(false)
            }
        }
    }
}

fn emit_log(
    app: Option<&AppHandle>,
    stage: u8,
    status: impl Into<String>,
    line: impl Into<String>,
    finished: bool,
    error: Option<String>,
) {
    if let Some(handle) = app {
        let _ = handle.emit(
            VPS_DEPLOY_LOG_EVENT,
            &VpsDeployLogEvent {
                stage,
                total_stages: TOTAL_STAGES,
                status: status.into(),
                line: line.into(),
                finished,
                error,
            },
        );
    }
}

pub(crate) fn canonicalize_deploy_host(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        bail!("请输入合法的跳板 VPS 公网 IP 地址或域名");
    }
    let unbracketed = if trimmed.starts_with('[') && trimmed.ends_with(']') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        let non_public = match ip {
            std::net::IpAddr::V4(v4) => {
                let oct = v4.octets();
                let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
                v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || is_cgnat
            }
            std::net::IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                let is_ula = (seg0 & 0xfe00) == 0xfc00;
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || v6.is_unicast_link_local()
                    || is_ula
                    || v6.to_ipv4_mapped().is_some_and(|v4| {
                        v4.is_loopback()
                            || v4.is_unspecified()
                            || v4.is_private()
                            || v4.is_link_local()
                    })
            }
        };
        if non_public {
            bail!("跳板 VPS 地址须为公网 IP（不支持本机回环、0.0.0.0 或局域网内网地址）");
        }
        return Ok(ip.to_string());
    }

    if unbracketed.contains(':') {
        bail!("主机地址请勿包含端口号（SSH 端口请填在右侧独立端口框）");
    }
    let host_low = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if host_low.is_empty()
        || anchor_gateway::domain_guard::is_loopback_host(&host_low)
        || host_low.ends_with(".local")
        || host_low.ends_with(".internal")
    {
        bail!("跳板 VPS 地址不能是本机回环或局域网主机名");
    }
    let labels: Vec<&str> = host_low.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|l| {
            l.is_empty()
                || l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
                || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || labels
            .last()
            .is_none_or(|tld| tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()))
    {
        bail!("请输入合法的跳板 VPS 公网 IP 地址或完整域名");
    }
    Ok(host_low)
}

pub(crate) fn validate_deploy_params(
    host: &str,
    ssh_port: u16,
    socks_port: u16,
    username: &str,
    has_secret: bool,
) -> Result<()> {
    let _ = canonicalize_deploy_host(host)?;
    if ssh_port == 0 {
        bail!("SSH 端口须在 1–65535 之间");
    }
    if socks_port < 1024 {
        bail!("目标跳板 SOCKS5 端口须 >= 1024（避免特权端口冲突）");
    }
    if socks_port == ssh_port {
        bail!("目标跳板 SOCKS5 端口不能与 SSH 端口相同");
    }
    let clean_user = username.trim();
    if clean_user.is_empty()
        || clean_user.len() > 64
        || !clean_user
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !clean_user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        bail!("请输入合法的 Linux SSH 用户名（仅允许字母、数字、_、-、.，如 root / ubuntu）");
    }
    if !has_secret {
        bail!("请填写 SSH 登录密码或粘贴 OpenSSH 私钥");
    }
    Ok(())
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

pub(crate) async fn open_ssh_stream(
    host: &str,
    ssh_port: u16,
    upstream_fallbacks: &[ProxyEndpoint],
) -> Result<(TcpStream, Option<String>)> {
    open_ssh_stream_with_fallback(host, ssh_port, upstream_fallbacks, true).await
}

pub(crate) async fn open_ssh_stream_strict(
    host: &str,
    ssh_port: u16,
    upstream_fallbacks: &[ProxyEndpoint],
    require_upstream: bool,
) -> Result<(TcpStream, Option<String>)> {
    open_ssh_stream_with_fallback(host, ssh_port, upstream_fallbacks, !require_upstream).await
}

async fn open_ssh_stream_with_fallback(
    host: &str,
    ssh_port: u16,
    upstream_fallbacks: &[ProxyEndpoint],
    allow_direct_fallback: bool,
) -> Result<(TcpStream, Option<String>)> {
    let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if !upstream_fallbacks.is_empty() {
        let mut last_err = None;
        for up in upstream_fallbacks {
            match timeout(
                UPSTREAM_CONNECT_TIMEOUT,
                anchor_gateway::dial::dial_hops(std::slice::from_ref(up), clean_host, ssh_port),
            )
            .await
            {
                Ok(Ok(stream)) => return Ok((stream, Some(up.redacted_label()))),
                Ok(Err(err)) => last_err = Some(err),
                Err(_) => {
                    last_err = Some(anyhow!("经由 {} 连接 SSH 超时", up.redacted_label()));
                }
            }
        }
        if !allow_direct_fallback {
            return Err(last_err.unwrap_or_else(|| {
                anyhow!("经由本机上游连接跳板 SSH 失败（已按 via_local_proxy 策略禁止直连降级）")
            }));
        }
        // Fallback to direct TCP if local upstream rejected port 22 (common on HTTP-only proxies restricting CONNECT ports)
        let addr = format_host_port(clean_host, ssh_port);
        if let Ok(Ok(stream)) = timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr)).await {
            return Ok((stream, None));
        }
        return Err(last_err.unwrap_or_else(|| anyhow!("无法连接 VPS SSH 端口 {addr}")));
    }

    if !allow_direct_fallback {
        bail!("已开启「经由本机上游连接跳板」，但当前未检测到可用的本机上游代理（已拒绝直连降级）");
    }

    let addr = format_host_port(clean_host, ssh_port);
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .context("连接跳板 VPS SSH 端口超时")?
        .with_context(|| format!("连接跳板 VPS SSH 失败 ({addr})"))?;
    Ok((stream, None))
}

pub(crate) fn random_alnum(len: usize) -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = OsRng;
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            char::from(CHARSET[idx])
        })
        .collect()
}

async fn exec_remote(
    session: &client::Handle<DeploySshHandler>,
    posix_script: &str,
) -> Result<(u32, String, String)> {
    exec_remote_with_stdin(session, "/bin/sh -eu", posix_script.as_bytes()).await
}

async fn exec_remote_with_stdin(
    session: &client::Handle<DeploySshHandler>,
    command: &str,
    stdin_payload: &[u8],
) -> Result<(u32, String, String)> {
    let mut channel = session
        .channel_open_session()
        .await
        .context("打开 SSH 执行通道失败")?;
    channel
        .exec(true, command)
        .await
        .context("发送远程安装指令失败")?;
    if !stdin_payload.is_empty() {
        channel
            .data(stdin_payload)
            .await
            .context("写入远程安装配置流失败")?;
    }
    let _ = channel.eof().await;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code: Option<u32> = None;

    timeout(CMD_TIMEOUT, async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if stdout.len() < 128 * 1024 {
                        stdout.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    if stderr.len() < 128 * 1024 {
                        stderr.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                ChannelMsg::ExitSignal {
                    signal_name,
                    error_message,
                    ..
                } => {
                    let note = format!("remote process killed by signal {signal_name:?}: {error_message}");
                    stderr.extend_from_slice(note.as_bytes());
                    if exit_code.is_none() {
                        exit_code = Some(128);
                    }
                }
                ChannelMsg::Failure => {
                    stderr.extend_from_slice("remote SSH server rejected exec request".as_bytes());
                    exit_code = Some(1);
                    break;
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
    })
    .await
    .context("远程 SSH 安装命令执行超时 (>90s)")?;

    Ok((
        exit_code.unwrap_or(1),
        String::from_utf8_lossy(&stdout).trim().to_owned(),
        String::from_utf8_lossy(&stderr).trim().to_owned(),
    ))
}

fn map_arch(uname_m: &str) -> Result<&'static str> {
    match uname_m.trim() {
        "x86_64" | "amd64" => Ok("amd64"),
        "aarch64" | "arm64" => Ok("arm64"),
        other => bail!("暂不支持该 VPS CPU 架构: {other}（需 Linux x86_64/amd64 或 aarch64/arm64）"),
    }
}

fn gost_expected_sha256(arch: &str) -> Result<&'static str> {
    match arch {
        "amd64" => Ok("7b74e679872d1431da152d5df4b3192f660af54c0930bb8de296d10d5603863d"),
        "arm64" => Ok("cbfc8ab9b5253beaf52f93f92d6aca095b6e8b271bffa95f308c854a38297ae4"),
        other => bail!("unsupported gost architecture: {other}"),
    }
}

pub(crate) fn build_install_gost_script(arch: &str) -> Result<String> {
    let expected_sha256 = gost_expected_sha256(arch)?;
    let archive = format!("gost_{GOST_VERSION}_linux_{arch}.tar.gz");
    let primary = format!("https://github.com/go-gost/gost/releases/download/v{GOST_VERSION}/{archive}");
    Ok(format!(
        r#"set -eu
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
  else
    echo "需要 root 权限或免密 sudo 用户才能部署 systemd 服务" >&2
    exit 1
  fi
fi
if [ -x /usr/local/bin/gost ] && /usr/local/bin/gost -V 2>&1 | grep -q 'gost 3\.'; then
  echo "gost v3 already installed: $(/usr/local/bin/gost -V 2>&1 | head -n1)"
  exit 0
fi
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT
if command -v curl >/dev/null 2>&1; then
  curl -fL --connect-timeout 15 --max-time 90 "{primary}" -o "$TMPDIR/gost.tgz"
elif command -v wget >/dev/null 2>&1; then
  wget -q --timeout=30 "{primary}" -O "$TMPDIR/gost.tgz"
else
  echo "VPS 缺少 curl 或 wget，无法下载 gost" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  echo "{expected_sha256}  $TMPDIR/gost.tgz" | sha256sum -c -
elif command -v shasum >/dev/null 2>&1; then
  echo "{expected_sha256}  $TMPDIR/gost.tgz" | shasum -a 256 -c -
else
  echo "VPS 缺少 sha256sum/shasum，无法校验安装包完整性" >&2
  exit 1
fi
tar -xzf "$TMPDIR/gost.tgz" -C "$TMPDIR"
$SUDO install -m 0755 "$TMPDIR/gost" /usr/local/bin/gost
/usr/local/bin/gost -V
"#
    ))
}

pub(crate) fn build_gost_config_yaml(socks_port: u16, socks_user: &str, socks_pass: &str) -> String {
    format!(
        r#"services:
  - name: anchorip-jump-socks5
    addr: ":{socks_port}"
    handler:
      type: socks5
      auth:
        username: "{socks_user}"
        password: "{socks_pass}"
    listener:
      type: tcp
"#
    )
}

pub(crate) fn build_systemd_script() -> &'static str {
    r#"set -eu
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo -n"; fi
umask 077
$SUDO tee /etc/systemd/system/anchorip-gost.service >/dev/null <<'EOF'
[Unit]
Description=AnchorIP Studio Standard SOCKS5 Jump Proxy (GOST v3)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/gost -C /etc/gost/config.yaml
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
$SUDO chmod 600 /etc/systemd/system/anchorip-gost.service
$SUDO systemctl daemon-reload
$SUDO systemctl enable anchorip-gost >/dev/null 2>&1 || true
$SUDO systemctl restart anchorip-gost
sleep 1
$SUDO systemctl is-active --quiet anchorip-gost
"#
}

fn build_firewall_verify_script(socks_port: u16) -> String {
    let hex_port = format!("{socks_port:04X}");
    format!(
        r#"set -eu
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo -n"; fi
if command -v ufw >/dev/null 2>&1 && $SUDO ufw status 2>/dev/null | grep -qi "Status: active"; then
  $SUDO ufw allow {socks_port}/tcp >/dev/null 2>&1 || true
elif command -v firewall-cmd >/dev/null 2>&1 && $SUDO firewall-cmd --state >/dev/null 2>&1; then
  $SUDO firewall-cmd --permanent --add-port={socks_port}/tcp >/dev/null 2>&1 || true
  $SUDO firewall-cmd --reload >/dev/null 2>&1 || true
elif command -v iptables >/dev/null 2>&1; then
  $SUDO iptables -C INPUT -p tcp --dport {socks_port} -j ACCEPT 2>/dev/null || $SUDO iptables -I INPUT -p tcp --dport {socks_port} -j ACCEPT 2>/dev/null || true
  if command -v ip6tables >/dev/null 2>&1; then
    $SUDO ip6tables -C INPUT -p tcp --dport {socks_port} -j ACCEPT 2>/dev/null || $SUDO ip6tables -I INPUT -p tcp --dport {socks_port} -j ACCEPT 2>/dev/null || true
  fi
fi
if command -v ss >/dev/null 2>&1; then
  ss -tln | grep -Eq ":{socks_port}([[:space:]]|$)"
elif command -v netstat >/dev/null 2>&1; then
  netstat -tln | grep -Eq ":{socks_port}([[:space:]]|$)"
else
  grep -qi ":{hex_port} " /proc/net/tcp /proc/net/tcp6 2>/dev/null
fi
$SUDO systemctl is-active anchorip-gost
"#
    )
}

async fn verify_external_jump_socks5(
    host: &str,
    socks_port: u16,
    socks_user: &str,
    socks_pass: &str,
    upstreams: &[ProxyEndpoint],
) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream_opt = None;
    for up in upstreams {
        if let Ok(Ok(s)) = timeout(
            Duration::from_secs(4),
            anchor_gateway::dial::dial_hops(std::slice::from_ref(up), host, socks_port),
        )
        .await
        {
            stream_opt = Some(s);
            break;
        }
    }
    if stream_opt.is_none() {
        let addr = format_host_port(host, socks_port);
        if let Ok(Ok(s)) = timeout(Duration::from_secs(4), TcpStream::connect(&addr)).await {
            stream_opt = Some(s);
        }
    }
    let Some(mut stream) = stream_opt else {
        return false;
    };

    // Standard RFC 1928 method negotiation `[VER=5, NMETHODS=1, METHOD=0x02(USER/PASS)]`
    // + RFC 1929 Username/Password sub-negotiation `[VER=1, ULEN, USER, PLEN, PASS]` -> `[1, 0]`
    let check = timeout(Duration::from_secs(4), async {
        stream.write_all(&[0x05, 0x01, 0x02]).await.ok()?;
        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await.ok()?;
        if method_resp != [0x05, 0x02] {
            return None;
        }
        let u = socks_user.as_bytes();
        let p = socks_pass.as_bytes();
        let mut auth_pkt = Vec::with_capacity(3 + u.len() + p.len());
        auth_pkt.push(0x01);
        auth_pkt.push(u.len() as u8);
        auth_pkt.extend_from_slice(u);
        auth_pkt.push(p.len() as u8);
        auth_pkt.extend_from_slice(p);
        stream.write_all(&auth_pkt).await.ok()?;
        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).await.ok()?;
        (auth_resp == [0x01, 0x00]).then_some(())
    })
    .await;

    matches!(check, Ok(Some(())))
}

pub async fn deploy_vps_gost(
    app: Option<&AppHandle>,
    mut request: VpsDeployRequest,
    upstream_fallbacks: Vec<ProxyEndpoint>,
) -> Result<VpsDeployResult> {
    let secret = Zeroizing::new(std::mem::take(&mut request.secret));
    let passphrase = request.key_passphrase.take().map(Zeroizing::new);
    let expected_host_fingerprint = request.expected_host_fingerprint.take();

    let username = request.username.trim().to_owned();
    let ssh_port = request.ssh_port;
    let socks_port = request.socks_port;
    let upstreams = if request.via_local_proxy {
        upstream_fallbacks
    } else {
        Vec::new()
    };

    if let Err(err) =
        validate_deploy_params(&request.host, ssh_port, socks_port, &username, !secret.is_empty())
    {
        emit_log(
            app,
            1,
            "参数校验失败",
            format!("✗ {err}"),
            true,
            Some(err.to_string()),
        );
        return Err(err);
    }
    let host = canonicalize_deploy_host(&request.host)?;

    let res = run_deploy_steps(
        app,
        &host,
        ssh_port,
        &username,
        request.auth_method,
        secret,
        passphrase,
        socks_port,
        &upstreams,
        expected_host_fingerprint,
    )
    .await;

    if let Err(ref err) = res {
        let err_msg = format!("{err:#}");
        let is_host_key_challenge = err_msg.contains("SSH_HOST_KEY_VERIFY_REQUIRED|")
            || err_msg.contains("SSH_HOST_KEY_MISMATCH|");
        if is_host_key_challenge {
            emit_log(
                app,
                1,
                "等待确认服务器 SSH 指纹",
                "⏸ 已获取服务器 SSH 公钥指纹，请核对上方指纹卡片确认信任后再继续（尚未发送任何密码或私钥）。",
                true,
                Some(err_msg),
            );
        } else {
            emit_log(
                app,
                5,
                "部署中止",
                format!("✗ {err_msg}"),
                true,
                Some(err_msg),
            );
        }
    }
    res
}

#[allow(clippy::too_many_arguments)]
async fn run_deploy_steps(
    app: Option<&AppHandle>,
    host: &str,
    ssh_port: u16,
    username: &str,
    auth_method: VpsAuthMethod,
    secret: Zeroizing<String>,
    passphrase: Option<Zeroizing<String>>,
    socks_port: u16,
    upstreams: &[ProxyEndpoint],
    expected_host_fingerprint: Option<String>,
) -> Result<VpsDeployResult> {
    emit_log(
        app,
        1,
        "执行中 (1/5)",
        format!(
            "[1/5] 正在连接跳板 VPS {}（校验 SSH 主机公钥指纹）…",
            format_host_port(host, ssh_port)
        ),
        false,
        None,
    );

    let (stream, via_label) = open_ssh_stream(host, ssh_port, upstreams).await?;
    let ssh_config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        ..Default::default()
    });
    let rejection = Arc::new(Mutex::new(None));
    let handler = DeploySshHandler {
        host_key_id: format_host_port(host, ssh_port),
        expected_fingerprint: expected_host_fingerprint,
        rejection: Arc::clone(&rejection),
    };
    let mut session = match timeout(CONNECT_TIMEOUT, client::connect_stream(ssh_config, stream, handler)).await {
        Ok(Ok(session)) => session,
        Ok(Err(err)) => {
            if let Some(rej) = rejection.lock().take() {
                return Err(rej.to_error());
            }
            return Err(err).context("SSH 协议握手失败");
        }
        Err(_) => bail!("SSH 协议握手超时"),
    };

    let auth_result = match auth_method {
        VpsAuthMethod::Password => session
            .authenticate_password(username, secret.as_str())
            .await
            .context("SSH 密码认证请求失败")?,
        VpsAuthMethod::PrivateKey => {
            let key = decode_secret_key(secret.as_str(), passphrase.as_deref().map(String::as_str))
                .context("解析 OpenSSH 私钥失败（请确认 PEM 格式与私钥口令）")?;
            let hash_alg = session
                .best_supported_rsa_hash()
                .await
                .context("协商 RSA 签名算法失败")?
                .flatten();
            session
                .authenticate_publickey(
                    username,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
                .context("SSH 公钥认证请求失败")?
        }
    };
    drop(secret);
    drop(passphrase);

    if !auth_result.success() {
        bail!("SSH 登录认证被服务器拒绝（用户名 '{username}' 或密码/私钥不正确）");
    }

    let (code, sys_info, stderr) = exec_remote(
        &session,
        "uname -s && uname -m && command -v systemctl >/dev/null 2>&1 && (grep -m1 PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '\"' || echo Linux)",
    )
    .await?;
    if code != 0 {
        bail!("跳板服务器环境检查未通过（需要带 systemd 的主流 Linux 发行版）：{stderr}");
    }
    let mut lines = sys_info.lines();
    let os_name = lines.next().unwrap_or_default().trim();
    let arch_raw = lines.next().unwrap_or_default().trim();
    let distro = lines.next().unwrap_or("Linux").trim();
    if !os_name.eq_ignore_ascii_case("linux") {
        bail!("不支持的服务器操作系统: {os_name}（需 Linux）");
    }
    let arch = map_arch(arch_raw)?;
    let hop_note = via_label
        .map(|l| format!(" · 经由 {l}"))
        .unwrap_or_default();

    emit_log(
        app,
        2,
        "执行中 (2/5)",
        format!(
            "✓ SSH 认证通过 ({distro} · linux/{arch}{hop_note})\n[2/5] 正在下载并 SHA-256 校验官方 gost v{GOST_VERSION}…"
        ),
        false,
        None,
    );

    let install_cmd = build_install_gost_script(arch)?;
    let (code, out, err) = exec_remote(&session, &install_cmd).await?;
    if code != 0 {
        bail!("安装 gost v{GOST_VERSION} 失败: {err} {out}");
    }

    emit_log(
        app,
        3,
        "执行中 (3/5)",
        format!(
            "✓ gost 二进制校验并安装完成\n[3/5] 正在生成随机强密码并写入标准 SOCKS5 systemd 守护服务 (:{socks_port})…"
        ),
        false,
        None,
    );

    let socks_user = format!("aip_{}", random_alnum(6).to_ascii_lowercase());
    let socks_pass = random_alnum(18);
    // Write `/etc/gost/config.yaml` strictly over SSH channel stdin so `socks_user`/`socks_pass`
    // never appear in `/proc/<pid>/cmdline` (`ps aux`) or `auditd` EXECVE arguments.
    let gost_yaml = Zeroizing::new(build_gost_config_yaml(socks_port, &socks_user, &socks_pass));
    let write_cfg_cmd = "/bin/sh -eu -c 'SUDO=\"\"; if [ \"$(id -u)\" -ne 0 ]; then SUDO=\"sudo -n\"; fi; umask 077; $SUDO install -d -m 700 /etc/gost; $SUDO tee /etc/gost/config.yaml >/dev/null; $SUDO chmod 600 /etc/gost/config.yaml'";
    let (cfg_code, cfg_out, cfg_err) =
        exec_remote_with_stdin(&session, write_cfg_cmd, gost_yaml.as_bytes()).await?;
    drop(gost_yaml);
    if cfg_code != 0 {
        let scrubbed = format!("{cfg_err} {cfg_out}").replace(&socks_pass, "***");
        bail!("写入 /etc/gost/config.yaml 失败: {scrubbed}");
    }

    let (code, out, err) = exec_remote(&session, build_systemd_script()).await?;
    if code != 0 {
        let scrubbed = format!("{err} {out}").replace(&socks_pass, "***");
        bail!("启动 anchorip-gost systemd 服务失败: {scrubbed}");
    }

    emit_log(
        app,
        4,
        "执行中 (4/5)",
        format!("✓ 服务已启动，正在自动放行系统防火墙端口 {socks_port} 并核验监听…"),
        false,
        None,
    );

    let verify_cmd = build_firewall_verify_script(socks_port);
    let (code, out, err) = exec_remote(&session, &verify_cmd).await?;
    if code != 0 {
        bail!("跳板端口 {socks_port} 监听核验未通过: {err} {out}");
    }

    let _ = session
        .disconnect(
            russh::Disconnect::ByApplication,
            "AnchorIP Studio deploy complete",
            "en",
        )
        .await;

    let external_ok =
        verify_external_jump_socks5(host, socks_port, &socks_user, &socks_pass, upstreams).await;
    let endpoint_disp = format_host_port(host, socks_port);
    let stage5_line = if external_ok {
        format!(
            "✓ 标准 SOCKS5 跳板部署完成并通过端到端账密握手核验 ({endpoint_disp})！SSH 密码/私钥已在内存中销毁，参数已自动回填，请将跳板公网 IP 加入静态住宅商家白名单。"
        )
    } else {
        format!(
            "✓ 标准 SOCKS5 跳板服务已在服务器内部启动监听 ({endpoint_disp})，参数已自动回填！\n⚠️ 外部握手提示：当前从本机连接 {endpoint_disp} 超时，请前往云服务器厂商控制台【安全组 / 防火墙】放行入站 TCP 端口 {socks_port}，并将跳板公网 IP 加入静态住宅商家白名单。"
        )
    };

    emit_log(app, 5, "✓ 部署成功", stage5_line, true, None);

    Ok(VpsDeployResult {
        host: host.to_owned(),
        port: socks_port,
        username: socks_user,
        password: socks_pass,
        protocol: ProxyProtocol::Socks5,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tofu_host_key_verification_requires_explicit_confirmation_and_catches_mismatch() {
        let mut hosts = BTreeMap::new();

        // 1. First connection without user-confirmed fingerprint MUST pause before auth
        let r1 = verify_or_pin_host_key(
            "198.51.100.10:22",
            "ssh-ed25519",
            "SHA256:AAAA1111",
            None,
            &mut hosts,
        );
        assert!(matches!(r1, Err(HostKeyRejection::FirstConnect { .. })));
        assert!(hosts.is_empty());

        // 2. User confirms presented fingerprint -> pins into known_hosts
        let r2 = verify_or_pin_host_key(
            "198.51.100.10:22",
            "ssh-ed25519",
            "SHA256:AAAA1111",
            Some("SHA256:AAAA1111"),
            &mut hosts,
        );
        assert_eq!(r2.ok(), Some(true));

        // 3. Subsequent connect with matching key succeeds automatically (`updated == false`)
        let r3 = verify_or_pin_host_key(
            "198.51.100.10:22",
            "ssh-ed25519",
            "SHA256:AAAA1111",
            None,
            &mut hosts,
        );
        assert_eq!(r3.ok(), Some(false));

        // 4. Changed host key without explicit re-approval MUST trigger Mismatch rejection
        let r4 = verify_or_pin_host_key(
            "198.51.100.10:22",
            "ssh-ed25519",
            "SHA256:BBBB2222",
            None,
            &mut hosts,
        );
        assert!(matches!(r4, Err(HostKeyRejection::Mismatch { .. })));

        // 5. MITM key swap during first-connect confirmation MUST also trigger Mismatch (never FirstConnect!)
        let mut empty_hosts = BTreeMap::new();
        let r5 = verify_or_pin_host_key(
            "198.51.100.99:22",
            "ssh-ed25519",
            "SHA256:EVIL_MITM",
            Some("SHA256:USER_APPROVED"),
            &mut empty_hosts,
        );
        assert!(matches!(r5, Err(HostKeyRejection::Mismatch { .. })));
    }

    #[test]
    fn deploy_validation_rejects_loopback_shell_metachars_and_privileged_ports() {
        assert!(validate_deploy_params("127.0.0.1", 22, 20880, "root", true).is_err());
        assert!(validate_deploy_params("0.0.0.0", 22, 20880, "root", true).is_err());
        assert!(validate_deploy_params("::", 22, 20880, "root", true).is_err());
        assert!(validate_deploy_params("192.168.1.10", 22, 20880, "root", true).is_err());
        assert!(validate_deploy_params("169.254.169.254", 22, 20880, "root", true).is_err());
        assert!(validate_deploy_params("198.51.100.5:22", 22, 20880, "root", true).is_err());
        assert!(validate_deploy_params("localhost", 22, 20880, "root", true).is_err());
        assert!(validate_deploy_params("198.51.100.5;rm", 22, 20880, "root", true).is_err());
        assert!(validate_deploy_params("198.51.100.5", 22, 20880, "root;id", true).is_err());
        assert!(validate_deploy_params("198.51.100.5", 22, 80, "root", true).is_err());
        assert!(validate_deploy_params("198.51.100.5", 20880, 20880, "root", true).is_err());
        assert!(validate_deploy_params("198.51.100.5", 22, 20880, "root", false).is_err());
        // Public TEST-NET-2 IP (RFC 5737) & public domain succeed
        assert!(validate_deploy_params("198.51.100.5", 22, 20880, "root", true).is_ok());
        assert!(validate_deploy_params("Jump.Example.COM.", 22, 20880, "ubuntu", true).is_ok());
        assert_eq!(
            canonicalize_deploy_host("Jump.Example.COM.").unwrap(),
            "jump.example.com"
        );

        // Generated GOST config & systemd unit strictly configure standard TCP `type: socks5` only
        // and `build_systemd_script` never embeds plaintext credentials in cmdline!
        let yaml = build_gost_config_yaml(20880, "aip_abcdef", "SecretPass123456");
        let systemd = build_systemd_script();
        assert!(!systemd.contains("SecretPass123456") && !systemd.contains("aip_abcdef"));
        let low = format!("{yaml}\n{systemd}").to_ascii_lowercase();
        assert!(low.contains("type: socks5"));
        assert!(!low.contains("udp: true"));
        for forbidden in [
            "vmess",
            "vless",
            "trojan",
            "shadowsocks",
            "hysteria",
            "wireguard",
            "type: ss",
        ] {
            assert!(!low.contains(forbidden), "unexpected protocol token: {forbidden}");
        }
    }
}
