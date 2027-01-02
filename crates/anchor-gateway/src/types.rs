use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEndpoint {
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl ProxyEndpoint {
    /// Unbracketed trimmed host suitable for `TcpStream::connect((host, port))` and `IpAddr::from_str`.
    pub fn dial_host(&self) -> &str {
        self.host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
    }

    pub fn addr_string(&self) -> String {
        let h = self.dial_host();
        if h.contains(':') {
            format!("[{h}]:{}", self.port)
        } else {
            format!("{h}:{}", self.port)
        }
    }

    pub fn redacted_label(&self) -> String {
        let proto = match self.protocol {
            ProxyProtocol::Http => "http",
            ProxyProtocol::Socks5 => "socks5",
        };
        format!("{proto}://{}", self.addr_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChainMode {
    /// Local port -> Static Residential Proxy directly
    Direct,
    /// Local port -> User's Local Upstream Proxy -> Static Residential Proxy (No-VPS 2-hop)
    UpstreamChain,
    /// Local port -> Optional Local Upstream -> Jump Proxy -> Static Residential Proxy (3-hop)
    JumpChain,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<ProxyEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<ProxyEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineSpec {
    pub id: String,
    pub name: String,
    pub local_port: u16,
    pub enabled: bool,
    pub chain_mode: ChainMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump: Option<ProxyEndpoint>,
    pub exit: ProxyEndpoint,
    #[serde(default)]
    pub lan_share: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_password: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LineGateState {
    Active,
    PausedByLock,
    PausedManual,
    Stopped,
    /// Fail-Closed preflight gate held on cold boot, system wake, or upstream switch
    /// until live exit verification confirms the locked baseline IP.
    Verifying,
}

impl LineGateState {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::PausedByLock => 1,
            Self::PausedManual => 2,
            Self::Stopped => 3,
            Self::Verifying => 4,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Active,
            1 => Self::PausedByLock,
            2 => Self::PausedManual,
            4 => Self::Verifying,
            _ => Self::Stopped,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    pub label: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    pub line_id: String,
    pub line_name: String,
    pub expected_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disallowed_local_ports: Vec<u16>,
    #[serde(default)]
    pub exempt_domestic_direct: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BypassSocketLeak {
    pub protocol: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessBypassAudit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    pub label: String,
    pub source: String,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_pids: Vec<u32>,
    pub process_name: String,
    pub line_id: String,
    pub line_name: String,
    pub expected_port: u16,
    pub via_gateway_count: usize,
    pub direct_bypass_count: usize,
    pub leaks: Vec<BypassSocketLeak>,
    pub status: String,
    pub audited_at: DateTime<Utc>,
}

/// Snapshot entry for the Live Running-App Socket Radar (intentionally omits wall-clock timestamps
/// so dashboard delta hashing stays silent when running-app routing state has not changed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningAppRadarItem {
    pub app_id: String,
    pub display_name: String,
    pub category: String,
    pub root_pid: u32,
    pub process_count: usize,
    pub via_anchor_count: usize,
    pub bypass_count: usize,
    #[serde(default)]
    pub domestic_direct_count: usize,
    #[serde(default)]
    pub is_custom: bool,
    #[serde(default)]
    pub can_launch_fixed_ip: bool,
    pub anchor_ports: Vec<u16>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionRecord {
    pub id: String,
    pub line_id: String,
    pub line_name: String,
    pub target_host: String,
    pub target_port: u16,
    pub inbound_protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_process: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    #[serde(default)]
    pub up_bps: u64,
    #[serde(default)]
    pub down_bps: u64,
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<DateTime<Utc>>,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineRuntimeSnapshot {
    pub line_id: String,
    pub line_name: String,
    pub local_port: u16,
    pub listening: bool,
    pub gate_state: LineGateState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    pub active_connections: u64,
    pub total_connections: u64,
    pub blocked_connections: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}
