//! Unified Smart Router Port (`:18100`) — in-process HTTP CONNECT / HTTP / SOCKS5 domain & IP
//! multiplexer with non-decrypting TLS ClientHello SNI peek, WSL2/Docker exact-subnet bridge,
//! LoopGuard self-dial prevention, and strict Fail-Closed line forwarding.
//!
//! ZERO-BUG INVARIANTS:
//! - Routes matched connections IN-PROCESS directly into the target `RunningLine` (`LineRuntime`),
//!   preserving original client PID/process name, charging target line's daily/monthly quota &
//!   traffic ledger with ZERO double counting, and linking `tunnel_cancel` so pausing a line kills
//!   active `:18100` tunnels in microseconds.
//! - Matched lines that are paused/verifying/stopped NEVER degrade to `fallback`; they fail closed
//!   with zero outbound bytes.
//! - Unmatched / heavy-update bypass traffic uses dedicated virtual runtime `__smart_fallback__`
//!   so paid residential quotas are never inflated.

use crate::dial::{dial_direct_only, dial_for_line, dial_upstream_or_direct, ensure_no_self_loop};
use crate::domain_guard::{
    DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS, DomainGuardDecision, is_loopback_host,
    match_domestic_direct_domain, normalize_rule_pattern,
    normalize_target_host, rule_matches_host, rule_pattern_specificity,
};
use crate::manager::{LineRuntime, RunningLine};
use crate::process::lookup_local_process;
use crate::protocol::{
    parse_host_port, parse_http_url, read_request_header, relay_and_track_with_options,
    relay_streams_bounded, write_before_relay,
};
use crate::sni::read_tls_sni_prefix;
use crate::types::{ConnectionRecord, LineGateState, LineSpec, UpstreamConfig};
use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const DEFAULT_SMART_ROUTER_PORT: u16 = 18100;
pub const SMART_FALLBACK_LINE_ID: &str = "__smart_fallback__";
pub const SMART_FALLBACK_LINE_NAME: &str = "智能总口 · 默认分流";
pub const SMART_DIRECT_DOMESTIC_LINE_ID: &str = "__smart_direct_cn__";
pub const SMART_DIRECT_DOMESTIC_LINE_NAME: &str = "智能总口 · 国内直连";

const SNI_PEEK_PORTS: &[u16] = &[443, 8443];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum SmartFallbackMode {
    #[default]
    UpstreamOrDirect,
    FailClosedBlock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartRouteRule {
    pub pattern: String,
    pub line_id: String,
    #[serde(default)]
    pub is_temp_override: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartRouterPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_smart_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub fallback_mode: SmartFallbackMode,
    #[serde(default)]
    pub allow_wsl_docker_bridge: bool,
    #[serde(default)]
    pub lan_share: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_password: Option<String>,
    #[serde(default = "default_true")]
    pub bypass_heavy_domains: bool,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub bypass_domestic_direct: bool,
    #[serde(default)]
    pub direct_domains: Vec<String>,
    #[serde(default)]
    pub routes: Vec<SmartRouteRule>,
    #[serde(default)]
    pub temp_overrides: Vec<SmartRouteRule>,
    /// All local ports reserved by AnchorIP Studio itself (smart router, fixed lines, local API, panel)
    /// used by LoopGuard to block infinite self-dial recursion.
    #[serde(default)]
    pub reserved_local_ports: Vec<u16>,
}

fn default_smart_port() -> u16 {
    DEFAULT_SMART_ROUTER_PORT
}

fn default_true() -> bool {
    true
}

impl Default for SmartRouterPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_port: DEFAULT_SMART_ROUTER_PORT,
            fallback_mode: SmartFallbackMode::UpstreamOrDirect,
            allow_wsl_docker_bridge: false,
            lan_share: false,
            lan_username: None,
            lan_password: None,
            bypass_heavy_domains: true,
            bypass_domains: Vec::new(),
            bypass_domestic_direct: true,
            direct_domains: Vec::new(),
            routes: Vec::new(),
            temp_overrides: Vec::new(),
            reserved_local_ports: vec![DEFAULT_SMART_ROUTER_PORT, 18199],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartRouterSnapshot {
    pub enabled: bool,
    pub listening: bool,
    pub listen_port: u16,
    pub fallback_mode: SmartFallbackMode,
    pub allow_wsl_docker_bridge: bool,
    pub lan_share: bool,
    pub active_connections: u64,
    pub total_connections: u64,
    pub routed_to_line_count: u64,
    pub routed_to_fallback_count: u64,
    #[serde(default)]
    pub routed_to_direct_count: u64,
    pub blocked_count: u64,
    pub wsl_subnets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartRouteDecision {
    LoopReject,
    DirectLoopback,
    Line {
        line_id: String,
        matched_rule: String,
        is_temp: bool,
    },
    BypassHeavy {
        matched_rule: String,
    },
    DirectDomestic {
        matched_rule: String,
    },
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAdmission {
    AllowNoAuth,
    RequireAuth,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Subnet {
    pub network: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub prefix_len: u8,
    pub label: String,
}

impl Ipv4Subnet {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.mask);
        (u32::from(ip) & mask) == (u32::from(self.network) & mask)
    }

    pub fn cidr_string(&self) -> String {
        format!("{}/{}", self.network, self.prefix_len)
    }
}

/// Evaluates the deterministic routing decision for `(target_host, target_port)` against `policy`.
/// Priority:
/// 1. Loopback target -> reject if pointing to AnchorIP's own proxy ports, else direct loopback
/// 2. Unexpired temporary overrides (browser extension 15-min trial)
/// 3. Unified specificity-ranked rules merging custom physical direct (tie-break 2), bypass (1),
///    and explicit fixed-line routes (0), so a more-specific fixed-IP subdomain rule ALWAYS beats
///    a broader parent direct/bypass rule (and Fail-Closes when paused)
/// 4. Built-in domestic CN direct (when `bypass_domestic_direct` is enabled)
/// 5. Unmatched -> fallback
pub fn evaluate_smart_route(
    policy: &SmartRouterPolicy,
    raw_host: &str,
    target_port: u16,
    now: DateTime<Utc>,
) -> SmartRouteDecision {
    let host = normalize_target_host(raw_host);
    if host.is_empty() {
        return SmartRouteDecision::LoopReject;
    }
    if is_loopback_host(&host) {
        if policy.reserved_local_ports.contains(&target_port) {
            return SmartRouteDecision::LoopReject;
        }
        return SmartRouteDecision::DirectLoopback;
    }

    // Tier 1: Active non-expired temporary overrides (specificity desc, normalized asc, index asc).
    struct TempCandidate {
        spec: (u8, usize, usize),
        idx: usize,
        pat: String,
        line_id: String,
    }
    let mut best_temp: Option<TempCandidate> = None;
    for (idx, ov) in policy.temp_overrides.iter().enumerate() {
        if ov.expires_at.is_some_and(|exp| exp <= now) {
            continue;
        }
        let pat = normalize_rule_pattern(&ov.pattern);
        if !pat.is_empty() && rule_matches_host(&host, &pat) {
            let spec = rule_pattern_specificity(&pat);
            let better = best_temp.as_ref().is_none_or(|b| {
                spec > b.spec
                    || (spec == b.spec && (pat < b.pat || (pat == b.pat && idx < b.idx)))
            });
            if better {
                best_temp = Some(TempCandidate {
                    spec,
                    idx,
                    pat,
                    line_id: ov.line_id.clone(),
                });
            }
        }
    }
    if let Some(best) = best_temp {
        return SmartRouteDecision::Line {
            line_id: best.line_id,
            matched_rule: best.pat,
            is_temp: true,
        };
    }

    // Tier 2: Unified specificity-sorted merge across CustomDirect (2), Bypass (1), FixedLine (0).
    // Specificity wins first; tier priority breaks ties ONLY for equal specificity.
    #[derive(Clone, Eq, PartialEq)]
    enum TierKind {
        Direct(String),
        Bypass(String),
        Line(String, String),
    }
    struct TierCandidate {
        spec: (u8, usize, usize),
        prio: u8,
        pat: String,
        idx: usize,
        kind: TierKind,
    }
    let mut best_rule: Option<TierCandidate> = None;
    let mut consider = |pat: String, prio: u8, idx: usize, kind: TierKind| {
        if pat.is_empty() || !rule_matches_host(&host, &pat) {
            return;
        }
        let spec = rule_pattern_specificity(&pat);
        let better = best_rule.as_ref().is_none_or(|b| {
            spec > b.spec
                || (spec == b.spec
                    && (prio > b.prio
                        || (prio == b.prio && (pat < b.pat || (pat == b.pat && idx < b.idx)))))
        });
        if better {
            best_rule = Some(TierCandidate {
                spec,
                prio,
                pat,
                idx,
                kind,
            });
        }
    };

    for (idx, custom) in policy.direct_domains.iter().enumerate() {
        let pat = normalize_rule_pattern(custom);
        consider(pat.clone(), 2, idx, TierKind::Direct(pat));
    }
    if policy.bypass_heavy_domains {
        for (idx, heavy) in DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS.iter().enumerate() {
            let pat = (*heavy).to_owned();
            consider(pat.clone(), 1, idx, TierKind::Bypass(pat));
        }
    }
    let bypass_base = DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS.len();
    for (idx, custom_bypass) in policy.bypass_domains.iter().enumerate() {
        let pat = normalize_rule_pattern(custom_bypass);
        consider(pat.clone(), 1, bypass_base + idx, TierKind::Bypass(pat));
    }
    for (idx, rule) in policy.routes.iter().enumerate() {
        let pat = normalize_rule_pattern(&rule.pattern);
        consider(
            pat.clone(),
            0,
            idx,
            TierKind::Line(rule.line_id.clone(), pat),
        );
    }

    if let Some(best) = best_rule {
        return match best.kind {
            TierKind::Direct(matched_rule) => SmartRouteDecision::DirectDomestic { matched_rule },
            TierKind::Bypass(matched_rule) => SmartRouteDecision::BypassHeavy { matched_rule },
            TierKind::Line(line_id, matched_rule) => SmartRouteDecision::Line {
                line_id,
                matched_rule,
                is_temp: false,
            },
        };
    }

    // Tier 3: Built-in domestic CN direct rules (only when enabled).
    if policy.bypass_domestic_direct
        && let Some(matched) = match_domestic_direct_domain(&host, &[])
    {
        return SmartRouteDecision::DirectDomestic {
            matched_rule: matched,
        };
    }

    SmartRouteDecision::Fallback
}

pub const SMART_LOOPBACK_LINE_ID: &str = "__smart_loopback__";

/// Returns the expected runtime tunnel `line_id` for an active Smart Router connection,
/// or `None` if current policy rejects/blocks it (Fail-Closed).
pub fn expected_smart_channel(
    policy: &SmartRouterPolicy,
    host: &str,
    port: u16,
    now: DateTime<Utc>,
) -> Option<String> {
    match evaluate_smart_route(policy, host, port, now) {
        SmartRouteDecision::LoopReject => None,
        SmartRouteDecision::DirectLoopback => {
            (policy.fallback_mode != SmartFallbackMode::FailClosedBlock)
                .then(|| SMART_LOOPBACK_LINE_ID.to_owned())
        }
        SmartRouteDecision::Line { line_id, .. } => Some(line_id),
        SmartRouteDecision::DirectDomestic { .. } => {
            (policy.fallback_mode != SmartFallbackMode::FailClosedBlock)
                .then(|| SMART_DIRECT_DOMESTIC_LINE_ID.to_owned())
        }
        SmartRouteDecision::BypassHeavy { .. } | SmartRouteDecision::Fallback => {
            (policy.fallback_mode != SmartFallbackMode::FailClosedBlock)
                .then(|| SMART_FALLBACK_LINE_ID.to_owned())
        }
    }
}

pub fn classify_peer_admission(
    peer_ip: IpAddr,
    allow_wsl_docker_bridge: bool,
    lan_share: bool,
    wsl_subnets: &[Ipv4Subnet],
) -> PeerAdmission {
    let normalized = match peer_ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    };
    if normalized.is_loopback() {
        return PeerAdmission::AllowNoAuth;
    }
    if allow_wsl_docker_bridge
        && let IpAddr::V4(v4) = normalized
        && wsl_subnets.iter().any(|sub| sub.contains(v4))
    {
        return PeerAdmission::AllowNoAuth;
    }
    if lan_share {
        PeerAdmission::RequireAuth
    } else {
        PeerAdmission::Reject
    }
}

/// Dynamically enumerates exact local WSL2 / Docker Desktop virtual bridge IPv4 subnets on this host.
/// SECURITY INVARIANT: Never blindly trusts all of `172.16.0.0/12` (which would expose coffee-shop
/// or corporate LANs). Only the exact subnet attached to local WSL/Docker virtual adapters is allowed.
#[cfg(windows)]
pub fn detect_wsl_docker_subnets() -> Vec<Ipv4Subnet> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetAdaptersInfo, IP_ADAPTER_INFO};

    let mut size: u32 = 0;
    let first = unsafe { GetAdaptersInfo(std::ptr::null_mut(), &mut size) };
    if (first != ERROR_BUFFER_OVERFLOW && first != NO_ERROR) || size == 0 {
        return Vec::new();
    }
    let mut buf = Vec::<u64>::new();
    let mut rc = ERROR_BUFFER_OVERFLOW;
    for _ in 0..2 {
        let cap_u64 = (size as usize).saturating_add(512).div_ceil(8);
        buf = vec![0u64; cap_u64];
        let mut buf_bytes = (buf.len() * 8) as u32;
        rc = unsafe { GetAdaptersInfo(buf.as_mut_ptr().cast::<IP_ADAPTER_INFO>(), &mut buf_bytes) };
        if rc == ERROR_BUFFER_OVERFLOW && buf_bytes > 0 {
            size = buf_bytes;
            continue;
        }
        break;
    }
    if rc != NO_ERROR || buf.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_INFO>();
    while !ptr.is_null() {
        let adapter = unsafe { &*ptr };
        let desc = cstr_from_u8_array(&adapter.Description);
        let desc_lower = desc.to_ascii_lowercase();
        let is_wsl_or_docker = desc_lower.contains("wsl")
            || desc_lower.contains("docker")
            || desc_lower.contains("hyper-v virtual ethernet");

        if is_wsl_or_docker {
            let mut addr_ptr: *const _ = &adapter.IpAddressList;
            while !addr_ptr.is_null() {
                let item = unsafe { &*addr_ptr };
                let ip_s = cstr_from_u8_array(&item.IpAddress.String);
                let mask_s = cstr_from_u8_array(&item.IpMask.String);
                if let (Ok(ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>())
                    && !ip.is_unspecified()
                    && !mask.is_unspecified()
                {
                    let mask_u32 = u32::from(mask);
                    let prefix_len = mask_u32.count_ones() as u8;
                    if (16..=30).contains(&prefix_len) {
                        let net = Ipv4Addr::from(u32::from(ip) & mask_u32);
                        if !out.iter().any(|s: &Ipv4Subnet| s.network == net && s.mask == mask) {
                            out.push(Ipv4Subnet {
                                network: net,
                                mask,
                                prefix_len,
                                label: desc.clone(),
                            });
                        }
                    }
                }
                addr_ptr = item.Next;
            }
        }
        ptr = adapter.Next;
    }
    out
}

#[cfg(windows)]
fn cstr_from_u8_array(arr: &[i8]) -> String {
    let bytes: Vec<u8> = arr.iter().take_while(|&&b| b != 0).map(|&b| b as u8).collect();
    String::from_utf8_lossy(&bytes).trim().to_owned()
}

#[cfg(not(windows))]
pub fn detect_wsl_docker_subnets() -> Vec<Ipv4Subnet> {
    // On macOS / Linux, Docker Desktop / Colima / OrbStack bridge traffic commonly reaches host
    // via loopback or host-only vmnet (`192.168.64.0/24` / `192.168.65.0/24`).
    vec![
        Ipv4Subnet {
            network: Ipv4Addr::new(192, 168, 64, 0),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            prefix_len: 24,
            label: "vmnet-bridge".to_owned(),
        },
        Ipv4Subnet {
            network: Ipv4Addr::new(192, 168, 65, 0),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            prefix_len: 24,
            label: "docker-desktop-bridge".to_owned(),
        },
    ]
}

pub(crate) struct SmartRouterState {
    pub listening: AtomicBool,
    pub generation: AtomicU64,
    pub reconcile_lock: tokio::sync::Mutex<()>,
    pub active_connections: AtomicU64,
    pub total_connections: AtomicU64,
    pub routed_to_line_count: AtomicU64,
    pub routed_to_fallback_count: AtomicU64,
    pub routed_to_direct_count: AtomicU64,
    pub blocked_count: AtomicU64,
    pub last_error: RwLock<Option<String>>,
    pub wsl_subnets: RwLock<Vec<Ipv4Subnet>>,
    pub last_wsl_refresh: RwLock<Option<Instant>>,
    pub fallback_runtime: Arc<LineRuntime>,
    pub direct_runtime: Arc<LineRuntime>,
    pub bound_key: RwLock<Option<(String, u16)>>,
    pub bound_access_cfg: RwLock<Option<BoundAccessConfig>>,
    pub listener_cancel: RwLock<Option<CancellationToken>>,
    pub task: RwLock<Option<JoinHandle<()>>>,
}

pub type BoundAccessConfig = (bool, bool, Option<String>, Option<String>);

impl SmartRouterState {
    pub fn new(
        connections: Arc<RwLock<VecDeque<ConnectionRecord>>>,
        domain_guard: Arc<RwLock<crate::domain_guard::DomainGuardPolicies>>,
        active_tunnels: Arc<RwLock<HashMap<String, crate::manager::ActiveTunnelControl>>>,
    ) -> Self {
        let fallback_spec = LineSpec {
            id: SMART_FALLBACK_LINE_ID.to_owned(),
            name: SMART_FALLBACK_LINE_NAME.to_owned(),
            local_port: DEFAULT_SMART_ROUTER_PORT,
            enabled: true,
            chain_mode: crate::types::ChainMode::Direct,
            jump: None,
            exit: crate::types::ProxyEndpoint {
                protocol: crate::types::ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: 0,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
        };
        let fallback_runtime = Arc::new(LineRuntime::new(
            &fallback_spec,
            Arc::clone(&connections),
            Arc::clone(&domain_guard),
            Arc::clone(&active_tunnels),
        ));
        let direct_spec = direct_domestic_line_spec(DEFAULT_SMART_ROUTER_PORT);
        let direct_runtime = Arc::new(LineRuntime::new(
            &direct_spec,
            connections,
            domain_guard,
            active_tunnels,
        ));
        Self {
            listening: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            reconcile_lock: tokio::sync::Mutex::new(()),
            active_connections: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            routed_to_line_count: AtomicU64::new(0),
            routed_to_fallback_count: AtomicU64::new(0),
            routed_to_direct_count: AtomicU64::new(0),
            blocked_count: AtomicU64::new(0),
            last_error: RwLock::new(None),
            wsl_subnets: RwLock::new(Vec::new()),
            last_wsl_refresh: RwLock::new(None),
            fallback_runtime,
            direct_runtime,
            bound_key: RwLock::new(None),
            bound_access_cfg: RwLock::new(None),
            listener_cancel: RwLock::new(None),
            task: RwLock::new(None),
        }
    }

    pub fn stop(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.listening.store(false, Ordering::Relaxed);
        *self.bound_key.write() = None;
        *self.bound_access_cfg.write() = None;
        self.rotate_fallback_cancel();
        if let Some(cancel) = self.listener_cancel.write().take() {
            cancel.cancel();
        }
        if let Some(task) = self.task.write().take() {
            task.abort();
        }
    }

    pub fn rotate_fallback_cancel(&self) {
        let old = {
            let mut guard = self.fallback_runtime.tunnel_cancel.write();
            std::mem::replace(&mut *guard, CancellationToken::new())
        };
        old.cancel();
        let old_direct = {
            let mut guard = self.direct_runtime.tunnel_cancel.write();
            std::mem::replace(&mut *guard, CancellationToken::new())
        };
        old_direct.cancel();
    }

    pub async fn stop_and_await(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.listening.store(false, Ordering::Relaxed);
        *self.bound_key.write() = None;
        *self.bound_access_cfg.write() = None;
        self.rotate_fallback_cancel();
        if let Some(cancel) = self.listener_cancel.write().take() {
            cancel.cancel();
        }
        let old_task = self.task.write().take();
        if let Some(task) = old_task {
            task.abort();
            let _ = timeout(Duration::from_millis(500), task).await;
        }
    }

    pub fn snapshot(&self, policy: &SmartRouterPolicy) -> SmartRouterSnapshot {
        let subnets: Vec<String> = self
            .wsl_subnets
            .read()
            .iter()
            .map(Ipv4Subnet::cidr_string)
            .collect();
        SmartRouterSnapshot {
            enabled: policy.enabled,
            listening: self.listening.load(Ordering::Relaxed),
            listen_port: policy.listen_port,
            fallback_mode: policy.fallback_mode,
            allow_wsl_docker_bridge: policy.allow_wsl_docker_bridge,
            lan_share: policy.lan_share,
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            routed_to_line_count: self.routed_to_line_count.load(Ordering::Relaxed),
            routed_to_fallback_count: self.routed_to_fallback_count.load(Ordering::Relaxed),
            routed_to_direct_count: self.routed_to_direct_count.load(Ordering::Relaxed),
            blocked_count: self.blocked_count.load(Ordering::Relaxed),
            wsl_subnets: subnets,
            last_error: self.last_error.read().clone(),
        }
    }
}

pub(crate) struct SmartRouterContext {
    pub policy: Arc<RwLock<SmartRouterPolicy>>,
    pub state: Arc<SmartRouterState>,
    pub lines: Arc<RwLock<HashMap<String, RunningLine>>>,
    pub upstream: Arc<RwLock<UpstreamConfig>>,
    pub router_cancel: CancellationToken,
}

impl SmartRouterContext {
    fn request_policy(&self) -> (SmartRouterPolicy, CancellationToken) {
        // Pair each decision with its original token before any SNI read or outbound dial.
        let policy = self.policy.read();
        let cancel = self.state.fallback_runtime.tunnel_cancel.read().clone();
        (policy.clone(), cancel)
    }

    async fn guard_io<T>(&self, cancel: &CancellationToken, io: impl Future<Output = T>) -> Result<T> {
        tokio::select! {
            biased;
            _ = self.router_cancel.cancelled() => bail!("smart router stopped"),
            _ = cancel.cancelled() => bail!("smart route cancelled"),
            result = io => Ok(result),
        }
    }

    async fn send_initial_bytes(
        &self,
        cancel: &CancellationToken,
        client: &mut TcpStream,
        remote: &mut TcpStream,
        reply: &[u8],
        prefix: &[u8],
    ) -> Result<()> {
        if !reply.is_empty() {
            write_before_relay(client, reply, cancel, Some(&self.router_cancel)).await?;
        }
        if !prefix.is_empty() {
            write_before_relay(remote, prefix, cancel, Some(&self.router_cancel)).await?;
        }
        Ok(())
    }
}

pub(crate) async fn spawn_or_reconcile_smart_router(
    state: Arc<SmartRouterState>,
    policy_lock: Arc<RwLock<SmartRouterPolicy>>,
    lines: Arc<RwLock<HashMap<String, RunningLine>>>,
    upstream: Arc<RwLock<UpstreamConfig>>,
) -> Result<()> {
    let _reconcile_guard = state.reconcile_lock.lock().await;
    let policy = policy_lock.read().clone();
    if !policy.enabled || policy.listen_port == 0 {
        state.stop_and_await().await;
        *state.last_error.write() = None;
        return Ok(());
    }

    if policy.allow_wsl_docker_bridge {
        *state.wsl_subnets.write() = detect_wsl_docker_subnets();
        *state.last_wsl_refresh.write() = Some(Instant::now());
    } else {
        state.wsl_subnets.write().clear();
        *state.last_wsl_refresh.write() = None;
    }

    let bind_host = if policy.lan_share || policy.allow_wsl_docker_bridge {
        "0.0.0.0".to_owned()
    } else {
        "127.0.0.1".to_owned()
    };
    let desired_key = (bind_host.clone(), policy.listen_port);
    let desired_access = (
        policy.allow_wsl_docker_bridge,
        policy.lan_share,
        policy.lan_username.clone(),
        policy.lan_password.clone(),
    );
    if state.listening.load(Ordering::Relaxed)
        && state.bound_key.read().as_ref() == Some(&desired_key)
        && state.bound_access_cfg.read().as_ref() == Some(&desired_access)
    {
        return Ok(());
    }

    state.stop_and_await().await;

    let listener = match TcpListener::bind((bind_host.as_str(), policy.listen_port)).await {
        Ok(l) => l,
        Err(err) => {
            let msg = format!(
                "智能分流总口无法监听 {bind_host}:{} ({err})",
                policy.listen_port
            );
            *state.last_error.write() = Some(msg.clone());
            bail!(msg);
        }
    };

    let my_gen = state.generation.fetch_add(1, Ordering::AcqRel) + 1;
    state.listening.store(true, Ordering::Relaxed);
    *state.last_error.write() = None;
    *state.bound_key.write() = Some(desired_key);
    *state.bound_access_cfg.write() = Some(desired_access);

    let cancel = CancellationToken::new();
    let ctx = Arc::new(SmartRouterContext {
        policy: policy_lock,
        state: Arc::clone(&state),
        lines,
        upstream,
        router_cancel: cancel.clone(),
    });

    let listen_port = policy.listen_port;
    let task_cancel = cancel.clone();
    let task_state = Arc::clone(&state);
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
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                }
                            }
                            continue;
                        }
                    };
                    let conn_ctx = Arc::clone(&ctx);
                    tokio::spawn(async move {
                        handle_smart_inbound(socket, peer_addr, listen_port, conn_ctx).await;
                    });
                }
            }
        }
        if task_state.generation.load(Ordering::Acquire) == my_gen {
            task_state.listening.store(false, Ordering::Relaxed);
        }
    });

    *state.listener_cancel.write() = Some(cancel);
    *state.task.write() = Some(task);
    Ok(())
}

fn check_smart_lan_credentials(policy: &SmartRouterPolicy, user: &str, pass: &str) -> bool {
    let expected_user = policy.lan_username.as_deref().unwrap_or("");
    let expected_pass = policy.lan_password.as_deref().unwrap_or("");
    !expected_user.is_empty()
        && !expected_pass.is_empty()
        && user == expected_user
        && pass == expected_pass
}

fn verify_smart_http_auth(policy: &SmartRouterPolicy, raw_head: &str) -> bool {
    crate::protocol::extract_basic_proxy_credentials(raw_head)
        .is_some_and(|(u, p)| check_smart_lan_credentials(policy, &u, &p))
}

async fn handle_smart_inbound(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    listen_port: u16,
    ctx: Arc<SmartRouterContext>,
) {
    let _ = client.set_nodelay(true);
    let (allow_wsl, lan_share) = {
        let policy = ctx.policy.read();
        (policy.allow_wsl_docker_bridge, policy.lan_share)
    };
    let mut admission = {
        let subnets = ctx.state.wsl_subnets.read();
        classify_peer_admission(peer_addr.ip(), allow_wsl, lan_share, &subnets)
    };
    // Self-heal boot-time empty WSL/Docker subnet list when WSL2 / Docker Desktop starts later.
    if allow_wsl && admission != PeerAdmission::AllowNoAuth && !peer_addr.ip().is_loopback() {
        let should_refresh = ctx
            .state
            .last_wsl_refresh
            .read()
            .is_none_or(|ts| ts.elapsed() >= Duration::from_secs(10));
        if should_refresh {
            *ctx.state.last_wsl_refresh.write() = Some(Instant::now());
            let fresh = detect_wsl_docker_subnets();
            admission = classify_peer_admission(peer_addr.ip(), allow_wsl, lan_share, &fresh);
            *ctx.state.wsl_subnets.write() = fresh;
        }
    }
    let (client_pid, client_process) = if peer_addr.ip().is_loopback() {
        lookup_local_process(peer_addr, listen_port)
    } else if admission == PeerAdmission::AllowNoAuth {
        (None, Some(format!("WSL/Bridge:{}", peer_addr.ip())))
    } else {
        (None, Some(format!("LAN:{}", peer_addr.ip())))
    };

    if admission == PeerAdmission::Reject {
        ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
        let _ = client.shutdown().await;
        return;
    }

    let mut first = [0u8; 1];
    let peek_ok = tokio::select! {
        _ = ctx.router_cancel.cancelled() => false,
        res = timeout(crate::protocol::INBOUND_HANDSHAKE_TIMEOUT, client.peek(&mut first)) => {
            matches!(res, Ok(Ok(_)))
        }
    };
    if !peek_ok {
        return;
    }

    struct ActiveConnGuard(Arc<SmartRouterState>);
    impl Drop for ActiveConnGuard {
        fn drop(&mut self) {
            self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
        }
    }

    let require_auth = admission == PeerAdmission::RequireAuth;
    let is_loopback_peer = peer_addr.ip().is_loopback();
    ctx.state.active_connections.fetch_add(1, Ordering::Relaxed);
    let _active_guard = ActiveConnGuard(Arc::clone(&ctx.state));
    ctx.state.total_connections.fetch_add(1, Ordering::Relaxed);

    if first[0] == 0x05 {
        let _ = handle_smart_socks5(
            client,
            ctx.clone(),
            client_pid,
            client_process,
            require_auth,
            is_loopback_peer,
        )
        .await;
    } else {
        let _ = handle_smart_http(
            client,
            ctx.clone(),
            client_pid,
            client_process,
            require_auth,
            is_loopback_peer,
        )
        .await;
    }
}

async fn handle_smart_socks5(
    mut client: TcpStream,
    ctx: Arc<SmartRouterContext>,
    client_pid: Option<u32>,
    client_process: Option<String>,
    require_auth: bool,
    is_loopback_peer: bool,
) -> Result<()> {
    let (raw_host, is_ip_literal, target_port) = tokio::select! {
        _ = ctx.router_cancel.cancelled() => bail!("smart router cancelled during SOCKS5 handshake"),
        res = timeout(crate::protocol::INBOUND_HANDSHAKE_TIMEOUT, async {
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
                let authed = {
                    let policy = ctx.policy.read();
                    check_smart_lan_credentials(&policy, &user, &pass)
                };
                if !authed {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                    bail!("Smart Router LAN SOCKS5 authentication failed");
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

            let (host, ip_lit) = match req[3] {
                0x01 => {
                    let mut ip = [0u8; 4];
                    client.read_exact(&mut ip).await?;
                    (Ipv4Addr::from(ip).to_string(), true)
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    client.read_exact(&mut len).await?;
                    let mut domain = vec![0u8; len[0] as usize];
                    client.read_exact(&mut domain).await?;
                    let raw_dom = std::str::from_utf8(&domain)
                        .map_err(|_| anyhow::anyhow!("non-UTF8 SOCKS5 domain"))?;
                    match crate::domain_guard::validate_socks_domain(raw_dom) {
                        Ok(valid) => (valid, false),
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
                    (std::net::Ipv6Addr::from(ip).to_string(), true)
                }
                other => bail!("unsupported SOCKS5 atyp {other}"),
            };
            let mut port_buf = [0u8; 2];
            client.read_exact(&mut port_buf).await?;
            Ok::<(String, bool, u16), anyhow::Error>((host, ip_lit, u16::from_be_bytes(port_buf)))
        }) => res.map_err(|_| anyhow::anyhow!("Smart Router SOCKS5 handshake timed out"))??,
    };

    let (mut policy, fallback_cancel) = ctx.request_policy();
    let initial_decision = evaluate_smart_route(&policy, &raw_host, target_port, Utc::now());

    // Speculative SNI peek when client sent a literal IP on a TLS port and either no rule matched
    // or only the heuristic `cn-ipv4` rule matched (explicit IP/CIDR rules pre-empt SNI).
    let should_peek_sni = is_ip_literal
        && (matches!(initial_decision, SmartRouteDecision::Fallback)
            || is_heuristic_cn_ip_decision(&initial_decision))
        && SNI_PEEK_PORTS.contains(&target_port);

    let (effective_host, dial_host, decision, prefix_buf, handshake_reply_sent, via_sni) = if should_peek_sni {
        // RFC 1928 requires REP=0x00 before the client transmits TLS ClientHello.
        // If SNI resolves to a paused/blocked line, we drop the socket immediately with ZERO outbound bytes!
        ctx.guard_io(
            &fallback_cancel,
            client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
        ).await??;
        let (peeked, sni_opt) = ctx
            .guard_io(&fallback_cancel, read_tls_sni_prefix(&mut client))
            .await?;
        // Rules may have changed while waiting for ClientHello. Recheck explicit IP/CIDR priority
        // before SNI, keeping the original cancellation token across strict-mode changes.
        policy = ctx.policy.read().clone();
        let latest = evaluate_smart_route(&policy, &raw_host, target_port, Utc::now());
        if !matches!(latest, SmartRouteDecision::Fallback)
            && !is_heuristic_cn_ip_decision(&latest)
        {
            (raw_host.clone(), raw_host, latest, peeked, true, false)
        } else if let Some(sni) = sni_opt {
            let refined = evaluate_smart_route(&policy, &sni, target_port, Utc::now());
            // Keep `raw_host` as `dial_host` when unmatched (`Fallback`) on real IPs so `--resolve`
            // / `/etc/hosts` keeps working; ALWAYS replace Fake-IP (`198.18.0.0/15`) with real SNI.
            let replace_dial = !matches!(refined, SmartRouteDecision::Fallback)
                || is_fake_ip_host(&raw_host);
            let next_dial = if replace_dial {
                sni.clone()
            } else {
                raw_host
            };
            (sni, next_dial, refined, peeked, true, replace_dial)
        } else {
            (raw_host.clone(), raw_host, latest, peeked, true, false)
        }
    } else {
        (raw_host.clone(), raw_host, initial_decision, Vec::new(), false, false)
    };

    dispatch_smart_route(
        client,
        ctx,
        policy,
        fallback_cancel,
        decision,
        effective_host,
        dial_host,
        target_port,
        "smart-socks5",
        prefix_buf,
        handshake_reply_sent,
        true,
        false,
        is_loopback_peer,
        via_sni,
        client_pid,
        client_process,
    )
    .await
}

fn is_heuristic_cn_ip_decision(d: &SmartRouteDecision) -> bool {
    matches!(d, SmartRouteDecision::DirectDomestic { matched_rule } if matched_rule == "cn-ipv4")
}

fn is_fake_ip_host(raw: &str) -> bool {
    let clean = raw.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = clean.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| {
                let o = v4.octets();
                o[0] == 198 && (o[1] == 18 || o[1] == 19)
            }),
    }
}

async fn handle_smart_http(
    mut client: TcpStream,
    ctx: Arc<SmartRouterContext>,
    client_pid: Option<u32>,
    client_process: Option<String>,
    require_auth: bool,
    is_loopback_peer: bool,
) -> Result<()> {
    let raw_head = tokio::select! {
        _ = ctx.router_cancel.cancelled() => bail!("smart router cancelled during HTTP header read"),
        res = timeout(crate::protocol::INBOUND_HANDSHAKE_TIMEOUT, read_request_header(&mut client)) => {
            res.map_err(|_| anyhow::anyhow!("Smart Router HTTP header read timed out"))??
        }
    };
    let (policy, fallback_cancel) = ctx.request_policy();
    if require_auth && !verify_smart_http_auth(&policy, &raw_head) {
        ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
        let _ = client
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"AnchorIP Smart Router\"\r\nContent-Length: 0\r\n\r\n")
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
            crate::protocol::rewrite_plain_http_request(method, &path_and_query, version, &h, p, lines)
        else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        (h, p, rebuilt.into_bytes())
    };

    let mut policy = policy;
    let initial_decision = evaluate_smart_route(&policy, &target_host, target_port, Utc::now());
    let is_ip_literal = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok();
    let should_peek_sni = is_connect
        && is_ip_literal
        && (matches!(initial_decision, SmartRouteDecision::Fallback)
            || is_heuristic_cn_ip_decision(&initial_decision))
        && SNI_PEEK_PORTS.contains(&target_port);

    let (effective_host, dial_host, decision, final_prefix_buf, handshake_reply_sent, via_sni) =
        if should_peek_sni {
            // RFC 9110 requires 200 Connection Established before client transmits TLS ClientHello.
            // If SNI resolves to a paused/blocked line, we drop the socket immediately with ZERO outbound bytes!
            ctx.guard_io(
                &fallback_cancel,
                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
            )
            .await??;
            let (peeked, sni_opt) = ctx
                .guard_io(&fallback_cancel, read_tls_sni_prefix(&mut client))
                .await?;
            policy = ctx.policy.read().clone();
            let latest = evaluate_smart_route(&policy, &target_host, target_port, Utc::now());
            if !matches!(latest, SmartRouteDecision::Fallback)
                && !is_heuristic_cn_ip_decision(&latest)
            {
                (target_host.clone(), target_host, latest, peeked, true, false)
            } else if let Some(sni) = sni_opt {
                let refined = evaluate_smart_route(&policy, &sni, target_port, Utc::now());
                let replace_dial = !matches!(refined, SmartRouteDecision::Fallback)
                    || is_fake_ip_host(&target_host);
                let next_dial = if replace_dial {
                    sni.clone()
                } else {
                    target_host
                };
                (sni, next_dial, refined, peeked, true, replace_dial)
            } else {
                (target_host.clone(), target_host, latest, peeked, true, false)
            }
        } else {
            (target_host.clone(), target_host, initial_decision, prefix_buf, false, false)
        };

    dispatch_smart_route(
        client,
        ctx,
        policy,
        fallback_cancel,
        decision,
        effective_host,
        dial_host,
        target_port,
        if is_connect { "smart-https" } else { "smart-http" },
        final_prefix_buf,
        handshake_reply_sent,
        false,
        is_connect,
        is_loopback_peer,
        via_sni,
        client_pid,
        client_process,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_smart_route(
    mut client: TcpStream,
    ctx: Arc<SmartRouterContext>,
    policy: SmartRouterPolicy,
    fallback_cancel: CancellationToken,
    decision: SmartRouteDecision,
    effective_host: String,
    dial_host: String,
    target_port: u16,
    inbound_proto: &str,
    prefix_buf: Vec<u8>,
    handshake_reply_sent: bool,
    is_socks: bool,
    is_http_connect: bool,
    is_loopback_peer: bool,
    via_sni: bool,
    client_pid: Option<u32>,
    client_process: Option<String>,
) -> Result<()> {
    let reject_client = |mut s: TcpStream, http_code: &'static [u8], socks_rep: u8| async move {
        if !handshake_reply_sent {
            if is_socks {
                let _ = s
                    .write_all(&[0x05, socks_rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
            } else {
                let _ = s.write_all(http_code).await;
            }
        }
        let _ = s.shutdown().await;
    };

    let reply: &[u8] = if handshake_reply_sent {
        &[]
    } else if is_socks {
        &[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
    } else if is_http_connect {
        b"HTTP/1.1 200 Connection Established\r\n\r\n"
    } else {
        &[]
    };
    let mut effective_reserved_ports = policy.reserved_local_ports.clone();
    if policy.listen_port > 0 {
        effective_reserved_ports.push(policy.listen_port);
    }
    {
        let guard = ctx.lines.read();
        for running in guard.values() {
            if running.spec.local_port > 0 {
                effective_reserved_ports.push(running.spec.local_port);
            }
        }
    }
    effective_reserved_ports.sort_unstable();
    effective_reserved_ports.dedup();

    match decision {
        SmartRouteDecision::LoopReject => {
            ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
            reject_client(
                client,
                b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: loop-guard\r\nContent-Length: 0\r\n\r\n",
                0x02,
            )
            .await;
            Ok(())
        }
        SmartRouteDecision::DirectLoopback => {
            let norm_dial = normalize_target_host(&dial_host);
            let is_unspec = norm_dial
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_unspecified());
            if !is_loopback_peer
                || via_sni
                || is_unspec
                || effective_reserved_ports.contains(&target_port)
                || policy.fallback_mode == SmartFallbackMode::FailClosedBlock
            {
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                reject_client(
                    client,
                    b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: loopback-ssrf-guard\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            }
            let localhost = norm_dial == "localhost" || norm_dial.ends_with(".localhost");
            let host = if localhost { "127.0.0.1" } else { norm_dial.as_str() };
            let connect = |host, seconds| {
                timeout(Duration::from_secs(seconds), TcpStream::connect((host, target_port)))
            };
            let mut connect_res = ctx.guard_io(&fallback_cancel, connect(host, 5)).await?;
            if localhost && !matches!(connect_res, Ok(Ok(_))) {
                connect_res = ctx.guard_io(&fallback_cancel, connect("::1", 3)).await?;
            }
            let Ok(Ok(mut remote)) = connect_res else {
                reject_client(
                    client,
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                    0x05,
                )
                .await;
                return Ok(());
            };
            ctx.send_initial_bytes(&fallback_cancel, &mut client, &mut remote, reply, &prefix_buf)
                .await?;
            tokio::select! {
                biased;
                _ = ctx.router_cancel.cancelled() => {}
                _ = relay_streams_bounded(client, remote, fallback_cancel) => {}
            }
            Ok(())
        }
        SmartRouteDecision::Line { line_id, .. } => {
            // Look up target line IN-PROCESS and release `lines` read lock immediately (Lock Hierarchy invariant).
            let target_line = {
                let guard = ctx.lines.read();
                guard.get(&line_id).map(|running| {
                    (
                        Arc::clone(&running.runtime),
                        running.spec.clone(),
                        running.runtime.tunnel_cancel.read().clone(),
                    )
                })
            };

            let Some((target_rt, target_spec, target_cancel)) = target_line else {
                // FAIL-CLOSED: Bound line is stopped or deleted -> NEVER degrade to fallback!
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                reject_client(
                    client,
                    b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: line-unavailable\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            };

            // FAIL-CLOSED GATE CHECK on target line
            if target_rt.gate_state() != LineGateState::Active {
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                target_rt.blocked_connections.fetch_add(1, Ordering::Relaxed);
                let reason = target_rt
                    .pause_reason
                    .read()
                    .clone()
                    .unwrap_or_else(|| "专线已暂停，智能总口已拦截以防泄漏".to_owned());
                target_rt.record_blocked_target(
                    &target_spec,
                    effective_host,
                    target_port,
                    client_pid,
                    client_process,
                    reason,
                );
                reject_client(
                    client,
                    b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: lock-paused\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            }

            // Per-line Domain Guard check
            let guard_decision = target_rt
                .domain_guard
                .read()
                .evaluate(&target_spec.id, &effective_host);
            if let DomainGuardDecision::Block { reason, .. } = guard_decision {
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                target_rt.blocked_connections.fetch_add(1, Ordering::Relaxed);
                target_rt.record_guard_blocked(
                    &target_spec,
                    effective_host,
                    target_port,
                    client_pid,
                    client_process,
                    reason,
                );
                reject_client(
                    client,
                    b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: domain-guard\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            }

            // LoopGuard check against target line exit/jump AND upstream
            let upstream = ctx.upstream.read().clone();
            let uses_upstream = match target_spec.chain_mode {
                crate::types::ChainMode::Direct => false,
                crate::types::ChainMode::UpstreamChain => true,
                crate::types::ChainMode::JumpChain => target_spec
                    .jump
                    .as_ref()
                    .is_none_or(|j| !is_loopback_host(&normalize_target_host(&j.host))),
            };
            let upstream_loops = uses_upstream
                && (upstream
                    .primary
                    .as_ref()
                    .is_some_and(|p| ensure_no_self_loop(p, &effective_reserved_ports).is_err())
                    || upstream
                        .backup
                        .as_ref()
                        .is_some_and(|b| ensure_no_self_loop(b, &effective_reserved_ports).is_err()));
            if ensure_no_self_loop(&target_spec.exit, &effective_reserved_ports).is_err()
                || target_spec.jump.as_ref().is_some_and(|j| {
                    ensure_no_self_loop(j, &effective_reserved_ports).is_err()
                })
                || upstream_loops
            {
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                reject_client(
                    client,
                    b"HTTP/1.1 508 Loop Detected\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            }

            let conn_id = Uuid::new_v4().to_string();
            let started_at = Utc::now();
            let dial_res = tokio::select! {
                _ = target_cancel.cancelled() => {
                    reject_client(
                        client,
                        b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: lock-paused\r\nContent-Length: 0\r\n\r\n",
                        0x02,
                    ).await;
                    return Ok(());
                }
                _ = ctx.router_cancel.cancelled() => {
                    reject_client(
                        client,
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                        0x02,
                    ).await;
                    return Ok(());
                }
                res = dial_for_line(&target_spec, &upstream, &dial_host, target_port) => res,
            };

            let mut outcome = match dial_res {
                Ok(o) => o,
                Err(err) => {
                    let msg = err.to_string();
                    *target_rt.last_error.write() = Some(msg.clone());
                    target_rt.push_connection(ConnectionRecord {
                        id: conn_id,
                        line_id: target_spec.id.clone(),
                        line_name: target_spec.name.clone(),
                        target_host: effective_host,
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
                    reject_client(
                        client,
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                        0x05,
                    )
                    .await;
                    return Err(err);
                }
            };

            // Re-verify policy & gate state after async dial so rule changes mid-handshake
            // cannot relay a single byte onto the wrong channel.
            let still_allowed = {
                let latest_policy = ctx.policy.read();
                expected_smart_channel(&latest_policy, &effective_host, target_port, Utc::now())
                    .as_deref()
                    == Some(target_spec.id.as_str())
                    && target_rt.gate_state() == LineGateState::Active
            };
            if !still_allowed {
                drop(outcome);
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                reject_client(
                    client,
                    b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: route-changed\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            }

            *target_rt.last_error.write() = None;
            *target_rt.active_upstream.write() = outcome.via_upstream.clone();
            ctx.state
                .routed_to_line_count
                .fetch_add(1, Ordering::Relaxed);

            let initial_up = prefix_buf.len() as u64;
            ctx.send_initial_bytes(&target_cancel, &mut client, &mut outcome.stream, reply, &prefix_buf)
                .await?;

            relay_and_track_with_options(
                client,
                outcome.stream,
                target_rt,
                target_spec,
                conn_id,
                effective_host,
                target_port,
                inbound_proto,
                client_pid,
                client_process,
                outcome.via_upstream,
                started_at,
                target_cancel.child_token(),
                Some(ctx.router_cancel.clone()),
                initial_up,
                None,
            )
            .await;
            Ok(())
        }
        SmartRouteDecision::DirectDomestic { .. } => {
            let direct_spec = direct_domestic_line_spec(policy.listen_port);
            if policy.fallback_mode == SmartFallbackMode::FailClosedBlock {
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                ctx.state.direct_runtime.record_blocked_target(
                    &direct_spec,
                    effective_host,
                    target_port,
                    client_pid,
                    client_process,
                    "智能总口严格白名单模式：未命中固定专线已拦截（含国内直连域）".to_owned(),
                );
                reject_client(
                    client,
                    b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: smart-strict-unmatched\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            }
            let conn_id = Uuid::new_v4().to_string();
            let started_at = Utc::now();
            let dial_res = tokio::select! {
                biased;
                _ = fallback_cancel.cancelled() => return Ok(()),
                _ = ctx.router_cancel.cancelled() => {
                    reject_client(
                        client,
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                        0x02,
                    ).await;
                    return Ok(());
                }
                res = dial_direct_only(
                    &effective_reserved_ports,
                    &dial_host,
                    target_port,
                    is_loopback_peer && !via_sni,
                ) => res,
            };

            let mut outcome = match dial_res {
                Ok(o) => o,
                Err(err) => {
                    let msg = err.to_string();
                    ctx.state.direct_runtime.push_connection(ConnectionRecord {
                        id: conn_id,
                        line_id: SMART_DIRECT_DOMESTIC_LINE_ID.to_owned(),
                        line_name: SMART_DIRECT_DOMESTIC_LINE_NAME.to_owned(),
                        target_host: effective_host,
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
                        via_upstream: Some("direct-domestic".to_owned()),
                        error: Some(msg),
                    });
                    reject_client(
                        client,
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                        0x05,
                    )
                    .await;
                    return Err(err);
                }
            };

            let still_direct = {
                let latest_policy = ctx.policy.read();
                expected_smart_channel(&latest_policy, &effective_host, target_port, Utc::now())
                    .as_deref()
                    == Some(SMART_DIRECT_DOMESTIC_LINE_ID)
            };
            if !still_direct {
                drop(outcome);
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                reject_client(
                    client,
                    b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: route-changed\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            }

            ctx.state
                .routed_to_direct_count
                .fetch_add(1, Ordering::Relaxed);
            let initial_up = prefix_buf.len() as u64;
            ctx.send_initial_bytes(&fallback_cancel, &mut client, &mut outcome.stream, reply, &prefix_buf)
                .await?;

            relay_and_track_with_options(
                client,
                outcome.stream,
                Arc::clone(&ctx.state.direct_runtime),
                direct_spec,
                conn_id,
                effective_host,
                target_port,
                inbound_proto,
                client_pid,
                client_process,
                outcome.via_upstream,
                started_at,
                fallback_cancel.child_token(),
                Some(ctx.router_cancel.clone()),
                initial_up,
                None,
            )
            .await;
            Ok(())
        }
        SmartRouteDecision::BypassHeavy { .. } | SmartRouteDecision::Fallback => {
            if policy.fallback_mode == SmartFallbackMode::FailClosedBlock {
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                let fallback_spec = fallback_line_spec(policy.listen_port);
                ctx.state.fallback_runtime.record_blocked_target(
                    &fallback_spec,
                    effective_host,
                    target_port,
                    client_pid,
                    client_process,
                    "智能总口严格白名单模式：未命中固定专线已拦截（含省流排除域）".to_owned(),
                );
                reject_client(
                    client,
                    b"HTTP/1.1 403 Forbidden\r\nX-AnchorIP-Block: smart-strict-unmatched\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            }

            let upstream = ctx.upstream.read().clone();
            let conn_id = Uuid::new_v4().to_string();
            let started_at = Utc::now();
            let fallback_spec = fallback_line_spec(policy.listen_port);
            let dial_res = tokio::select! {
                biased;
                _ = fallback_cancel.cancelled() => return Ok(()),
                _ = ctx.router_cancel.cancelled() => {
                    reject_client(
                        client,
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                        0x02,
                    ).await;
                    return Ok(());
                }
                res = dial_upstream_or_direct(
                    &upstream,
                    &effective_reserved_ports,
                    &dial_host,
                    target_port,
                    is_loopback_peer && !via_sni,
                ) => res,
            };

            let mut outcome = match dial_res {
                Ok(o) => o,
                Err(err) => {
                    let msg = err.to_string();
                    ctx.state.fallback_runtime.push_connection(ConnectionRecord {
                        id: conn_id,
                        line_id: SMART_FALLBACK_LINE_ID.to_owned(),
                        line_name: SMART_FALLBACK_LINE_NAME.to_owned(),
                        target_host: effective_host,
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
                    reject_client(
                        client,
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                        0x05,
                    )
                    .await;
                    return Err(err);
                }
            };

            let still_fallback = {
                let latest_policy = ctx.policy.read();
                expected_smart_channel(&latest_policy, &effective_host, target_port, Utc::now())
                    .as_deref()
                    == Some(SMART_FALLBACK_LINE_ID)
            };
            if !still_fallback {
                drop(outcome);
                ctx.state.blocked_count.fetch_add(1, Ordering::Relaxed);
                reject_client(
                    client,
                    b"HTTP/1.1 503 Service Unavailable\r\nX-AnchorIP-Block: route-changed\r\nContent-Length: 0\r\n\r\n",
                    0x02,
                )
                .await;
                return Ok(());
            }

            ctx.state
                .routed_to_fallback_count
                .fetch_add(1, Ordering::Relaxed);
            let initial_up = prefix_buf.len() as u64;
            ctx.send_initial_bytes(&fallback_cancel, &mut client, &mut outcome.stream, reply, &prefix_buf)
                .await?;

            relay_and_track_with_options(
                client,
                outcome.stream,
                Arc::clone(&ctx.state.fallback_runtime),
                fallback_spec,
                conn_id,
                effective_host,
                target_port,
                inbound_proto,
                client_pid,
                client_process,
                outcome.via_upstream,
                started_at,
                fallback_cancel.child_token(),
                Some(ctx.router_cancel.clone()),
                initial_up,
                None,
            )
            .await;
            Ok(())
        }
    }
}

fn fallback_line_spec(port: u16) -> LineSpec {
    LineSpec {
        id: SMART_FALLBACK_LINE_ID.to_owned(),
        name: SMART_FALLBACK_LINE_NAME.to_owned(),
        local_port: port,
        enabled: true,
        chain_mode: crate::types::ChainMode::Direct,
        jump: None,
        exit: crate::types::ProxyEndpoint {
            protocol: crate::types::ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: 0,
            username: None,
            password: None,
        },
        lan_share: false,
        lan_username: None,
        lan_password: None,
    }
}

fn direct_domestic_line_spec(port: u16) -> LineSpec {
    LineSpec {
        id: SMART_DIRECT_DOMESTIC_LINE_ID.to_owned(),
        name: SMART_DIRECT_DOMESTIC_LINE_NAME.to_owned(),
        local_port: port,
        enabled: true,
        chain_mode: crate::types::ChainMode::Direct,
        jump: None,
        exit: crate::types::ProxyEndpoint {
            protocol: crate::types::ProxyProtocol::Http,
            host: "127.0.0.1".to_owned(),
            port: 0,
            username: None,
            password: None,
        },
        lan_share: false,
        lan_username: None,
        lan_password: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_evaluation_enforces_priority_loopguard_and_temp_expiry() {
        let now = Utc::now();
        let policy = SmartRouterPolicy {
            enabled: true,
            listen_port: 18100,
            fallback_mode: SmartFallbackMode::UpstreamOrDirect,
            bypass_heavy_domains: true,
            bypass_domains: vec!["cdn.custom-update.net".to_owned()],
            routes: vec![
                SmartRouteRule {
                    pattern: "claude.ai".to_owned(),
                    line_id: "us-line".to_owned(),
                    is_temp_override: false,
                    expires_at: None,
                },
                SmartRouteRule {
                    pattern: "160.79.104.0/23".to_owned(),
                    line_id: "us-line".to_owned(),
                    is_temp_override: false,
                    expires_at: None,
                },
            ],
            temp_overrides: vec![
                SmartRouteRule {
                    pattern: "claude.ai".to_owned(),
                    line_id: "jp-temp".to_owned(),
                    is_temp_override: true,
                    expires_at: Some(now + chrono::Duration::minutes(10)),
                },
                SmartRouteRule {
                    pattern: "expired.example.com".to_owned(),
                    line_id: "jp-temp".to_owned(),
                    is_temp_override: true,
                    expires_at: Some(now - chrono::Duration::seconds(1)),
                },
            ],
            reserved_local_ports: vec![18100, 18101, 18199],
            ..SmartRouterPolicy::default()
        };

        // Self-loop to reserved proxy port rejected
        assert_eq!(
            evaluate_smart_route(&policy, "127.0.0.1", 18100, now),
            SmartRouteDecision::LoopReject
        );
        assert_eq!(
            evaluate_smart_route(&policy, "localhost", 18101, now),
            SmartRouteDecision::LoopReject
        );
        // Non-proxy localhost dev server allowed direct
        assert_eq!(
            evaluate_smart_route(&policy, "127.0.0.1", 3000, now),
            SmartRouteDecision::DirectLoopback
        );
        // Active temporary override wins over static rule
        assert_eq!(
            evaluate_smart_route(&policy, "api.claude.ai", 443, now),
            SmartRouteDecision::Line {
                line_id: "jp-temp".to_owned(),
                matched_rule: "claude.ai".to_owned(),
                is_temp: true,
            }
        );
        // Expired temp override is ignored
        assert_eq!(
            evaluate_smart_route(&policy, "expired.example.com", 443, now),
            SmartRouteDecision::Fallback
        );
        // IPv4 CIDR rule matches
        assert_eq!(
            evaluate_smart_route(&policy, "160.79.105.9", 443, now),
            SmartRouteDecision::Line {
                line_id: "us-line".to_owned(),
                matched_rule: "160.79.104.0/23".to_owned(),
                is_temp: false,
            }
        );
        // Heavy update domain goes to BypassHeavy
        assert!(matches!(
            evaluate_smart_route(&policy, "dl.google.com", 443, now),
            SmartRouteDecision::BypassHeavy { .. }
        ));
        assert!(matches!(
            evaluate_smart_route(&policy, "s1.cdn.custom-update.net", 443, now),
            SmartRouteDecision::BypassHeavy { .. }
        ));
    }

    #[test]
    fn peer_admission_restricts_wsl_bridge_to_exact_subnet() {
        let wsl_subnets = vec![Ipv4Subnet {
            network: Ipv4Addr::new(172, 24, 160, 0),
            mask: Ipv4Addr::new(255, 255, 240, 0),
            prefix_len: 20,
            label: "vEthernet (WSL)".to_owned(),
        }];

        // Loopback always allowed without auth
        assert_eq!(
            classify_peer_admission(IpAddr::V4(Ipv4Addr::LOCALHOST), false, false, &wsl_subnets),
            PeerAdmission::AllowNoAuth
        );
        // Inside exact WSL virtual subnet -> allowed when WSL bridge is enabled
        assert_eq!(
            classify_peer_admission(
                IpAddr::V4(Ipv4Addr::new(172, 24, 165, 12)),
                true,
                false,
                &wsl_subnets
            ),
            PeerAdmission::AllowNoAuth
        );
        // Another 172.x.x.x subnet (e.g. corporate / hotel Wi-Fi) MUST be rejected!
        assert_eq!(
            classify_peer_admission(
                IpAddr::V4(Ipv4Addr::new(172, 16, 10, 5)),
                true,
                false,
                &wsl_subnets
            ),
            PeerAdmission::Reject
        );
        // Regular LAN peer requires auth when lan_share is on, rejected when off
        assert_eq!(
            classify_peer_admission(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                true,
                true,
                &wsl_subnets
            ),
            PeerAdmission::RequireAuth
        );
        assert_eq!(
            classify_peer_admission(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                true,
                false,
                &wsl_subnets
            ),
            PeerAdmission::Reject
        );
    }

    #[test]
    fn unspecified_ips_are_classified_as_loopback_for_ssrf_and_loopguard() {
        let now = Utc::now();
        let policy = SmartRouterPolicy {
            enabled: true,
            listen_port: 18100,
            reserved_local_ports: vec![18100, 18101, 18199],
            ..SmartRouterPolicy::default()
        };
        assert_eq!(
            evaluate_smart_route(&policy, "0.0.0.0", 18199, now),
            SmartRouteDecision::LoopReject
        );
        assert_eq!(
            evaluate_smart_route(&policy, "::", 18100, now),
            SmartRouteDecision::LoopReject
        );
        assert_eq!(
            evaluate_smart_route(&policy, "0.0.0.0", 19222, now),
            SmartRouteDecision::DirectLoopback
        );
    }

    #[tokio::test]
    async fn route_added_during_sni_read_blocks_fallback_before_dial() {
        use crate::types::{ProxyEndpoint, ProxyProtocol};
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = TcpListener::bind(("127.0.0.1", 0)).await.unwrap().local_addr().unwrap().port();
        let manager = crate::manager::GatewayManager::new();
        let mut proxy = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".into(),
            port: upstream.local_addr().unwrap().port(),
            username: None,
            password: None,
        };
        manager.set_upstream(UpstreamConfig { primary: Some(proxy.clone()), backup: None });
        manager.sync_smart_router(SmartRouterPolicy {
            enabled: true,
            listen_port: port,
            ..SmartRouterPolicy::default()
        }).await.unwrap();
        proxy.protocol = ProxyProtocol::Socks5;
        proxy.port = port;
        timeout(Duration::from_secs(5), async {
            let mut client = crate::dial::dial_hops(&[proxy], "10.0.0.1", 443).await.unwrap();
            let rule = SmartRouteRule {
                pattern: "pending.test".into(),
                line_id: "stopped".into(),
                is_temp_override: false,
                expires_at: None,
            };
            manager.update_smart_router_rules_in_place(vec![rule], vec![], false, vec![], true, vec![], vec![port]);
            client.write_all(&crate::sni::build_test_client_hello("pending.test")).await.unwrap();
            tokio::select! {
                _ = upstream.accept() => panic!("stale policy dialed the fallback"),
                closed = client.read_u8() => assert!(closed.is_err()),
            }
            assert_eq!(manager.smart_router_snapshot().blocked_count, 1);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn strict_switch_cancels_pending_dial_and_live_fallback_and_loopback() {
        use crate::types::{ProxyEndpoint, ProxyProtocol};
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let loopback = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = TcpListener::bind(("127.0.0.1", 0)).await.unwrap().local_addr().unwrap().port();
        let manager = crate::manager::GatewayManager::new();
        manager.set_upstream(UpstreamConfig {
            primary: Some(ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: upstream.local_addr().unwrap().port(),
                username: None,
                password: None,
            }),
            backup: None,
        });
        let mut policy = SmartRouterPolicy {
            enabled: true,
            listen_port: port,
            reserved_local_ports: vec![port],
            ..SmartRouterPolicy::default()
        };
        manager.sync_smart_router(policy.clone()).await.unwrap();
        timeout(Duration::from_secs(5), async {
            let mut active = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            active.write_all(b"CONNECT active.test:443 HTTP/1.1\r\n\r\n").await.unwrap();
            let (mut peer, _) = upstream.accept().await.unwrap();
            read_request_header(&mut peer).await.unwrap();
            peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            assert!(read_request_header(&mut active).await.unwrap().starts_with("HTTP/1.1 200"));

            let mut direct = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let req = format!("CONNECT {} HTTP/1.1\r\n\r\n", loopback.local_addr().unwrap());
            direct.write_all(req.as_bytes()).await.unwrap();
            let (mut local, _) = loopback.accept().await.unwrap();
            assert!(read_request_header(&mut direct).await.unwrap().starts_with("HTTP/1.1 200"));

            // Hold CONNECT open so the policy change deterministically races the pending dial.
            let mut waiting = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            waiting.write_all(b"GET http://pending.test/ HTTP/1.1\r\nHost: pending.test\r\n\r\n").await.unwrap();
            let (mut pending, _) = upstream.accept().await.unwrap();
            assert!(read_request_header(&mut pending).await.unwrap().starts_with("CONNECT pending.test:80 "));

            // The speculative SOCKS reply is sent before the router can inspect the ClientHello.
            let socks = ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".to_owned(),
                port,
                username: None,
                password: None,
            };
            let mut sni = crate::dial::dial_hops(&[socks], "10.0.0.1", 443).await.unwrap();
            policy.fallback_mode = SmartFallbackMode::FailClosedBlock;
            manager.sync_smart_router(policy.clone()).await.unwrap();
            // Reopening must not restore any in-flight request from the old policy.
            policy.fallback_mode = SmartFallbackMode::UpstreamOrDirect;
            manager.sync_smart_router(policy).await.unwrap();
            for socket in [
                &mut pending, &mut waiting, &mut peer, &mut active, &mut local, &mut direct, &mut sni,
            ] {
                assert_eq!(socket.read(&mut [0u8; 1]).await.unwrap(), 0);
            }
            assert_eq!(manager.smart_router_snapshot().routed_to_fallback_count, 1);
            assert!(manager.recent_connections(8).iter().all(|c| !c.active));
        }).await.expect("policy switch should close sockets without waiting for upstream");
        manager.shutdown_all();
    }

    #[tokio::test]
    async fn fail_closed_smart_router_blocks_loopback_and_bypass_heavy() {
        let manager = crate::manager::GatewayManager::new();
        let port = {
            let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            probe.local_addr().unwrap().port()
        };
        let policy = SmartRouterPolicy {
            enabled: true,
            listen_port: port,
            fallback_mode: SmartFallbackMode::FailClosedBlock,
            bypass_heavy_domains: true,
            reserved_local_ports: vec![port],
            ..SmartRouterPolicy::default()
        };
        manager.sync_smart_router(policy).await.unwrap();

        // Attempt HTTP CONNECT to a heavy-bypass domain -> MUST be 403 blocked under FailClosedBlock!
        let mut s1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s1.write_all(b"CONNECT dl.google.com:443 HTTP/1.1\r\nHost: dl.google.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf1 = [0u8; 256];
        let n1 = s1.read(&mut buf1).await.unwrap();
        let resp1 = String::from_utf8_lossy(&buf1[..n1]);
        assert!(resp1.starts_with("HTTP/1.1 403"), "expected 403 for BypassHeavy under FailClosedBlock, got: {resp1}");

        // Attempt HTTP CONNECT to localhost non-reserved port -> MUST be 403 blocked under FailClosedBlock!
        let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s2.write_all(b"CONNECT 127.0.0.1:19222 HTTP/1.1\r\nHost: 127.0.0.1:19222\r\n\r\n")
            .await
            .unwrap();
        let mut buf2 = [0u8; 256];
        let n2 = s2.read(&mut buf2).await.unwrap();
        let resp2 = String::from_utf8_lossy(&buf2[..n2]);
        assert!(resp2.starts_with("HTTP/1.1 403"), "expected 403 for DirectLoopback under FailClosedBlock, got: {resp2}");

        manager.shutdown_all();
    }

    #[test]
    fn explicit_fixed_route_always_beats_domestic_direct_and_qq_routes_direct() {
        let now = Utc::now();
        let policy = SmartRouterPolicy {
            enabled: true,
            listen_port: 18100,
            fallback_mode: SmartFallbackMode::FailClosedBlock,
            bypass_domestic_direct: true,
            routes: vec![SmartRouteRule {
                pattern: "special.qq.com".to_owned(),
                line_id: "us-line".to_owned(),
                is_temp_override: false,
                expires_at: None,
            }],
            reserved_local_ports: vec![18100, 18101, 18199],
            ..SmartRouterPolicy::default()
        };
        assert_eq!(
            evaluate_smart_route(&policy, "www.qq.com", 443, now),
            SmartRouteDecision::DirectDomestic {
                matched_rule: "qq.com".to_owned()
            }
        );
        assert_eq!(
            evaluate_smart_route(&policy, "special.qq.com", 443, now),
            SmartRouteDecision::Line {
                line_id: "us-line".to_owned(),
                matched_rule: "special.qq.com".to_owned(),
                is_temp: false,
            }
        );
        let disabled_domestic = SmartRouterPolicy {
            bypass_domestic_direct: false,
            ..policy.clone()
        };
        assert_eq!(
            evaluate_smart_route(&disabled_domestic, "www.qq.com", 443, now),
            SmartRouteDecision::Fallback
        );
        // Built-in 115cdn.net routes DirectDomestic when bypass_domestic_direct is enabled
        assert_eq!(
            evaluate_smart_route(&policy, "dl.115cdn.net", 443, now),
            SmartRouteDecision::DirectDomestic {
                matched_rule: "115cdn.net".to_owned()
            }
        );
        // Explicit user direct_domains works even when bypass_domestic_direct is false
        let custom_direct = SmartRouterPolicy {
            bypass_domestic_direct: false,
            direct_domains: vec!["dl.115cdn.net".to_owned(), "custom-direct.example.com".to_owned()],
            ..policy
        };
        assert_eq!(
            evaluate_smart_route(&custom_direct, "dl.115cdn.net", 443, now),
            SmartRouteDecision::DirectDomestic {
                matched_rule: "dl.115cdn.net".to_owned()
            }
        );
        assert_eq!(
            evaluate_smart_route(&custom_direct, "cdn.custom-direct.example.com", 443, now),
            SmartRouteDecision::DirectDomestic {
                matched_rule: "custom-direct.example.com".to_owned()
            }
        );
    }

    #[tokio::test]
    async fn fail_closed_block_rejects_domestic_direct_and_specificity_orders_routes() {
        let now = Utc::now();
        let policy_spec = SmartRouterPolicy {
            routes: vec![
                SmartRouteRule {
                    pattern: "amazon.com".to_owned(),
                    line_id: "line-retail".to_owned(),
                    is_temp_override: false,
                    expires_at: None,
                },
                SmartRouteRule {
                    pattern: "aws.amazon.com".to_owned(),
                    line_id: "line-aws".to_owned(),
                    is_temp_override: false,
                    expires_at: None,
                },
            ],
            ..SmartRouterPolicy::default()
        };
        assert_eq!(
            evaluate_smart_route(&policy_spec, "console.aws.amazon.com", 443, now),
            SmartRouteDecision::Line {
                line_id: "line-aws".to_owned(),
                matched_rule: "aws.amazon.com".to_owned(),
                is_temp: false,
            }
        );
        assert_eq!(
            evaluate_smart_route(&policy_spec, "www.amazon.com", 443, now),
            SmartRouteDecision::Line {
                line_id: "line-retail".to_owned(),
                matched_rule: "amazon.com".to_owned(),
                is_temp: false,
            }
        );

        // FailClosedBlock must reject DirectDomestic (qq.com / .cn) with HTTP 403
        let port = TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let manager = crate::manager::GatewayManager::new();
        manager
            .sync_smart_router(SmartRouterPolicy {
                enabled: true,
                listen_port: port,
                fallback_mode: SmartFallbackMode::FailClosedBlock,
                bypass_domestic_direct: true,
                reserved_local_ports: vec![port],
                ..SmartRouterPolicy::default()
            })
            .await
            .unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(b"CONNECT www.qq.com:443 HTTP/1.1\r\nHost: www.qq.com:443\r\n\r\n")
            .await
            .unwrap();
        let resp = read_request_header(&mut client).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"), "expected 403, got: {resp}");
        assert_eq!(manager.smart_router_snapshot().blocked_count, 1);
    }

    #[tokio::test]
    async fn http_connect_ip_literal_peeks_sni_and_blocks_paused_line_over_cn_ip() {
        let port = TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let manager = crate::manager::GatewayManager::new();
        manager
            .sync_smart_router(SmartRouterPolicy {
                enabled: true,
                listen_port: port,
                bypass_domestic_direct: true,
                reserved_local_ports: vec![port],
                routes: vec![SmartRouteRule {
                    pattern: "locked.qq.com".to_owned(),
                    line_id: "missing-paused-line".to_owned(),
                    is_temp_override: false,
                    expires_at: None,
                }],
                ..SmartRouterPolicy::default()
            })
            .await
            .unwrap();
        // 113.96.10.10 matches heuristic cn-ipv4; SNI `locked.qq.com` MUST preempt it & fail closed.
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(b"CONNECT 113.96.10.10:443 HTTP/1.1\r\nHost: 113.96.10.10:443\r\n\r\n")
            .await
            .unwrap();
        let hdr = read_request_header(&mut client).await.unwrap();
        assert!(hdr.starts_with("HTTP/1.1 200"));
        client
            .write_all(&crate::sni::build_test_client_hello("locked.qq.com"))
            .await
            .unwrap();
        let mut b = [0u8; 1];
        let n = timeout(Duration::from_secs(2), client.read(&mut b))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "blocked SNI tunnel must close with zero outbound bytes");
        assert_eq!(manager.smart_router_snapshot().blocked_count, 1);
        assert!(is_fake_ip_host("198.18.0.209"));
        assert!(!is_fake_ip_host("119.29.29.29"));
    }

    #[test]
    fn unified_tier2_specificity_and_canonical_cidr_tie_break() {
        let now = Utc::now();
        // #1: More-specific fixed-IP subdomain beats broader parent direct_domains even with bypass_domestic_direct=false
        let policy = SmartRouterPolicy {
            bypass_domestic_direct: false,
            direct_domains: vec!["example.com".to_owned()],
            routes: vec![
                SmartRouteRule {
                    pattern: "sub.example.com".to_owned(),
                    line_id: "line-fixed".to_owned(),
                    is_temp_override: false,
                    expires_at: None,
                },
                SmartRouteRule {
                    pattern: "example.com".to_owned(),
                    line_id: "line-parent".to_owned(),
                    is_temp_override: false,
                    expires_at: None,
                },
            ],
            ..SmartRouterPolicy::default()
        };
        assert_eq!(
            evaluate_smart_route(&policy, "sub.example.com", 443, now),
            SmartRouteDecision::Line {
                line_id: "line-fixed".to_owned(),
                matched_rule: "sub.example.com".to_owned(),
                is_temp: false,
            }
        );
        // Equal-specificity custom direct still wins over equal-specificity fixed rule
        assert_eq!(
            evaluate_smart_route(&policy, "example.com", 443, now),
            SmartRouteDecision::DirectDomestic {
                matched_rule: "example.com".to_owned(),
            }
        );

        // #6: IPv4 CIDR host bits are masked before tie-breaking -> original index 0 wins deterministically
        let cidr_policy = SmartRouterPolicy {
            routes: vec![
                SmartRouteRule {
                    pattern: "203.0.113.100/24".to_owned(),
                    line_id: "line-a".to_owned(),
                    is_temp_override: false,
                    expires_at: None,
                },
                SmartRouteRule {
                    pattern: "203.0.113.0/24".to_owned(),
                    line_id: "line-b".to_owned(),
                    is_temp_override: false,
                    expires_at: None,
                },
            ],
            ..SmartRouterPolicy::default()
        };
        assert_eq!(
            evaluate_smart_route(&cidr_policy, "203.0.113.42", 443, now),
            SmartRouteDecision::Line {
                line_id: "line-a".to_owned(),
                matched_rule: "203.0.113.0/24".to_owned(),
                is_temp: false,
            }
        );
    }

    #[tokio::test]
    async fn live_fallback_tunnel_is_severed_when_route_rebinds_to_paused_line() {
        use crate::types::{ProxyEndpoint, ProxyProtocol};
        let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let sr_port = TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let manager = crate::manager::GatewayManager::new();
        manager.set_upstream(UpstreamConfig {
            primary: Some(ProxyEndpoint {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_owned(),
                port: upstream.local_addr().unwrap().port(),
                username: None,
                password: None,
            }),
            backup: None,
        });
        manager
            .sync_smart_router(SmartRouterPolicy {
                enabled: true,
                listen_port: sr_port,
                bypass_domestic_direct: false,
                fallback_mode: SmartFallbackMode::UpstreamOrDirect,
                reserved_local_ports: vec![sr_port],
                ..SmartRouterPolicy::default()
            })
            .await
            .unwrap();

        let mut client = TcpStream::connect(("127.0.0.1", sr_port)).await.unwrap();
        client
            .write_all(b"CONNECT rebind.test:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let (mut peer, _) = upstream.accept().await.unwrap();
        assert!(read_request_header(&mut peer).await.unwrap().starts_with("CONNECT rebind.test:443 "));
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        assert!(read_request_header(&mut client).await.unwrap().starts_with("HTTP/1.1 200"));

        // Confirm initial Fallback tunnel passes bytes bidirectionally before rebind
        client.write_all(b"ping").await.unwrap();
        let mut req_buf = [0u8; 4];
        timeout(Duration::from_secs(2), peer.read_exact(&mut req_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&req_buf, b"ping");
        peer.write_all(b"pong").await.unwrap();
        let mut reply_buf = [0u8; 4];
        timeout(Duration::from_secs(2), client.read_exact(&mut reply_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply_buf, b"pong");

        // Rebind rebind.test to a missing/paused fixed line -> active Fallback tunnel MUST be killed!
        manager.update_smart_router_rules_in_place(
            vec![SmartRouteRule {
                pattern: "rebind.test".to_owned(),
                line_id: "paused-line".to_owned(),
                is_temp_override: false,
                expires_at: None,
            }],
            vec![],
            false,
            vec![],
            false,
            vec![],
            vec![sr_port],
        );

        let mut c_after = [0u8; 1];
        let mut p_after = [0u8; 1];
        match timeout(Duration::from_secs(2), client.read(&mut c_after)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!("expected severed client tunnel after route rebind, got: {other:?}"),
        }
        match timeout(Duration::from_secs(2), peer.read(&mut p_after)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!("expected severed upstream peer after route rebind, got: {other:?}"),
        }
        manager.shutdown_all();
    }
}
