use crate::model::{FixedLineConfig, GuardEvent, ProbeReport, ProtectionMode};
use anchor_gateway::{ChainMode, GatewayManager, LineGateState, LineSpec};
use chrono::Utc;
use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const SECONDARY_INTEL_TTL: Duration = Duration::from_secs(24 * 3600);
type SecondaryIntelEntry = (Instant, u8, String);

fn secondary_intel_cache() -> &'static RwLock<HashMap<String, SecondaryIntelEntry>> {
    static CACHE: OnceLock<RwLock<HashMap<String, SecondaryIntelEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Generates official build attestation headers for `api.anchor-ip.cc/api/v1/ip-intel`.
/// Official release builds inject `ANCHORIP_OFFICIAL_BUILD_KEY` at compile time in CI so third-party
/// forks / modified binaries cannot freeload the cloud 5-point residential risk intelligence quota.
pub fn build_intel_attestation_headers(
    ip: &str,
    now_unix: i64,
    build_secret: Option<&str>,
) -> Vec<(&'static str, String)> {
    let version = env!("CARGO_PKG_VERSION");
    let mut headers = vec![("X-AnchorIP-Version", version.to_owned())];
    if let Some(secret) = build_secret.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes())
    {
        let payload = format!("v1:ip-intel:{ip}:{now_unix}");
        mac.update(payload.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        headers.push(("X-AnchorIP-Build", "official".to_owned()));
        headers.push(("X-AnchorIP-Timestamp", now_unix.to_string()));
        headers.push(("X-AnchorIP-Signature", sig));
    } else {
        headers.push(("X-AnchorIP-Build", "community".to_owned()));
    }
    headers
}

/// Translates low-level socket/SOCKS5/HTTP errors into clear, actionable human guidance.
pub fn humanize_probe_error(raw: &str, chain_mode: ChainMode) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("407") || lower.contains("认证被拒绝") || lower.contains("auth") {
        return "住宅代理账号或密码不正确，请检查是否多复制了空格，或在「编辑」中核对账密".to_owned();
    }
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("超时") {
        return match chain_mode {
            ChainMode::Direct => {
                "直连代理超时：若你在国内网络，请切换为「常规两跳」；若在海外请核对代理 IP 是否在线".to_owned()
            }
            ChainMode::UpstreamChain => {
                "连接超时：请先确认本机上网通道畅通，或核对住宅 IP 是否过期 / 需要改为「固定跳板三跳」".to_owned()
            }
            ChainMode::JumpChain => {
                "三跳连接超时：请检查跳板机 (Jump VPS) 是否在线，以及跳板 IP 是否已加入住宅 IP 白名单".to_owned()
            }
        };
    }
    if lower.contains("connection refused")
        || lower.contains("os error 10061")
        || lower.contains("首跳")
        || lower.contains("未配置上游")
    {
        return match chain_mode {
            ChainMode::UpstreamChain => {
                "本机上网通道未开启或端口变化：请先开启本地上游代理网关并点上方「重新检测」，若在海外请切换为「直连模式」".to_owned()
            }
            _ => "无法连接目标代理端口，请检查服务器 IP、端口号是否填写正确".to_owned(),
        };
    }
    if lower.contains("reply=0x05") || lower.contains("reply=0x02") || lower.contains("502") {
        return "代理服务器拒绝连接：请检查住宅 IP 是否到期、余额不足，或该 IP 要求绑定白名单（需切换为三跳模式）".to_owned();
    }
    format!("固定出口暂时无法连通（请核对连接方式及代理账密）：{raw}")
}

const IP_INTEL_ENDPOINT: &str = "https://api.anchor-ip.cc/api/v1/ip-intel";
const IP_ECHO_ENDPOINT: &str = "https://api.anchor-ip.cc/api/v1/ip-echo";

#[derive(Debug, Clone)]
pub struct SentinelOutcome {
    pub ok: bool,
    pub exit_ip: Option<String>,
    pub country_code: Option<String>,
    pub latency_ms: Option<u64>,
    pub drifted: bool,
    pub lock_triggered: bool,
    pub lock_message: Option<String>,
    pub checked_at: chrono::DateTime<Utc>,
    pub event: Option<GuardEvent>,
}

fn collect_unique_ips(candidates: &[Option<&str>]) -> Vec<String> {
    let mut unique = Vec::new();
    for raw in candidates.iter().flatten() {
        let trimmed = raw.trim();
        if trimmed.parse::<std::net::IpAddr>().is_ok()
            && !unique.iter().any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            unique.push(trimmed.to_owned());
        }
    }
    unique
}

/// Requires positive verification of the active lock policy before releasing a zero-vacuum
/// `Verifying` preflight gate back to `Active`:
/// - `ExactIpLock`: must match `locked_ip` when set, or come from a full multi-witness probe
///   when `locked_ip` is not initialized yet (preventing single-source sentinel bypass).
/// - `RegionLock`: must have a non-empty `observed_country_code` matching `locked_country_code`
///   (or a full multi-witness probe with a non-empty country code when initializing baseline).
/// - `AlertOnly`: any non-empty live `observed_ip` releases `Verifying`.
pub(crate) fn can_release_verifying_gate(
    line: &FixedLineConfig,
    observed_ip: Option<&str>,
    observed_country_code: Option<&str>,
    rotation_detected: bool,
    lock_triggered: bool,
    full_multi_witness: bool,
) -> bool {
    if lock_triggered || rotation_detected {
        return false;
    }
    let Some(ip) = observed_ip.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    match line.protection_mode {
        ProtectionMode::AlertOnly => true,
        ProtectionMode::ExactIpLock => {
            match line
                .locked_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(expected_ip) => expected_ip.eq_ignore_ascii_case(ip),
                None => full_multi_witness,
            }
        }
        ProtectionMode::RegionLock => {
            let Some(actual_cc) = observed_country_code
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return false;
            };
            match line
                .locked_country_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(expected_cc) => expected_cc.eq_ignore_ascii_case(actual_cc),
                None => full_multi_witness,
            }
        }
    }
}

/// Probes a line end-to-end through its own dedicated local gateway port (`127.0.0.1:<local_port>`),
/// cross-validates exit IP with 2 independent sources, enriches 5-point residential purity via
/// AnchorIP's 24h cached intel endpoint (zero user IP logging), and enforces Exact IP / Region Lock
/// with instant Fail-Closed Kill-Switch on drift.
pub async fn probe_line_and_enforce(
    line: &FixedLineConfig,
    gateway: &GatewayManager,
    skip_lock_enforcement: bool,
) -> (ProbeReport, Option<GuardEvent>) {
    let probed_at = Utc::now();
    let current_snap = gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == line.id);
    let was_paused_by_lock = current_snap
        .as_ref()
        .is_some_and(|s| s.gate_state == LineGateState::PausedByLock)
        || gateway.gate_state_of(&line.id) == Some(LineGateState::PausedByLock);
    let live_port_active = current_snap
        .as_ref()
        .is_some_and(|s| s.listening && s.gate_state == LineGateState::Active);

    // When the live fixed port is paused (PausedByLock / PausedManual), not actively forwarding,
    // OR has an active per-line Domain Guard (e.g. StrictWhitelist that would block `ipwho.is` /
    // `api.ipify.org`), probe through a short-lived loopback-only ephemeral gateway so:
    // 1. Paused ports stay 100% Fail-Closed, and
    // 2. User StrictWhitelist rules NEVER self-block internal exit probes and trigger false lock pauses.
    let mut temp_gw_holder: Option<GatewayManager> = None;
    let probe_port = if live_port_active && !gateway.has_active_domain_guard(&line.id) {
        line.local_port
    } else {
        let listener = match tokio::net::TcpListener::bind(("127.0.0.1", 0)).await {
            Ok(l) => l,
            Err(err) => return failed_report(line, format!("隔离探测端口分配失败: {err}"), probed_at),
        };
        let ephemeral_port = match listener.local_addr() {
            Ok(addr) => addr.port(),
            Err(err) => return failed_report(line, format!("隔离探测端口读取失败: {err}"), probed_at),
        };
        drop(listener);

        let temp_gw = GatewayManager::new();
        temp_gw.set_upstream(gateway.upstream());
        if let Err(err) = temp_gw
            .sync_lines(vec![LineSpec {
                id: format!("probe_{}", line.id),
                name: line.name.clone(),
                local_port: ephemeral_port,
                enabled: true,
                chain_mode: line.chain_mode,
                jump: line.jump.clone(),
                exit: line.exit.clone(),
                lan_share: false,
                lan_username: None,
                lan_password: None,
            }])
            .await
        {
            return failed_report(line, format!("隔离探测网关启动失败: {err}"), probed_at);
        }
        temp_gw_holder = Some(temp_gw);
        ephemeral_port
    };

    let proxy_url = format!("http://127.0.0.1:{probe_port}");
    let build_fresh_client = |timeout_secs: u64| -> Result<reqwest::Client, String> {
        let proxy = reqwest::Proxy::all(&proxy_url)
            .map_err(|err| format!("本地代理构建失败: {err}"))?;
        reqwest::Client::builder()
            .proxy(proxy)
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(timeout_secs))
            .build()
            .map_err(|err| format!("探测客户端构建失败: {err}"))
    };

    let client = match build_fresh_client(14) {
        Ok(c) => c,
        Err(msg) => {
            if let Some(gw) = temp_gw_holder {
                gw.shutdown_all();
            }
            return failed_report(line, msg, probed_at);
        }
    };

    // 3-source independent exit IP verification through the dedicated or isolated residential line port:
    // (1) Own zero-logging Cloudflare edge `api.anchor-ip.cc/api/v1/ip-echo` (anti-spoofing witness)
    // (2) `ipwho.is`
    // (3) `api.ipify.org`
    let start = Instant::now();
    let (echo_res, primary_res, secondary_res) = tokio::join!(
        fetch_anchor_ip_echo(&client),
        fetch_ipwho(&client),
        fetch_ipify(&client),
    );
    let latency_ms = start.elapsed().as_millis() as u64;

    let (echo_ip, echo_cc) = match echo_res {
        Ok((ip, cc)) => (Some(ip), cc),
        Err(_) => (None, None),
    };
    let ipwho_ok = primary_res.is_ok();
    let ipify_ip = secondary_res.ok();

    let (primary_ip, mut country, mut country_code, mut city, mut timezone, mut asn, mut org) =
        match primary_res {
            Ok(v) => v,
            Err(err) => {
                if let Some(eip) = echo_ip.clone() {
                    (eip, None, echo_cc.clone(), None, None, None, None)
                } else if let Some(sec_ip) = ipify_ip.clone() {
                    (sec_ip, None, None, None, None, None, None)
                } else {
                    if let Some(gw) = temp_gw_holder {
                        gw.shutdown_all();
                    }
                    return failed_report(
                        line,
                        humanize_probe_error(&err.to_string(), line.chain_mode),
                        probed_at,
                    );
                }
            }
        };
    if country_code.is_none() {
        country_code = echo_cc;
    }

    // Anti-rotation fresh second TCP dial (1.2s later with Connection: close, no connection reuse):
    // catches short-lived rotating residential proxies disguised as static IPs.
    let mut redial_ip: Option<String> = None;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    if let Ok(fresh_client) = build_fresh_client(8) {
        if let Ok((ip2, _)) = fetch_anchor_ip_echo(&fresh_client).await {
            redial_ip = Some(ip2);
        } else if let Ok(ip2) = fetch_ipify(&fresh_client).await {
            redial_ip = Some(ip2);
        }
    }

    if let Some(gw) = temp_gw_holder {
        gw.shutdown_all();
    }

    let secondary_ip = ipify_ip.clone().or_else(|| echo_ip.clone());
    let witness_count = primary_res_ok_count(echo_ip.is_some(), ipify_ip.is_some(), ipwho_ok);
    let witness_ips = collect_unique_ips(&[
        Some(primary_ip.as_str()),
        echo_ip.as_deref(),
        ipify_ip.as_deref(),
        redial_ip.as_deref(),
    ]);
    let rotation_detected = witness_ips.len() > 1;
    let dual_source_match = witness_count >= 2 && !rotation_detected;

    // Enrich full 5-point purity via direct/cached AnchorIP intel endpoint
    let mut asn_type: Option<String> = None;
    let mut company_type: Option<String> = None;
    let mut is_dual_isp: Option<bool> = None;
    let mut is_datacenter: Option<bool> = None;
    let mut is_proxy: Option<bool> = None;
    let mut is_vpn: Option<bool> = None;
    let mut is_tor: Option<bool> = None;
    let mut is_abuser: Option<bool> = None;
    let mut intel_provider: Option<String> = Some("ipwho.is".to_owned());

    if let Ok(direct_client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .user_agent(format!("AnchorIP-Studio/{}", env!("CARGO_PKG_VERSION")))
        .build()
    {
        let mut req = direct_client.get(format!("{IP_INTEL_ENDPOINT}?ip={primary_ip}"));
        for (hk, hv) in build_intel_attestation_headers(
            &primary_ip,
            Utc::now().timestamp(),
            option_env!("ANCHORIP_OFFICIAL_BUILD_KEY"),
        ) {
            req = req.header(hk, hv);
        }
        if let Ok(resp) = req.send().await
            && resp.status().is_success()
            && let Ok(intel) = resp.json::<serde_json::Value>().await
        {
            if let Some(p) = intel.get("provider").and_then(|v| v.as_str()) {
                intel_provider = Some(p.to_owned());
            }
            if let Some(v) = intel.get("country").and_then(|v| v.as_str()) {
                country = Some(v.to_owned());
            }
            if let Some(v) = intel.get("countryCode").and_then(|v| v.as_str()) {
                country_code = Some(v.to_owned());
            }
            if let Some(v) = intel.get("city").and_then(|v| v.as_str()) {
                city = Some(v.to_owned());
            }
            if let Some(v) = intel.get("timezone").and_then(|v| v.as_str()) {
                timezone = Some(v.to_owned());
            }
            if let Some(v) = intel.get("asn").and_then(|v| v.as_str()) {
                asn = Some(v.to_owned());
            }
            if let Some(v) = intel.get("asnType").and_then(|v| v.as_str()) {
                asn_type = Some(v.to_owned());
            }
            if let Some(v) = intel.get("org").and_then(|v| v.as_str()) {
                org = Some(v.to_owned());
            }
            if let Some(v) = intel.get("companyType").and_then(|v| v.as_str()) {
                company_type = Some(v.to_owned());
            }
            is_dual_isp = intel.get("isDualIsp").and_then(|v| v.as_bool());
            if is_dual_isp.is_none() && (asn_type.is_some() || company_type.is_some()) {
                is_dual_isp = Some(
                    asn_type.as_deref() == Some("isp") && company_type.as_deref() == Some("isp"),
                );
            }
            is_datacenter = intel.get("isDatacenter").and_then(|v| v.as_bool());
            is_proxy = intel.get("isProxy").and_then(|v| v.as_bool());
            is_vpn = intel.get("isVpn").and_then(|v| v.as_bool());
            is_tor = intel.get("isTor").and_then(|v| v.as_bool());
            is_abuser = intel.get("isAbuser").and_then(|v| v.as_bool());
        }
    }

    let degraded_risk_signals = is_datacenter.is_none()
        && is_proxy.is_none()
        && is_vpn.is_none()
        && is_tor.is_none()
        && is_abuser.is_none();

    let (score, grade, verdict) = score_purity(
        dual_source_match,
        rotation_detected,
        company_type.as_deref(),
        is_datacenter,
        is_proxy,
        is_vpn,
        is_tor,
        is_abuser,
        degraded_risk_signals,
    );

    // Evaluate Exact IP Lock / Region Lock and fire instant Fail-Closed Kill-Switch
    let mut lock_triggered = false;
    let mut lock_message: Option<String> = None;
    let mut event: Option<GuardEvent> = None;

    if !skip_lock_enforcement {
        match line.protection_mode {
            ProtectionMode::ExactIpLock => {
                if let Some(expected_ip) = line.locked_ip.as_deref().filter(|s| !s.is_empty()) {
                    let mismatched_ip = witness_ips
                        .iter()
                        .find(|ip| !ip.eq_ignore_ascii_case(expected_ip))
                        .cloned()
                        .or_else(|| {
                            (!expected_ip.eq_ignore_ascii_case(&primary_ip))
                                .then(|| primary_ip.clone())
                        });
                    if let Some(bad_ip) = mismatched_ip {
                        let msg = if rotation_detected {
                            format!(
                                "精确 IP 锁定触发防伪装/防轮换熔断：锁定基准 {}，多源/双建连检出异常出口 {}（全部见证: {}）",
                                expected_ip,
                                bad_ip,
                                witness_ips.join(" / ")
                            )
                        } else {
                            format!(
                                "精确 IP 锁定触发熔断：锁定基准 {}，实测变为 {}",
                                expected_ip, bad_ip
                            )
                        };
                        gateway.pause_line(&line.id, LineGateState::PausedByLock, msg.clone());
                        lock_triggered = true;
                        lock_message = Some(msg.clone());
                        if !was_paused_by_lock {
                            event = Some(GuardEvent {
                                id: Uuid::new_v4().to_string(),
                                ts: probed_at,
                                line_id: Some(line.id.clone()),
                                line_name: line.name.clone(),
                                kind: "lock_paused".to_owned(),
                                severity: "error".to_owned(),
                                message: msg,
                                detail: Some(format!(
                                    "锁定基准: {expected_ip} -> 实测见证: {}",
                                    witness_ips.join(", ")
                                )),
                            });
                        }
                    }
                } else if rotation_detected {
                    let msg = format!(
                        "精确 IP 锁定拒绝放行：首次体检多源/双建连吐出多个不同出口（{}），属于动态轮换代理，已自动熔断拦截",
                        witness_ips.join(" / ")
                    );
                    gateway.pause_line(&line.id, LineGateState::PausedByLock, msg.clone());
                    lock_triggered = true;
                    lock_message = Some(msg.clone());
                    if !was_paused_by_lock {
                        event = Some(GuardEvent {
                            id: Uuid::new_v4().to_string(),
                            ts: probed_at,
                            line_id: Some(line.id.clone()),
                            line_name: line.name.clone(),
                            kind: "lock_paused".to_owned(),
                            severity: "error".to_owned(),
                            message: msg,
                            detail: Some(format!("多源/双建连出口: {}", witness_ips.join(", "))),
                        });
                    }
                }
            }
            ProtectionMode::RegionLock => {
                if let Some(expected_cc) =
                    line.locked_country_code.as_deref().filter(|s| !s.is_empty())
                {
                    match country_code.as_deref() {
                        Some(actual_cc) if !expected_cc.eq_ignore_ascii_case(actual_cc) => {
                            let msg = format!(
                                "地区锁定触发熔断：锁定地区 {}，实测变为 {} ({})",
                                expected_cc, actual_cc, primary_ip
                            );
                            gateway.pause_line(&line.id, LineGateState::PausedByLock, msg.clone());
                            lock_triggered = true;
                            lock_message = Some(msg.clone());
                            if !was_paused_by_lock {
                                event = Some(GuardEvent {
                                    id: Uuid::new_v4().to_string(),
                                    ts: probed_at,
                                    line_id: Some(line.id.clone()),
                                    line_name: line.name.clone(),
                                    kind: "lock_paused".to_owned(),
                                    severity: "error".to_owned(),
                                    message: msg,
                                    detail: None,
                                });
                            }
                        }
                        None => {
                            event = Some(GuardEvent {
                                id: Uuid::new_v4().to_string(),
                                ts: probed_at,
                                line_id: Some(line.id.clone()),
                                line_name: line.name.clone(),
                                kind: "region_unknown".to_owned(),
                                severity: "warn".to_owned(),
                                message: format!(
                                    "地区锁定待核实：出口 {} 未返回归属国家代码",
                                    primary_ip
                                ),
                                detail: None,
                            });
                        }
                        _ => {}
                    }
                }
            }
            ProtectionMode::AlertOnly => {
                if let Some(expected_ip) = line.locked_ip.as_deref().filter(|s| !s.is_empty())
                    && !expected_ip.eq_ignore_ascii_case(&primary_ip)
                {
                    let msg = format!("检测到出口 IP 变化：{} -> {}", expected_ip, primary_ip);
                    lock_message = Some(msg.clone());
                    event = Some(GuardEvent {
                        id: Uuid::new_v4().to_string(),
                        ts: probed_at,
                        line_id: Some(line.id.clone()),
                        line_name: line.name.clone(),
                        kind: "ip_drift".to_owned(),
                        severity: "warn".to_owned(),
                        message: msg,
                        detail: None,
                    });
                }
            }
        }
        // FAIL-CLOSED LATCH: If this line had previously tripped `PausedByLock`, keep it latched
        // even if a flapping upstream proxy briefly bounced back to the baseline IP; only explicit
        // user confirmation (`confirm_exit_swap_and_resume`) may unlatch a tripped drift lock.
        if was_paused_by_lock && !lock_triggered {
            let latch_msg = format!(
                "该专线曾触发防漂移熔断（当前隔离实测出口 {}），保持物理拦截直至人工确认恢复",
                primary_ip
            );
            gateway.pause_line(&line.id, LineGateState::PausedByLock, latch_msg.clone());
            lock_triggered = true;
            lock_message = Some(latch_msg);
        } else if !lock_triggered
            && !was_paused_by_lock
            && can_release_verifying_gate(
                line,
                Some(primary_ip.as_str()),
                country_code.as_deref(),
                rotation_detected,
                lock_triggered,
                true,
            )
        {
            // Release zero-vacuum Verifying preflight gate ONLY after positive policy verification passes.
            gateway.complete_verifying_line(&line.id);
        } else if !lock_triggered
            && !was_paused_by_lock
            && gateway.gate_state_of(&line.id) == Some(LineGateState::Verifying)
        {
            gateway.begin_verifying_line(
                &line.id,
                "地区锁定复核待确认：探测源暂未返回归属国家代码，保持零真空拦截等待复测".to_owned(),
            );
        }
    }

    let report = ProbeReport {
        line_id: line.id.clone(),
        ok: true,
        exit_ip: Some(primary_ip),
        secondary_ip,
        dual_source_match,
        witness_count,
        witness_ips,
        rotation_detected,
        sentinel_checked_at: Some(probed_at),
        latency_ms: Some(latency_ms),
        country,
        country_code,
        city,
        timezone,
        asn,
        asn_type,
        org,
        company_type,
        is_dual_isp,
        is_datacenter,
        is_proxy,
        is_vpn,
        is_tor,
        is_abuser,
        degraded_risk_signals,
        score,
        grade,
        verdict,
        intel_provider,
        fraud_score: None,
        secondary_intel_source: None,
        lock_triggered,
        lock_message,
        probed_at,
        error: None,
    };

    (report, event)
}

/// Optionally cross-checks verified exit IP against user-supplied ProxyCheck.io or IPQualityScore
/// API keys (encrypted locally with DPAPI) to attach a multi-engine fraud risk score (`0..=100`).
/// Cached in memory for 24 hours per `(exit_ip, provider)` so 5-minute background guard ticks
/// keep `fraud_score` populated without burning the user's third-party API quota.
pub async fn enrich_report_with_secondary_intel(
    report: &mut ProbeReport,
    proxycheck_key: Option<&str>,
    ipqs_key: Option<&str>,
) {
    let Some(ip) = report
        .exit_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        return;
    };
    let pc_key = proxycheck_key.map(str::trim).filter(|s| !s.is_empty());
    let iq_key = ipqs_key.map(str::trim).filter(|s| !s.is_empty());
    if pc_key.is_none() && iq_key.is_none() {
        return;
    }

    let provider_pref = if iq_key.is_some() { "ipqs" } else { "pc" };
    let cache_key = format!("{}:{provider_pref}", ip.to_ascii_lowercase());
    if let Some((ts, cached_score, cached_src)) = secondary_intel_cache().read().get(&cache_key)
        && ts.elapsed() < SECONDARY_INTEL_TTL
    {
        report.fraud_score = Some(*cached_score);
        report.secondary_intel_source = Some(cached_src.clone());
        return;
    }

    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .build()
    else {
        return;
    };

    let store_cache = |score: u8, src: &str| {
        let mut guard = secondary_intel_cache().write();
        if guard.len() >= 512 {
            guard.retain(|_, (ts, _, _)| ts.elapsed() < SECONDARY_INTEL_TTL);
        }
        guard.insert(cache_key.clone(), (Instant::now(), score, src.to_owned()));
    };

    if let Some(key) = iq_key
        && let Ok(resp) = client
            .get(format!(
                "https://ipqualityscore.com/api/json/ip/{key}/{ip}?strictness=1"
            ))
            .send()
            .await
        && resp.status().is_success()
        && let Ok(v) = resp.json::<serde_json::Value>().await
        && let Some(fs) = v.get("fraud_score").and_then(|x| x.as_u64())
    {
        let score = fs.min(100) as u8;
        report.fraud_score = Some(score);
        report.secondary_intel_source = Some("IPQualityScore".to_owned());
        store_cache(score, "IPQualityScore");
        return;
    }

    if let Some(key) = pc_key
        && let Ok(resp) = client
            .get(format!(
                "https://proxycheck.io/v2/{ip}?key={key}&vpn=1&risk=1"
            ))
            .send()
            .await
        && resp.status().is_success()
        && let Ok(v) = resp.json::<serde_json::Value>().await
        && let Some(risk) = v
            .get(&ip)
            .and_then(|obj| obj.get("risk"))
            .and_then(|x| x.as_u64())
    {
        let score = risk.min(100) as u8;
        report.fraud_score = Some(score);
        report.secondary_intel_source = Some("ProxyCheck.io".to_owned());
        store_cache(score, "ProxyCheck.io");
    }
}

fn failed_report(
    line: &FixedLineConfig,
    error: String,
    probed_at: chrono::DateTime<Utc>,
) -> (ProbeReport, Option<GuardEvent>) {
    let report = ProbeReport {
        line_id: line.id.clone(),
        ok: false,
        exit_ip: None,
        secondary_ip: None,
        dual_source_match: false,
        witness_count: 0,
        witness_ips: Vec::new(),
        rotation_detected: false,
        sentinel_checked_at: None,
        latency_ms: None,
        country: None,
        country_code: None,
        city: None,
        timezone: None,
        asn: None,
        asn_type: None,
        org: None,
        company_type: None,
        is_dual_isp: None,
        is_datacenter: None,
        is_proxy: None,
        is_vpn: None,
        is_tor: None,
        is_abuser: None,
        degraded_risk_signals: true,
        score: 0,
        grade: "F".to_owned(),
        verdict: "出口探测失败".to_owned(),
        intel_provider: None,
        fraud_score: None,
        secondary_intel_source: None,
        lock_triggered: false,
        lock_message: None,
        probed_at,
        error: Some(error.clone()),
    };
    let ev = GuardEvent {
        id: Uuid::new_v4().to_string(),
        ts: probed_at,
        line_id: Some(line.id.clone()),
        line_name: line.name.clone(),
        kind: "probe_failed".to_owned(),
        severity: "error".to_owned(),
        message: error,
        detail: None,
    };
    (report, Some(ev))
}

#[allow(clippy::too_many_arguments)]
fn score_purity(
    dual_match: bool,
    rotation_detected: bool,
    company_type: Option<&str>,
    is_dc: Option<bool>,
    is_proxy: Option<bool>,
    is_vpn: Option<bool>,
    is_tor: Option<bool>,
    is_abuser: Option<bool>,
    degraded: bool,
) -> (u8, String, String) {
    if rotation_detected {
        let mut score: i32 = 55;
        if is_dc == Some(true) || matches!(company_type, Some("hosting")) {
            score -= 20;
        }
        if is_proxy == Some(true) || is_abuser == Some(true) {
            score -= 15;
        }
        let final_score = score.clamp(0, 55) as u8;
        let grade = if final_score >= 45 { "C" } else { "D" };
        return (
            final_score,
            grade.to_owned(),
            "⚠️ 疑似伪静态/轮换出口（多源或双次建连返回了不同 IP）".to_owned(),
        );
    }

    if degraded {
        let s = if dual_match { 80 } else { 65 };
        return (
            s,
            "B".to_owned(),
            "基础核验完成（上游未返回风控特征）".to_owned(),
        );
    }

    let mut score: i32 = 100;
    if !dual_match {
        score -= 15;
    }
    if is_dc == Some(true) || matches!(company_type, Some("hosting")) {
        score -= 35;
    }
    if is_proxy == Some(true) {
        score -= 20;
    }
    if is_vpn == Some(true) {
        score -= 20;
    }
    if is_tor == Some(true) {
        score -= 40;
    }
    if is_abuser == Some(true) {
        score -= 25;
    }
    let final_score = score.clamp(0, 100) as u8;
    let (grade, verdict) = match final_score {
        90..=100 => ("A+", "纯净静态住宅出口"),
        80..=89 => ("A", "优质住宅出口"),
        65..=79 => ("B", "基本可用（存在部分风控标记）"),
        45..=64 => ("C", "机房或风控偏高（慎用于高敏账号）"),
        _ => ("D", "高风险出口（不建议用于敏感业务）"),
    };
    (final_score, grade.to_owned(), verdict.to_owned())
}

#[allow(clippy::type_complexity)]
async fn fetch_ipwho(
    client: &reqwest::Client,
) -> anyhow::Result<(
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
)> {
    let v: serde_json::Value = client
        .get("https://ipwho.is/")
        .send()
        .await?
        .json()
        .await?;
    let ip = v
        .get("ip")
        .and_then(|x| x.as_str())
        .map(|s| s.to_owned())
        .ok_or_else(|| anyhow::anyhow!("ipwho.is 未返回 IP"))?;
    let country = v.get("country").and_then(|x| x.as_str()).map(str::to_owned);
    let cc = v
        .get("country_code")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()));
    let city = v.get("city").and_then(|x| x.as_str()).map(str::to_owned);
    let tz = v
        .pointer("/timezone/id")
        .and_then(|x| x.as_str())
        .map(str::to_owned);
    let asn = v
        .pointer("/connection/asn")
        .and_then(|x| x.as_u64())
        .map(|n| format!("AS{n}"));
    let org = v
        .pointer("/connection/isp")
        .or_else(|| v.pointer("/connection/org"))
        .and_then(|x| x.as_str())
        .map(str::to_owned);
    Ok((ip, country, cc, city, tz, asn, org))
}

async fn fetch_anchor_ip_echo(client: &reqwest::Client) -> anyhow::Result<(String, Option<String>)> {
    let resp = client
        .get(IP_ECHO_ENDPOINT)
        .header(reqwest::header::CONNECTION, "close")
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("ip-echo HTTP {}", resp.status());
    }
    let v: serde_json::Value = resp.json().await?;
    let ip = v
        .get("ip")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_owned())
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
        .ok_or_else(|| anyhow::anyhow!("ip-echo 未返回公网 IP"))?;
    let cc = v
        .get("country")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2);
    Ok((ip, cc))
}

fn primary_res_ok_count(echo_ok: bool, secondary_ok: bool, primary_ok: bool) -> u8 {
    let mut n = 0u8;
    if primary_ok {
        n += 1;
    }
    if echo_ok {
        n += 1;
    }
    if secondary_ok {
        n += 1;
    }
    n
}

/// Ultra-lightweight 30s high-frequency exit sentinel (<500 B per check via own zero-logging edge).
/// Shrinks drift detection latency from 5 minutes down to 30 seconds without burning third-party quotas.
pub async fn sentinel_check_line(
    line: &FixedLineConfig,
    gateway: &GatewayManager,
    previous_exit_ip: Option<&str>,
) -> SentinelOutcome {
    let checked_at = Utc::now();
    let current_snap = gateway
        .snapshots()
        .into_iter()
        .find(|s| s.line_id == line.id);
    let was_paused_by_lock = current_snap
        .as_ref()
        .is_some_and(|s| s.gate_state == LineGateState::PausedByLock)
        || gateway.gate_state_of(&line.id) == Some(LineGateState::PausedByLock);
    let live_port_active = current_snap
        .as_ref()
        .is_some_and(|s| s.listening && s.gate_state == LineGateState::Active);

    let mut temp_gw_holder: Option<GatewayManager> = None;
    let probe_port = if live_port_active && !gateway.has_active_domain_guard(&line.id) {
        line.local_port
    } else {
        let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await else {
            return SentinelOutcome {
                ok: false,
                exit_ip: None,
                country_code: None,
                latency_ms: None,
                drifted: false,
                lock_triggered: false,
                lock_message: None,
                checked_at,
                event: None,
            };
        };
        let Ok(addr) = listener.local_addr() else {
            return SentinelOutcome {
                ok: false,
                exit_ip: None,
                country_code: None,
                latency_ms: None,
                drifted: false,
                lock_triggered: false,
                lock_message: None,
                checked_at,
                event: None,
            };
        };
        let ephemeral_port = addr.port();
        drop(listener);
        let temp_gw = GatewayManager::new();
        temp_gw.set_upstream(gateway.upstream());
        if temp_gw
            .sync_lines(vec![LineSpec {
                id: format!("sentinel_{}", line.id),
                name: line.name.clone(),
                local_port: ephemeral_port,
                enabled: true,
                chain_mode: line.chain_mode,
                jump: line.jump.clone(),
                exit: line.exit.clone(),
                lan_share: false,
                lan_username: None,
                lan_password: None,
            }])
            .await
            .is_err()
        {
            return SentinelOutcome {
                ok: false,
                exit_ip: None,
                country_code: None,
                latency_ms: None,
                drifted: false,
                lock_triggered: false,
                lock_message: None,
                checked_at,
                event: None,
            };
        }
        temp_gw_holder = Some(temp_gw);
        ephemeral_port
    };

    let proxy_url = format!("http://127.0.0.1:{probe_port}");
    let client = match reqwest::Proxy::all(&proxy_url).ok().and_then(|p| {
        reqwest::Client::builder()
            .proxy(p)
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(7))
            .build()
            .ok()
    }) {
        Some(c) => c,
        None => {
            if let Some(gw) = temp_gw_holder {
                gw.shutdown_all();
            }
            return SentinelOutcome {
                ok: false,
                exit_ip: None,
                country_code: None,
                latency_ms: None,
                drifted: false,
                lock_triggered: false,
                lock_message: None,
                checked_at,
                event: None,
            };
        }
    };

    let started = Instant::now();
    let res = match fetch_anchor_ip_echo(&client).await {
        Ok(v) => Ok(v),
        Err(_) => fetch_ipify(&client).await.map(|ip| (ip, None)),
    };
    let latency_ms = Some(started.elapsed().as_millis() as u64);
    if let Some(gw) = temp_gw_holder {
        gw.shutdown_all();
    }

    let Ok((exit_ip, country_code)) = res else {
        return SentinelOutcome {
            ok: false,
            exit_ip: None,
            country_code: None,
            latency_ms,
            drifted: false,
            lock_triggered: false,
            lock_message: None,
            checked_at,
            event: None,
        };
    };

    let mut drifted = false;
    let mut lock_triggered = false;
    let mut lock_message = None;
    let mut event = None;

    match line.protection_mode {
        ProtectionMode::ExactIpLock => {
            if let Some(expected_ip) = line.locked_ip.as_deref().filter(|s| !s.is_empty())
                && !expected_ip.eq_ignore_ascii_case(&exit_ip)
            {
                let msg = format!(
                    "30s 哨兵触发防漂移熔断：锁定基准 {}，实测变为 {}",
                    expected_ip, exit_ip
                );
                gateway.pause_line(&line.id, LineGateState::PausedByLock, msg.clone());
                drifted = true;
                lock_triggered = true;
                lock_message = Some(msg.clone());
                if !was_paused_by_lock {
                    event = Some(GuardEvent {
                        id: Uuid::new_v4().to_string(),
                        ts: checked_at,
                        line_id: Some(line.id.clone()),
                        line_name: line.name.clone(),
                        kind: "lock_paused".to_owned(),
                        severity: "error".to_owned(),
                        message: msg,
                        detail: Some(format!("原 IP: {expected_ip} -> 新 IP: {exit_ip}")),
                    });
                }
            }
        }
        ProtectionMode::RegionLock => {
            if let Some(expected_cc) = line.locked_country_code.as_deref().filter(|s| !s.is_empty())
                && let Some(actual_cc) = country_code.as_deref()
                && !expected_cc.eq_ignore_ascii_case(actual_cc)
            {
                let msg = format!(
                    "30s 哨兵触发地区锁定熔断：锁定地区 {}，实测变为 {} ({})",
                    expected_cc, actual_cc, exit_ip
                );
                gateway.pause_line(&line.id, LineGateState::PausedByLock, msg.clone());
                drifted = true;
                lock_triggered = true;
                lock_message = Some(msg.clone());
                if !was_paused_by_lock {
                    event = Some(GuardEvent {
                        id: Uuid::new_v4().to_string(),
                        ts: checked_at,
                        line_id: Some(line.id.clone()),
                        line_name: line.name.clone(),
                        kind: "lock_paused".to_owned(),
                        severity: "error".to_owned(),
                        message: msg,
                        detail: None,
                    });
                }
            }
        }
        ProtectionMode::AlertOnly => {
            let baseline = line
                .locked_ip
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| previous_exit_ip.filter(|s| !s.is_empty()));
            if let Some(expected_ip) = baseline
                && !expected_ip.eq_ignore_ascii_case(&exit_ip)
                && previous_exit_ip.is_none_or(|prev| !prev.eq_ignore_ascii_case(&exit_ip))
            {
                let msg = format!("30s 哨兵检测到出口 IP 变化：{} -> {}", expected_ip, exit_ip);
                drifted = true;
                lock_message = Some(msg.clone());
                event = Some(GuardEvent {
                    id: Uuid::new_v4().to_string(),
                    ts: checked_at,
                    line_id: Some(line.id.clone()),
                    line_name: line.name.clone(),
                    kind: "ip_drift".to_owned(),
                    severity: "warn".to_owned(),
                    message: msg,
                    detail: None,
                });
            }
        }
    }

    if !lock_triggered
        && !was_paused_by_lock
        && can_release_verifying_gate(
            line,
            Some(exit_ip.as_str()),
            country_code.as_deref(),
            false,
            lock_triggered,
            false,
        )
    {
        gateway.complete_verifying_line(&line.id);
    }

    SentinelOutcome {
        ok: true,
        exit_ip: Some(exit_ip),
        country_code,
        latency_ms,
        drifted,
        lock_triggered,
        lock_message,
        checked_at,
        event,
    }
}

async fn fetch_ipify(client: &reqwest::Client) -> anyhow::Result<String> {
    let text = client
        .get("https://api.ipify.org")
        .header(reqwest::header::CONNECTION, "close")
        .send()
        .await?
        .text()
        .await?;
    let ip = text.trim().to_owned();
    if ip.parse::<std::net::IpAddr>().is_err() {
        anyhow::bail!("ipify 返回非法 IP: {ip}");
    }
    Ok(ip)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosisStep {
    pub title: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HopDiagnosticStage {
    pub id: String,
    pub title: String,
    pub title_en: String,
    /// `"ok"` | `"warning"` | `"failed"` | `"skipped"`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub detail: String,
    pub detail_en: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineDiagnosisReport {
    pub line_id: String,
    pub root_cause: String,
    pub summary: String,
    pub suggested_chain_mode: Option<ChainMode>,
    pub steps: Vec<DiagnosisStep>,
    #[serde(default)]
    pub stages: Vec<HopDiagnosticStage>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DualStackCheckResult {
    pub line_id: String,
    pub ipv4_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_exit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_matches_lock: Option<bool>,
    pub ipv6_reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_exit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_latency_ms: Option<u64>,
    /// `"ok"` | `"warn"` | `"error"`
    pub verdict_level: String,
    pub summary: String,
    pub summary_en: String,
    pub checked_at: chrono::DateTime<Utc>,
}

pub(crate) fn classify_proxy_failure(
    raw_err: &str,
    chain_mode: ChainMode,
    has_auth: bool,
    upstream_reachable: bool,
) -> (&'static str, String) {
    let low = raw_err.to_ascii_lowercase();
    if low.contains("407")
        || low.contains("auth")
        || low.contains("账号或密码")
        || low.contains("username/password")
    {
        return (
            "auth_failed",
            "代理服务器已连上，但账号或密码验证被拒绝：请检查账号密码是否多复制了空格、填反，或套餐已过期。".to_owned(),
        );
    }
    if chain_mode == ChainMode::UpstreamChain && !upstream_reachable {
        return (
            "upstream_offline",
            "当前专线设为「常规两跳」，但未检测到可用的本机上网通道：请先开启本地上游代理网关，或在海外网络下切换为「直连模式」。".to_owned(),
        );
    }
    if !has_auth && (low.contains("0x02") || low.contains("0x05") || low.contains("白名单") || low.contains("refused")) {
        return (
            "whitelist_required",
            "该代理未填写账号密码且连接被拒：若商家采用 IP 白名单授权，请先将固定跳板 VPS 的公网 IP 加入商家后台白名单，并改选「固定跳板三跳」。".to_owned(),
        );
    }
    if chain_mode == ChainMode::Direct
        && (low.contains("timed out") || low.contains("timeout") || low.contains("超时") || low.contains("reset"))
    {
        return (
            "direct_blocked",
            "直连海外代理服务器超时：若你身处国内网络，通常不能直连海外静态代理，请切换为「常规两跳（免买服务器）」。".to_owned(),
        );
    }
    (
        "target_unreachable",
        format!("未能打通目标住宅代理服务器（{}），请核对 IP 地址与端口号是否填写正确。", humanize_probe_error(raw_err, chain_mode)),
    )
}

async fn quick_test_line_mode(
    line: &FixedLineConfig,
    mode: ChainMode,
    upstream: anchor_gateway::UpstreamConfig,
) -> Result<String, String> {
    let temp_gw = GatewayManager::new();
    temp_gw.set_upstream(upstream);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);

    temp_gw
        .sync_lines(vec![LineSpec {
            id: format!("diag_{}", line.id),
            name: line.name.clone(),
            local_port: port,
            enabled: true,
            chain_mode: mode,
            jump: line.jump.clone(),
            exit: line.exit.clone(),
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await
        .map_err(|e| e.to_string())?;

    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")).map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(4))
        .build()
        .map_err(|e| e.to_string())?;
    let res = fetch_ipify(&client).await.map_err(|e| e.to_string());
    temp_gw.shutdown_all();
    res
}

/// 4-Stage Hop-by-Hop Chain Diagnostic + 3-Second Smart Connectivity Doctor:
/// Probes (1) Local Fixed Port & Gate, (2) Local Upstream 1st Hop, (3) Jump VPS Hop,
/// and (4) Final Residential Exit + automatic cross-mode rescue test (`Direct <-> UpstreamChain`).
pub async fn diagnose_line_connectivity(
    line: &FixedLineConfig,
    snapshot: Option<&anchor_gateway::LineRuntimeSnapshot>,
    upstream_pair: anchor_gateway::UpstreamConfig,
    upstream_reachable: bool,
) -> LineDiagnosisReport {
    let mut steps = Vec::new();
    let mut stages = Vec::with_capacity(4);
    let has_auth = line
        .exit
        .username
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty());

    // Stage 1: Local Port Listener & Fail-Closed Gate State
    let stage1 = if line.standby || line.local_port == 0 {
        HopDiagnosticStage {
            id: "local_port".to_owned(),
            title: "1. 本地专线端口与防漏闸门".to_owned(),
            title_en: "1. Local Port & Fail-Closed Gate".to_owned(),
            status: "skipped".to_owned(),
            latency_ms: None,
            detail: "当前条目位于热备池（未占用 127.0.0.1 本地端口），仅测试远端出口链路。".to_owned(),
            detail_en: "Standby pool item (0 local port bound); testing outbound hops only.".to_owned(),
        }
    } else if !line.enabled {
        HopDiagnosticStage {
            id: "local_port".to_owned(),
            title: format!("1. 本地专线端口 (:{})", line.local_port),
            title_en: format!("1. Local Port (:{})", line.local_port),
            status: "warning".to_owned(),
            latency_ms: None,
            detail: "该专线当前处于「已停用」状态，本地监听未开启。".to_owned(),
            detail_en: "Line is currently disabled; local listener is stopped.".to_owned(),
        }
    } else {
        let t0 = Instant::now();
        let tcp_ok = tokio::time::timeout(
            Duration::from_millis(400),
            tokio::net::TcpStream::connect(("127.0.0.1", line.local_port)),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        let lat = t0.elapsed().as_millis() as u64;
        let gate = snapshot.map(|s| s.gate_state);
        if !tcp_ok {
            HopDiagnosticStage {
                id: "local_port".to_owned(),
                title: format!("1. 本地专线端口 (:{})", line.local_port),
                title_en: format!("1. Local Port (:{})", line.local_port),
                status: "failed".to_owned(),
                latency_ms: None,
                detail: format!(
                    "无法连接本机 127.0.0.1:{}，可能被系统其他程序占用端口。",
                    line.local_port
                ),
                detail_en: format!(
                    "127.0.0.1:{} is not accepting connections (possible port conflict).",
                    line.local_port
                ),
            }
        } else if matches!(
            gate,
            Some(LineGateState::PausedByLock | LineGateState::PausedManual | LineGateState::Verifying)
        ) {
            let reason = snapshot
                .and_then(|s| s.pause_reason.clone())
                .unwrap_or_else(|| "防漏闸门当前处于暂停/复核拦截状态".to_owned());
            HopDiagnosticStage {
                id: "local_port".to_owned(),
                title: format!("1. 本地专线端口 (:{})", line.local_port),
                title_en: format!("1. Local Port (:{})", line.local_port),
                status: "warning".to_owned(),
                latency_ms: Some(lat),
                detail: format!("端口监听正常，但防漏闸门已拦截放行：{reason}"),
                detail_en: format!("Port listening ({lat}ms), but Fail-Closed gate is holding traffic."),
            }
        } else {
            HopDiagnosticStage {
                id: "local_port".to_owned(),
                title: format!("1. 本地专线端口 (:{})", line.local_port),
                title_en: format!("1. Local Port (:{})", line.local_port),
                status: "ok".to_owned(),
                latency_ms: Some(lat),
                detail: format!(
                    "127.0.0.1:{} 混合端口监听正常，Fail-Closed 闸门放行中。",
                    line.local_port
                ),
                detail_en: format!("127.0.0.1:{} mixed listener active & gate open.", line.local_port),
            }
        }
    };
    stages.push(stage1);

    let gate = snapshot.map(|s| s.gate_state);
    let stage1_status = stages[0].status.clone();

    // Stage 2: Local Upstream Gateway (1st Hop) — probes primary with automatic backup failover
    let candidate_upstreams: Vec<&anchor_gateway::ProxyEndpoint> = [
        upstream_pair.primary.as_ref(),
        upstream_pair.backup.as_ref(),
    ]
    .into_iter()
    .flatten()
    .collect();
    let mut working_up_ep: Option<anchor_gateway::ProxyEndpoint> = None;

    let stage2 = if line.chain_mode == ChainMode::Direct
        || (line.chain_mode == ChainMode::JumpChain && candidate_upstreams.is_empty())
    {
        HopDiagnosticStage {
            id: "upstream_hop".to_owned(),
            title: "2. 本机前置上网通道（第一跳）".to_owned(),
            title_en: "2. Local Upstream Gateway (1st Hop)".to_owned(),
            status: "skipped".to_owned(),
            latency_ms: None,
            detail: "当前连接模式无需经过本机前置代理，已跳过。".to_owned(),
            detail_en: "Skipped for Direct / direct-to-Jump topology.".to_owned(),
        }
    } else if !candidate_upstreams.is_empty() {
        let mut alive_ep: Option<(&anchor_gateway::ProxyEndpoint, u64, bool)> = None;
        for (idx, ep) in candidate_upstreams.iter().enumerate() {
            let t0 = Instant::now();
            if tokio::time::timeout(
                Duration::from_millis(800),
                tokio::net::TcpStream::connect((ep.host.trim(), ep.port)),
            )
            .await
            .is_ok_and(|r| r.is_ok())
            {
                alive_ep = Some((*ep, t0.elapsed().as_millis() as u64, idx > 0));
                working_up_ep = Some((*ep).clone());
                break;
            }
        }
        match alive_ep {
            Some((ep, lat, used_backup)) if upstream_reachable || used_backup => HopDiagnosticStage {
                id: "upstream_hop".to_owned(),
                title: "2. 本机前置上网通道（第一跳）".to_owned(),
                title_en: "2. Local Upstream Gateway (1st Hop)".to_owned(),
                status: "ok".to_owned(),
                latency_ms: Some(lat),
                detail: if used_backup {
                    format!("主上游不可达，备用本机通道 {} 已自动接管并在线。", ep.redacted_label())
                } else {
                    format!("本机通道 {} 握手在线且可连通外网。", ep.redacted_label())
                },
                detail_en: format!("Local upstream {} is alive and online.", ep.redacted_label()),
            },
            Some((ep, lat, _)) => HopDiagnosticStage {
                id: "upstream_hop".to_owned(),
                title: "2. 本机前置上网通道（第一跳）".to_owned(),
                title_en: "2. Local Upstream Gateway (1st Hop)".to_owned(),
                status: "warning".to_owned(),
                latency_ms: Some(lat),
                detail: format!(
                    "本地端口 {} 可连上，但外网探活缓存尚未通过（请确认本地上游代理网关外网连通）。",
                    ep.redacted_label()
                ),
                detail_en: format!(
                    "Local port {} answered TCP, awaiting internet verification.",
                    ep.redacted_label()
                ),
            },
            None => {
                let first_label = candidate_upstreams[0].redacted_label();
                HopDiagnosticStage {
                    id: "upstream_hop".to_owned(),
                    title: "2. 本机前置上网通道（第一跳）".to_owned(),
                    title_en: "2. Local Upstream Gateway (1st Hop)".to_owned(),
                    status: "failed".to_owned(),
                    latency_ms: None,
                    detail: format!(
                        "无法连接本机前置代理端口 {first_label}，请确认本地上游代理网关已开启。"
                    ),
                    detail_en: format!("Cannot connect to local upstream {first_label}."),
                }
            }
        }
    } else {
        HopDiagnosticStage {
            id: "upstream_hop".to_owned(),
            title: "2. 本机前置上网通道（第一跳）".to_owned(),
            title_en: "2. Local Upstream Gateway (1st Hop)".to_owned(),
            status: "failed".to_owned(),
            latency_ms: None,
            detail: "未检测到本机前置代理端口，两跳模式无法发出第一跳请求。".to_owned(),
            detail_en: "No local upstream proxy port detected for 2-Hop mode.".to_owned(),
        }
    };
    let stage2_failed = stage2.status == "failed";
    steps.push(DiagnosisStep {
        title: "1. 检查本机前置上网通道".to_owned(),
        ok: stage2.status == "ok" || stage2.status == "skipped",
        detail: stage2.detail.clone(),
    });
    stages.push(stage2);

    let ssh_needs_upstream = line
        .ssh_jump
        .as_ref()
        .is_none_or(|s| s.via_local_proxy);
    // Stage 3: Dedicated Jump VPS Hop (for 3-Hop Whitelist lines)
    let mut jump_stage_failed = false;
    let stage3 = if line.chain_mode != ChainMode::JumpChain {
        HopDiagnosticStage {
            id: "jump_vps".to_owned(),
            title: "3. 专属跳板服务器（Jump VPS）".to_owned(),
            title_en: "3. Dedicated Jump VPS".to_owned(),
            status: "skipped".to_owned(),
            latency_ms: None,
            detail: "当前为免买服务器模式，已跳过跳板 VPS 阶段。".to_owned(),
            detail_en: "No-VPS mode active; Jump VPS stage skipped.".to_owned(),
        }
    } else if stage2_failed && ssh_needs_upstream {
        HopDiagnosticStage {
            id: "jump_vps".to_owned(),
            title: "3. 专属跳板服务器（Jump VPS）".to_owned(),
            title_en: "3. Dedicated Jump VPS".to_owned(),
            status: "skipped".to_owned(),
            latency_ms: None,
            detail: "因第 2 跳本机前置上网通道未打通，暂无法向海外跳板 VPS 发起连接。".to_owned(),
            detail_en: "Skipped because Hop 2 (local upstream gateway) is unreachable.".to_owned(),
        }
    } else if let Some(jump_ep) = &line.jump {
        let t0 = Instant::now();
        // Loopback jump bridges (e.g., in-process OpenSSH jump bridge on 127.0.0.1:<port>)
        // already handle upstream routing internally — dial them directly on loopback!
        let jump_is_loopback = anchor_gateway::domain_guard::is_loopback_host(
            &anchor_gateway::domain_guard::normalize_target_host(&jump_ep.host),
        );
        // First check reachability of the Jump VPS socket itself so we accurately distinguish
        // Jump-VPS failure vs Final-Residential-Exit failure.
        let jump_socket_res = if !jump_is_loopback
            && let Some(ref up) = working_up_ep
        {
            tokio::time::timeout(
                Duration::from_secs(5),
                anchor_gateway::dial::dial_hops(
                    std::slice::from_ref(up),
                    jump_ep.host.trim(),
                    jump_ep.port,
                ),
            )
            .await
            .map(|r| r.map(|_| ()))
        } else {
            tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect((jump_ep.dial_host(), jump_ep.port)),
            )
            .await
            .map(|r| r.map(|_| ()).map_err(anyhow::Error::from))
        };

        match jump_socket_res {
            Ok(Ok(())) => {
                let jump_tcp_lat = t0.elapsed().as_millis() as u64;
                let mut hops = Vec::new();
                if !jump_is_loopback
                    && let Some(ref up) = working_up_ep
                {
                    hops.push(up.clone());
                }
                hops.push(jump_ep.clone());
                match tokio::time::timeout(
                    Duration::from_secs(6),
                    anchor_gateway::dial::dial_hops(&hops, line.exit.host.trim(), line.exit.port),
                )
                .await
                {
                    Ok(Ok(s)) => {
                        drop(s);
                        let lat = t0.elapsed().as_millis() as u64;
                        HopDiagnosticStage {
                            id: "jump_vps".to_owned(),
                            title: "3. 专属跳板服务器（Jump VPS）".to_owned(),
                            title_en: "3. Dedicated Jump VPS".to_owned(),
                            status: "ok".to_owned(),
                            latency_ms: Some(lat),
                            detail: format!(
                                "跳板机 {} 认证通过，并已成功转接至目标住宅代理端口（{lat}ms）。",
                                jump_ep.redacted_label()
                            ),
                            detail_en: format!(
                                "Jump VPS {} authenticated and reached residential exit port ({lat}ms).",
                                jump_ep.redacted_label()
                            ),
                        }
                    }
                    Ok(Err(err)) => {
                        let err_str = err.to_string();
                        let is_jump_auth = err_str.to_ascii_lowercase().contains("407")
                            || err_str.contains("认证")
                            || err_str.to_ascii_lowercase().contains("auth");
                        if is_jump_auth {
                            jump_stage_failed = true;
                        }
                        HopDiagnosticStage {
                            id: "jump_vps".to_owned(),
                            title: "3. 专属跳板服务器（Jump VPS）".to_owned(),
                            title_en: "3. Dedicated Jump VPS".to_owned(),
                            status: if is_jump_auth { "failed" } else { "warning" }.to_owned(),
                            latency_ms: Some(jump_tcp_lat),
                            detail: if is_jump_auth {
                                format!(
                                    "跳板机 {} 端口在线，但跳板账密认证失败：{err_str}",
                                    jump_ep.redacted_label()
                                )
                            } else {
                                format!(
                                    "跳板机 {} 在线（{jump_tcp_lat}ms），但从跳板拨向住宅出口被拒或超时：{err_str}（请核对住宅商家后台是否已将跳板公网 IP 加入白名单）。",
                                    jump_ep.redacted_label()
                                )
                            },
                            detail_en: format!(
                                "Jump VPS {} reachable ({jump_tcp_lat}ms), relay to exit failed: {err_str}",
                                jump_ep.redacted_label()
                            ),
                        }
                    }
                    Err(_) => HopDiagnosticStage {
                        id: "jump_vps".to_owned(),
                        title: "3. 专属跳板服务器（Jump VPS）".to_owned(),
                        title_en: "3. Dedicated Jump VPS".to_owned(),
                        status: "warning".to_owned(),
                        latency_ms: Some(jump_tcp_lat),
                        detail: format!(
                            "跳板机 {} 端口可连通（{jump_tcp_lat}ms），但转接目标住宅代理超时（请核对跳板协议/账密或住宅商家白名单）。",
                            jump_ep.redacted_label()
                        ),
                        detail_en: format!(
                            "Jump VPS {} reachable ({jump_tcp_lat}ms), timed out relaying to residential exit.",
                            jump_ep.redacted_label()
                        ),
                    },
                }
            }
            Ok(Err(err)) => {
                jump_stage_failed = true;
                HopDiagnosticStage {
                    id: "jump_vps".to_owned(),
                    title: "3. 专属跳板服务器（Jump VPS）".to_owned(),
                    title_en: "3. Dedicated Jump VPS".to_owned(),
                    status: "failed".to_owned(),
                    latency_ms: None,
                    detail: format!(
                        "无法连接跳板机 {}：{err}（请检查 VPS 是否运行及云安全组是否放行端口）。",
                        jump_ep.redacted_label()
                    ),
                    detail_en: format!("Cannot connect to Jump VPS {}: {err}", jump_ep.redacted_label()),
                }
            }
            Err(_) => {
                jump_stage_failed = true;
                HopDiagnosticStage {
                    id: "jump_vps".to_owned(),
                    title: "3. 专属跳板服务器（Jump VPS）".to_owned(),
                    title_en: "3. Dedicated Jump VPS".to_owned(),
                    status: "failed".to_owned(),
                    latency_ms: None,
                    detail: format!(
                        "连接跳板机 {} 超时（>5s），请检查 VPS 是否开机、云安全组是否放行端口。",
                        jump_ep.redacted_label()
                    ),
                    detail_en: format!(
                        "Timed out (>5s) reaching Jump VPS {}. Check VPS firewall / security group.",
                        jump_ep.redacted_label()
                    ),
                }
            }
        }
    } else {
        jump_stage_failed = true;
        HopDiagnosticStage {
            id: "jump_vps".to_owned(),
            title: "3. 专属跳板服务器（Jump VPS）".to_owned(),
            title_en: "3. Dedicated Jump VPS".to_owned(),
            status: "failed".to_owned(),
            latency_ms: None,
            detail: "三跳模式尚未填写跳板服务器地址与端口（可在编辑专线中使用「一键 SSH 部署跳板」）。".to_owned(),
            detail_en: "3-Hop mode is missing Jump VPS host/port configuration.".to_owned(),
        }
    };
    if line.chain_mode == ChainMode::JumpChain {
        steps.push(DiagnosisStep {
            title: stage3.title.clone(),
            ok: stage3.status == "ok",
            detail: stage3.detail.clone(),
        });
    }
    stages.push(stage3);

    // Stage 4: End-to-End Residential Exit Verification + Cross-Mode Rescue
    let exit_t0 = Instant::now();
    match quick_test_line_mode(line, line.chain_mode, upstream_pair.clone()).await {
        Ok(ip) => {
            let exit_lat = exit_t0.elapsed().as_millis() as u64;
            if line.chain_mode != ChainMode::Direct && stages[1].status == "warning" {
                stages[1].status = "ok".to_owned();
                stages[1].detail = "本机前置上网通道已实测可正常转发外网流量。".to_owned();
                stages[1].detail_en = "Local upstream gateway verified end-to-end.".to_owned();
                if let Some(st0) = steps.first_mut() {
                    st0.ok = true;
                    st0.detail = stages[1].detail.clone();
                }
            }
            let exact_ip_drifted = line.protection_mode == ProtectionMode::ExactIpLock
                && line
                    .locked_ip
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some_and(|locked| !locked.eq_ignore_ascii_case(&ip));
            let gate_lock_latched = gate == Some(LineGateState::PausedByLock);
            let matches_lock = !exact_ip_drifted && !gate_lock_latched;

            let stage4 = HopDiagnosticStage {
                id: "exit_purity".to_owned(),
                title: "4. 固定住宅出口端到端核验".to_owned(),
                title_en: "4. Residential Exit Verification".to_owned(),
                status: if matches_lock { "ok" } else { "warning" }.to_owned(),
                latency_ms: Some(exit_lat),
                detail: if matches_lock {
                    format!("全链路打通，远端实测公网出口 {ip}（{exit_lat}ms）。")
                } else if exact_ip_drifted {
                    format!(
                        "链路已打通（出口 {ip}），但与当前精确锁定基线 {} 不一致，需复测确认更换出口。",
                        line.locked_ip.as_deref().unwrap_or("—")
                    )
                } else {
                    format!("远端链路可连通（出口 {ip}），但本地防漂移熔断锁尚未解除，请点「确认恢复」。")
                },
                detail_en: if matches_lock {
                    format!("End-to-end verified: public exit {ip} ({exit_lat}ms).")
                } else {
                    format!("Exit {ip} requires drift-lock confirmation before forwarding resumes.")
                },
            };
            steps.push(DiagnosisStep {
                title: "2. 实测当前连接方式握手与出口".to_owned(),
                ok: matches_lock,
                detail: stage4.detail.clone(),
            });
            stages.push(stage4);

            if !matches_lock {
                return LineDiagnosisReport {
                    line_id: line.id.clone(),
                    root_cause: "exit_drifted".to_owned(),
                    summary: format!(
                        "远端代理链路可连通（当前出口 {ip}），但防漂移锁正处于保护性拦截状态；确认新出口安全后点击「确认恢复」即可放行。"
                    ),
                    suggested_chain_mode: None,
                    steps,
                    stages,
                };
            }

            if !line.standby && line.local_port > 0 && stage1_status != "ok" {
                let (cause, msg) = if !line.enabled {
                    (
                        "line_disabled",
                        format!(
                            "远端住宅代理可正常连通（出口 {ip}），但该专线当前处于「已停用」状态，请在编辑中启用后再使用。"
                        ),
                    )
                } else if stage1_status == "failed" {
                    (
                        "local_port_conflict",
                        format!(
                            "远端住宅代理正常（出口 {ip}），但本地端口 127.0.0.1:{} 未成功监听（可能被其他程序占用），请在编辑中更换本地端口。",
                            line.local_port
                        ),
                    )
                } else {
                    (
                        "line_paused",
                        format!(
                            "远端住宅代理正常（出口 {ip}），但本地端口 :{} 当前处于手动暂停 / 流量配额暂停或启动复核中，恢复转发后即可连通。",
                            line.local_port
                        ),
                    )
                };
                return LineDiagnosisReport {
                    line_id: line.id.clone(),
                    root_cause: cause.to_owned(),
                    summary: msg,
                    suggested_chain_mode: None,
                    steps,
                    stages,
                };
            }

            LineDiagnosisReport {
                line_id: line.id.clone(),
                root_cause: "ok".to_owned(),
                summary: format!(
                    "4 阶段逐跳体检全部通过（实测出口 {ip} · {exit_lat}ms），点击「体检」即可刷新五项评分。"
                ),
                suggested_chain_mode: None,
                steps,
                stages,
            }
        }
        Err(err) => {
            let human_err = humanize_probe_error(&err, line.chain_mode);
            stages.push(HopDiagnosticStage {
                id: "exit_purity".to_owned(),
                title: "4. 固定住宅出口端到端核验".to_owned(),
                title_en: "4. Residential Exit Verification".to_owned(),
                status: "failed".to_owned(),
                latency_ms: None,
                detail: human_err.clone(),
                detail_en: format!("Residential exit handshake failed: {err}"),
            });
            steps.push(DiagnosisStep {
                title: "2. 实测当前连接方式握手".to_owned(),
                ok: false,
                detail: human_err,
            });

            // Smart cross-mode rescue test!
            if line.chain_mode == ChainMode::Direct && working_up_ep.is_some() {
                if let Ok(ip) =
                    quick_test_line_mode(line, ChainMode::UpstreamChain, upstream_pair).await
                {
                    steps.push(DiagnosisStep {
                        title: "3. 自动尝试「常规两跳」救援拨测".to_owned(),
                        ok: true,
                        detail: format!("经由本机上网通道（常规两跳）立刻打通，实测出口 {ip}！"),
                    });
                    return LineDiagnosisReport {
                        line_id: line.id.clone(),
                        root_cause: "wrong_chain_mode".to_owned(),
                        summary: format!(
                            "找到原因了：你的网络无法直接连该海外 IP，但切到「常规两跳」已实测打通（出口 {ip}）！点击下方按钮一键修复。"
                        ),
                        suggested_chain_mode: Some(ChainMode::UpstreamChain),
                        steps,
                        stages,
                    };
                }
            } else if line.chain_mode == ChainMode::UpstreamChain
                && (stage2_failed || !upstream_reachable)
                && let Ok(ip) = quick_test_line_mode(
                    line,
                    ChainMode::Direct,
                    anchor_gateway::UpstreamConfig::default(),
                )
                .await
            {
                steps.push(DiagnosisStep {
                    title: "3. 自动尝试「直连模式」救援拨测".to_owned(),
                    ok: true,
                    detail: format!("无需前置通道，直连该代理已成功打通（实测出口 {ip}）！"),
                });
                return LineDiagnosisReport {
                    line_id: line.id.clone(),
                    root_cause: "wrong_chain_mode".to_owned(),
                    summary: format!(
                        "找到原因了：你的本机前置通道未开启，但该静态 IP 支持直接连通（出口 {ip}）！点击下方按钮一键切换为「直连模式」。"
                    ),
                    suggested_chain_mode: Some(ChainMode::Direct),
                    steps,
                    stages,
                };
            }

            if jump_stage_failed {
                return LineDiagnosisReport {
                    line_id: line.id.clone(),
                    root_cause: "jump_vps_failed".to_owned(),
                    summary: "定位到第 3 跳「专属跳板 VPS」未打通：请检查跳板机 IP/端口/账密/云安全组，以及是否已将跳板公网 IP 填入静态住宅商家白名单。".to_owned(),
                    suggested_chain_mode: None,
                    steps,
                    stages,
                };
            }

            let effective_up_online = working_up_ep.is_some() && !stage2_failed;
            let (code, summary) =
                classify_proxy_failure(&err, line.chain_mode, has_auth, effective_up_online);
            LineDiagnosisReport {
                line_id: line.id.clone(),
                root_cause: code.to_owned(),
                summary,
                suggested_chain_mode: (code == "direct_blocked" && working_up_ep.is_some())
                    .then_some(ChainMode::UpstreamChain),
                steps,
                stages,
            }
        }
    }
}

async fn probe_family_ip_via_port(local_port: u16, urls: &[&str], expect_v6: bool) -> Option<(String, u64)> {
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{local_port}")).ok()?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?;
    for &url in urls {
        let start = Instant::now();
        if let Ok(resp) = client
            .get(url)
            .header(reqwest::header::CONNECTION, "close")
            .send()
            .await
            && resp.status().is_success()
            && let Ok(text) = resp.text().await
        {
            let candidate = if text.trim_start().starts_with('{') {
                serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|j| j.get("ip").and_then(|v| v.as_str()).map(str::to_owned))
            } else {
                Some(text.trim().to_owned())
            };
            if let Some(raw_ip) = candidate
                && let Ok(parsed) = raw_ip.trim().parse::<std::net::IpAddr>()
                && parsed.is_ipv6() == expect_v6
            {
                return Some((parsed.to_string(), start.elapsed().as_millis() as u64));
            }
        }
    }
    None
}

/// Simultaneously verifies IPv4 and IPv6 exit visibility through `127.0.0.1:<local_port>`
/// to catch dual-stack IPv6 leaks when a residential proxy only provides a static IPv4 baseline.
pub async fn check_line_dual_stack(line: &FixedLineConfig, local_port: u16) -> DualStackCheckResult {
    let checked_at = Utc::now();
    let v4_fut = probe_family_ip_via_port(
        local_port,
        &["https://api4.ipify.org?format=json", "https://ipv4.icanhazip.com"],
        false,
    );
    let v6_fut = probe_family_ip_via_port(
        local_port,
        &["https://api6.ipify.org?format=json", "https://ipv6.icanhazip.com"],
        true,
    );
    let (v4, v6) = tokio::join!(v4_fut, v6_fut);

    let ipv4_matches_lock = if line.protection_mode == ProtectionMode::ExactIpLock {
        match (
            &v4,
            line.locked_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| s.parse::<std::net::Ipv4Addr>().is_ok()),
        ) {
            (Some((ip, _)), Some(locked)) => Some(ip.eq_ignore_ascii_case(locked)),
            _ => None,
        }
    } else {
        None
    };

    let (verdict_level, summary, summary_en) = match (&v4, &v6, ipv4_matches_lock) {
        (None, None, _) => (
            "error".to_owned(),
            "IPv4 与 IPv6 均未取得出口地址，请先检查专线连通性。".to_owned(),
            "Neither IPv4 nor IPv6 returned an exit IP; check line connectivity.".to_owned(),
        ),
        (Some((ip4, _)), _, Some(false)) => (
            "error".to_owned(),
            format!("IPv4 出口 ({ip4}) 与当前精确锁定基线不一致！请立即复测确认。"),
            format!("IPv4 exit ({ip4}) differs from locked baseline! Re-verify immediately."),
        ),
        (Some((_ip4, lat4)), None, _) => (
            "ok".to_owned(),
            format!("纯净单栈 IPv4（{lat4}ms）· 远端 IPv6 不可达（0 双栈 IPv6 旁路风险）。"),
            format!("Clean single-stack IPv4 ({lat4}ms) · IPv6 closed (zero dual-stack IPv6 leak risk)."),
        ),
        (Some((_ip4, _)), Some((ip6, _)), _) => (
            "warn".to_owned(),
            format!(
                "检测到双栈出口同时在线（含 IPv6 {ip6}）：访问优先走 IPv6 的站点（如 Anthropic / Google）将暴露该 IPv6 出口，请确认其同属目标地区住宅段，或使用隔离浏览器以锁定预期出口。"
            ),
            format!(
                "Dual-stack IPv4 + IPv6 ({ip6}) active: IPv6-preferring services will observe the IPv6 exit."
            ),
        ),
        (None, Some((ip6, _)), _) => (
            "warn".to_owned(),
            format!("仅检测到纯 IPv6 出口 ({ip6})，IPv4 站点的访问可能会失败。"),
            format!("IPv6-only exit ({ip6}) detected; IPv4-only services may fail."),
        ),
    };

    DualStackCheckResult {
        line_id: line.id.clone(),
        ipv4_ok: v4.is_some(),
        ipv4_exit: v4.as_ref().map(|x| x.0.clone()),
        ipv4_latency_ms: v4.as_ref().map(|x| x.1),
        ipv4_matches_lock,
        ipv6_reachable: v6.is_some(),
        ipv6_exit: v6.as_ref().map(|x| x.0.clone()),
        ipv6_latency_ms: v6.as_ref().map(|x| x.1),
        verdict_level,
        summary,
        summary_en,
        checked_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connectivity_doctor_classifies_auth_upstream_whitelist_and_direct_block_accurately() {
        let (c1, _) = classify_proxy_failure("HTTP 407 Proxy Auth Required", ChainMode::UpstreamChain, true, true);
        assert_eq!(c1, "auth_failed");

        let (c2, _) = classify_proxy_failure("connection refused", ChainMode::UpstreamChain, true, false);
        assert_eq!(c2, "upstream_offline");

        let (c3, _) = classify_proxy_failure("SOCKS5 reply=0x02 not allowed", ChainMode::JumpChain, false, true);
        assert_eq!(c3, "whitelist_required");

        let (c4, _) = classify_proxy_failure("operation timed out", ChainMode::Direct, true, true);
        assert_eq!(c4, "direct_blocked");
    }

    #[test]
    fn humanizes_common_proxy_errors_with_actionable_guidance() {
        assert!(humanize_probe_error("HTTP 407 Proxy Auth Required", ChainMode::UpstreamChain).contains("账号或密码"));
        assert!(humanize_probe_error("operation timed out", ChainMode::Direct).contains("常规两跳"));
        assert!(humanize_probe_error("connection refused (os error 10061)", ChainMode::UpstreamChain).contains("重新检测"));
        assert!(humanize_probe_error("SOCKS5 reply=0x05", ChainMode::UpstreamChain).contains("白名单"));
    }

    #[test]
    fn official_build_hmac_attestation_distinguishes_official_and_community_builds() {
        let community = build_intel_attestation_headers("203.0.113.18", 1_766_640_000, None);
        assert!(community.iter().any(|(k, v)| *k == "X-AnchorIP-Build" && v == "community"));
        assert!(!community.iter().any(|(k, _)| *k == "X-AnchorIP-Signature"));

        let official = build_intel_attestation_headers(
            "203.0.113.18",
            1_766_640_000,
            Some("secret_build_key_v1"),
        );
        assert!(official.iter().any(|(k, v)| *k == "X-AnchorIP-Build" && v == "official"));
        let sig1 = official
            .iter()
            .find(|(k, _)| *k == "X-AnchorIP-Signature")
            .map(|(_, v)| v.clone())
            .expect("signature header");
        assert_eq!(sig1.len(), 64);

        let different_ip = build_intel_attestation_headers(
            "203.0.113.99",
            1_766_640_000,
            Some("secret_build_key_v1"),
        );
        let sig2 = different_ip
            .iter()
            .find(|(k, _)| *k == "X-AnchorIP-Signature")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_ne!(sig1, sig2);
    }

    #[test]
    fn rotation_detected_caps_score_and_refuses_a_plus() {
        let (score_clean, grade_clean, _) = score_purity(
            true,
            false,
            Some("isp"),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            false,
        );
        assert_eq!(score_clean, 100);
        assert_eq!(grade_clean, "A+");

        let (score_rot, grade_rot, verdict_rot) = score_purity(
            false,
            true,
            Some("isp"),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            false,
        );
        assert!(score_rot <= 55);
        assert!(grade_rot == "C" || grade_rot == "D");
        assert!(verdict_rot.contains("轮换"));

        let ips = collect_unique_ips(&[
            Some("203.0.113.10"),
            Some("203.0.113.10"),
            Some("198.51.100.42"),
            Some("not-an-ip"),
        ]);
        assert_eq!(ips, vec!["203.0.113.10".to_owned(), "198.51.100.42".to_owned()]);
    }

    #[test]
    fn verifying_gate_requires_positive_country_or_multi_witness_proof() {
        use anchor_gateway::{ProxyEndpoint, ProxyProtocol};

        let mut region_line = FixedLineConfig {
            id: "l_reg".to_owned(),
            name: "US Region Locked".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.10".to_owned(),
                port: 1080,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::RegionLock,
            locked_ip: None,
            locked_country_code: Some("US".to_owned()),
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
        };

        // RegionLock MUST NOT release Verifying when country_code is None (e.g. ipify fallback)
        assert!(!can_release_verifying_gate(
            &region_line,
            Some("203.0.113.10"),
            None,
            false,
            false,
            true,
        ));
        assert!(!can_release_verifying_gate(
            &region_line,
            Some("203.0.113.10"),
            Some("DE"),
            false,
            false,
            false,
        ));
        assert!(can_release_verifying_gate(
            &region_line,
            Some("203.0.113.10"),
            Some("us"),
            false,
            false,
            false,
        ));

        // ExactIpLock without locked_ip baseline MUST NOT release on single-source sentinel
        region_line.protection_mode = ProtectionMode::ExactIpLock;
        region_line.locked_ip = None;
        assert!(!can_release_verifying_gate(
            &region_line,
            Some("203.0.113.10"),
            Some("US"),
            false,
            false,
            false,
        ));
        assert!(can_release_verifying_gate(
            &region_line,
            Some("203.0.113.10"),
            Some("US"),
            false,
            false,
            true,
        ));
        // Rotating proxy NEVER releases Verifying
        assert!(!can_release_verifying_gate(
            &region_line,
            Some("203.0.113.10"),
            Some("US"),
            true,
            false,
            true,
        ));
    }
}
