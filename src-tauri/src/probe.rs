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
                "本机上网通道未开启或端口变化：请先打开你的上网工具并点上方「重新检测」，若在海外请切换为「直连模式」".to_owned()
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

    // When the live fixed port is paused (PausedByLock / PausedManual) or not actively forwarding,
    // probe through a short-lived loopback-only ephemeral gateway so the live port stays 100%
    // Fail-Closed while we still measure the true real-time residential exit without self-blocking.
    let mut temp_gw_holder: Option<GatewayManager> = None;
    let probe_port = if live_port_active {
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
    let client = match reqwest::Client::builder()
        .proxy(match reqwest::Proxy::all(&proxy_url) {
            Ok(p) => p,
            Err(err) => {
                if let Some(gw) = temp_gw_holder {
                    gw.shutdown_all();
                }
                return failed_report(line, format!("本地代理构建失败: {err}"), probed_at);
            }
        })
        .timeout(Duration::from_secs(14))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            if let Some(gw) = temp_gw_holder {
                gw.shutdown_all();
            }
            return failed_report(line, format!("探测客户端构建失败: {err}"), probed_at);
        }
    };

    // Dual-source exit IP verification through the dedicated or isolated residential line port
    let start = Instant::now();
    let (primary_res, secondary_res) = tokio::join!(
        fetch_ipwho(&client),
        fetch_ipify(&client),
    );
    let latency_ms = start.elapsed().as_millis() as u64;
    if let Some(gw) = temp_gw_holder {
        gw.shutdown_all();
    }

    let (primary_ip, mut country, mut country_code, mut city, mut timezone, mut asn, mut org) =
        match primary_res {
            Ok(v) => v,
            Err(err) => {
                // Fallback if ipwho.is fails but secondary succeeded
                match &secondary_res {
                    Ok(sec_ip) => (sec_ip.clone(), None, None, None, None, None, None),
                    Err(_) => {
                        return failed_report(
                            line,
                            humanize_probe_error(&err.to_string(), line.chain_mode),
                            probed_at,
                        );
                    }
                }
            }
        };

    let secondary_ip = secondary_res.ok();
    let dual_source_match = secondary_ip
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case(&primary_ip));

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
                if let Some(expected_ip) = line.locked_ip.as_deref().filter(|s| !s.is_empty())
                    && !expected_ip.eq_ignore_ascii_case(&primary_ip)
                {
                    let msg = format!(
                        "精确 IP 锁定触发熔断：锁定基准 {}，实测变为 {}",
                        expected_ip, primary_ip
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
                            detail: Some(format!("原 IP: {expected_ip} -> 新 IP: {primary_ip}")),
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
        }
    }

    let report = ProbeReport {
        line_id: line.id.clone(),
        ok: true,
        exit_ip: Some(primary_ip),
        secondary_ip,
        dual_source_match,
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
    company_type: Option<&str>,
    is_dc: Option<bool>,
    is_proxy: Option<bool>,
    is_vpn: Option<bool>,
    is_tor: Option<bool>,
    is_abuser: Option<bool>,
    degraded: bool,
) -> (u8, String, String) {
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
        .map(str::to_owned);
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

async fn fetch_ipify(client: &reqwest::Client) -> anyhow::Result<String> {
    let text = client
        .get("https://api.ipify.org")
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
pub struct LineDiagnosisReport {
    pub line_id: String,
    pub root_cause: String,
    pub summary: String,
    pub suggested_chain_mode: Option<ChainMode>,
    pub steps: Vec<DiagnosisStep>,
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
            "当前专线设为「常规两跳」，但未检测到可用的本机上网通道：请先打开你的日常上网工具，或在海外网络下切换为「直连模式」。".to_owned(),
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

/// 3-Second Smart Connectivity Doctor: tests local upstream, current chain mode, and automatic
/// fallback chain mode (`Direct` <-> `UpstreamChain`) to pinpoint the exact fix for beginners.
pub async fn diagnose_line_connectivity(
    line: &FixedLineConfig,
    upstream_pair: anchor_gateway::UpstreamConfig,
    upstream_reachable: bool,
) -> LineDiagnosisReport {
    let mut steps = Vec::new();
    let has_auth = line
        .exit
        .username
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty());

    steps.push(DiagnosisStep {
        title: "1. 检查本机前置上网通道".to_owned(),
        ok: upstream_reachable || line.chain_mode == ChainMode::Direct,
        detail: if upstream_reachable {
            "本机前置上网通道在线，可正常承载「常规两跳」转发。".to_owned()
        } else if line.chain_mode == ChainMode::Direct {
            "未检测到本机前置通道（当前为直连模式）。".to_owned()
        } else {
            "未检测到可用的本机前置上网通道，两跳模式无法发出第一跳请求。".to_owned()
        },
    });

    match quick_test_line_mode(line, line.chain_mode, upstream_pair.clone()).await {
        Ok(ip) => {
            steps.push(DiagnosisStep {
                title: "2. 实测当前连接方式握手与出口".to_owned(),
                ok: true,
                detail: format!("当前模式已正常打通，实测返回公网出口 {ip}。"),
            });
            LineDiagnosisReport {
                line_id: line.id.clone(),
                root_cause: "ok".to_owned(),
                summary: format!("当前专线连接完全正常（实测出口 {ip}），点击「体检」刷新状态即可。"),
                suggested_chain_mode: None,
                steps,
            }
        }
        Err(err) => {
            steps.push(DiagnosisStep {
                title: "2. 实测当前连接方式握手".to_owned(),
                ok: false,
                detail: humanize_probe_error(&err, line.chain_mode),
            });

            // Smart cross-mode rescue test!
            if line.chain_mode == ChainMode::Direct && upstream_reachable {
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
                    };
                }
            } else if line.chain_mode == ChainMode::UpstreamChain && !upstream_reachable
                && let Ok(ip) =
                    quick_test_line_mode(line, ChainMode::Direct, anchor_gateway::UpstreamConfig::default()).await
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
                };
            }

            let (code, summary) =
                classify_proxy_failure(&err, line.chain_mode, has_auth, upstream_reachable);
            LineDiagnosisReport {
                line_id: line.id.clone(),
                root_cause: code.to_owned(),
                summary,
                suggested_chain_mode: (code == "direct_blocked" && upstream_reachable)
                    .then_some(ChainMode::UpstreamChain),
                steps,
            }
        }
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
}
