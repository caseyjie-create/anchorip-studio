use crate::model::{FixedLineConfig, ProbeReport, ProtectionMode};
use crate::{probe, storage};
use anchor_gateway::{ChainMode, GatewayManager, LineSpec, ProxyEndpoint, UpstreamConfig};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tokio::sync::Semaphore;

const MAX_BATCH_VERIFY_ITEMS: usize = 50;
const BATCH_VERIFY_CONCURRENCY: usize = 4;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchVerifyCandidateResult {
    pub index: usize,
    pub raw_proxy: String,
    pub label: String,
    pub redacted_endpoint: String,
    pub report: ProbeReport,
    pub subnet24: Option<String>,
    pub duplicate_in_batch: bool,
    pub collides_with_pool_ip: bool,
    pub collides_with_pool_subnet: bool,
    pub recommended_import: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchVerifyProgressEvent {
    pub completed: usize,
    pub total: usize,
    pub latest: BatchVerifyCandidateResult,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchVerifySummary {
    pub total: usize,
    pub passed_count: usize,
    pub recommended_count: usize,
    pub failed_count: usize,
    pub collision_count: usize,
    pub results: Vec<BatchVerifyCandidateResult>,
}

pub fn ipv4_subnet_24(ip: &str) -> Option<String> {
    let parts: Vec<&str> = ip.trim().split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        Some(format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]))
    } else {
        None
    }
}

pub fn parse_batch_candidates(raw_text: &str) -> Vec<(String, ProxyEndpoint, String)> {
    let mut out = Vec::new();
    for (idx, raw_line) in raw_text.lines().enumerate() {
        if out.len() >= MAX_BATCH_VERIFY_ITEMS {
            break;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((ep, label_opt)) = storage::parse_single_proxy(trimmed) {
            let label = label_opt
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("候选 #{:02} ({}:{})", idx + 1, ep.host, ep.port));
            out.push((trimmed.to_owned(), ep, label));
        }
    }
    out
}

/// Evaluates batch-internal duplicates, pool IP / `/24` collisions, and import recommendations.
pub fn annotate_batch_collisions(
    results: &mut [BatchVerifyCandidateResult],
    existing_lines: &[FixedLineConfig],
    existing_probes: &HashMap<String, ProbeReport>,
) {
    let mut pool_ips: HashSet<String> = HashSet::new();
    let mut pool_subnets: HashSet<String> = HashSet::new();
    for line in existing_lines {
        let static_host_ip = {
            let h = line.exit.host.trim();
            h.parse::<std::net::IpAddr>().ok().map(|_| h)
        };
        if let Some(ip) = existing_probes
            .get(&line.id)
            .and_then(|p| p.exit_ip.as_deref())
            .or(line.locked_ip.as_deref())
            .or(static_host_ip)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            pool_ips.insert(ip.to_ascii_lowercase());
            if let Some(sub) = ipv4_subnet_24(ip) {
                pool_subnets.insert(sub);
            }
        }
    }

    let mut seen_batch_ips: HashSet<String> = HashSet::new();
    for item in results.iter_mut() {
        let exit_opt = item
            .report
            .exit_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        item.subnet24 = exit_opt.as_deref().and_then(ipv4_subnet_24);

        if let Some(ip) = exit_opt.as_deref() {
            item.duplicate_in_batch = !seen_batch_ips.insert(ip.to_owned());
            item.collides_with_pool_ip = pool_ips.contains(ip);
        } else {
            item.duplicate_in_batch = false;
            item.collides_with_pool_ip = false;
        }
        item.collides_with_pool_subnet = item
            .subnet24
            .as_deref()
            .is_some_and(|s| pool_subnets.contains(s));

        item.recommended_import = item.report.ok
            && item.report.score >= 75
            && !item.report.rotation_detected
            && !item.duplicate_in_batch
            && !item.collides_with_pool_ip;
    }
}

/// Concurrently pre-verifies up to 50 candidate static residential proxies using ephemeral `:0`
/// loopback gateways (zero impact on live `:18101+` ports) with a 4-way concurrency semaphore
/// to prevent upstream 429 rate-limiting.
#[allow(clippy::too_many_arguments)]
pub async fn run_batch_pre_verify(
    raw_text: &str,
    chain_mode: ChainMode,
    upstream_pair: UpstreamConfig,
    existing_lines: Vec<FixedLineConfig>,
    existing_probes: HashMap<String, ProbeReport>,
    proxycheck_key: Option<String>,
    ipqs_key: Option<String>,
    app_handle: Option<AppHandle>,
) -> Result<BatchVerifySummary, String> {
    let candidates = parse_batch_candidates(raw_text);
    if candidates.is_empty() {
        return Err("未识别到有效的代理地址，请每行粘贴一条（如 socks5://user:pass@ip:port 或 ip:port:user:pass）".to_owned());
    }

    let total = candidates.len();
    let sem = Arc::new(Semaphore::new(BATCH_VERIFY_CONCURRENCY));
    let completed_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(total);

    for (index, (raw_proxy, endpoint, label)) in candidates.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let upstream_clone = upstream_pair.clone();
        let pc_key = proxycheck_key.clone();
        let iq_key = ipqs_key.clone();
        let app_h = app_handle.clone();
        let counter = Arc::clone(&completed_counter);

        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            let redacted_endpoint = endpoint.redacted_label();
            let report = probe_single_ephemeral(
                index,
                &label,
                endpoint,
                chain_mode,
                upstream_clone,
                pc_key.as_deref(),
                iq_key.as_deref(),
            )
            .await;

            let mut item = BatchVerifyCandidateResult {
                index,
                raw_proxy,
                label,
                redacted_endpoint,
                subnet24: report.exit_ip.as_deref().and_then(ipv4_subnet_24),
                report,
                duplicate_in_batch: false,
                collides_with_pool_ip: false,
                collides_with_pool_subnet: false,
                recommended_import: false,
            };
            item.recommended_import =
                item.report.ok && item.report.score >= 75 && !item.report.rotation_detected;

            let done = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if let Some(app) = app_h {
                let _ = app.emit(
                    "anchorip://batch-verify-progress",
                    &BatchVerifyProgressEvent {
                        completed: done,
                        total,
                        latest: item.clone(),
                    },
                );
            }
            item
        }));
    }

    let mut results = Vec::with_capacity(total);
    for h in handles {
        if let Ok(item) = h.await {
            results.push(item);
        }
    }
    results.sort_by_key(|r| r.index);
    annotate_batch_collisions(&mut results, &existing_lines, &existing_probes);

    // Sort view-friendly order: recommended first, then by purity score descending, then latency ascending
    results.sort_by(|a, b| {
        b.recommended_import
            .cmp(&a.recommended_import)
            .then_with(|| b.report.ok.cmp(&a.report.ok))
            .then_with(|| b.report.score.cmp(&a.report.score))
            .then_with(|| {
                a.report
                    .latency_ms
                    .unwrap_or(u64::MAX)
                    .cmp(&b.report.latency_ms.unwrap_or(u64::MAX))
            })
    });

    let passed_count = results.iter().filter(|r| r.report.ok).count();
    let recommended_count = results.iter().filter(|r| r.recommended_import).count();
    let failed_count = total.saturating_sub(passed_count);
    let collision_count = results
        .iter()
        .filter(|r| r.duplicate_in_batch || r.collides_with_pool_ip || r.collides_with_pool_subnet)
        .count();

    Ok(BatchVerifySummary {
        total,
        passed_count,
        recommended_count,
        failed_count,
        collision_count,
        results,
    })
}

async fn probe_single_ephemeral(
    index: usize,
    label: &str,
    endpoint: ProxyEndpoint,
    chain_mode: ChainMode,
    upstream_pair: UpstreamConfig,
    proxycheck_key: Option<&str>,
    ipqs_key: Option<&str>,
) -> ProbeReport {
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", 0)).await {
        Ok(l) => l,
        Err(e) => {
            return ProbeReport {
                line_id: format!("batch_{index}"),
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
                degraded_risk_signals: false,
                score: 0,
                grade: "F".to_owned(),
                verdict: format!("本地临时探测端口分配失败: {e}"),
                intel_provider: None,
                fraud_score: None,
                secondary_intel_source: None,
                lock_triggered: false,
                lock_message: None,
                probed_at: chrono::Utc::now(),
                error: Some(e.to_string()),
            };
        }
    };
    let temp_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    drop(listener);

    let temp_gw = GatewayManager::new();
    temp_gw.set_upstream(upstream_pair);
    let temp_line = FixedLineConfig {
        id: format!("batch_{index}"),
        name: label.to_owned(),
        region_tag: String::new(),
        local_port: temp_port,
        enabled: true,
        chain_mode,
        jump: None,
        ssh_jump: None,
        exit: endpoint,
        lan_share: false,
        lan_username: None,
        lan_password: None,
        manual_paused: false,
        quota_paused: false,
        protection_mode: ProtectionMode::AlertOnly,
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
    };
    let _ = temp_gw
        .sync_lines(vec![LineSpec {
            id: temp_line.id.clone(),
            name: temp_line.name.clone(),
            local_port: temp_port,
            enabled: true,
            chain_mode,
            jump: None,
            exit: temp_line.exit.clone(),
            lan_share: false,
            lan_username: None,
            lan_password: None,
        }])
        .await;

    let (mut report, _) = probe::probe_line_and_enforce(&temp_line, &temp_gw, true).await;
    temp_gw.shutdown_all();
    if proxycheck_key.is_some() || ipqs_key.is_some() {
        probe::enrich_report_with_secondary_intel(&mut report, proxycheck_key, ipqs_key).await;
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_gateway::ProxyProtocol;

    fn mock_report(id: &str, ip: &str, score: u8, ok: bool) -> ProbeReport {
        ProbeReport {
            line_id: id.to_owned(),
            ok,
            exit_ip: Some(ip.to_owned()),
            secondary_ip: Some(ip.to_owned()),
            dual_source_match: true,
            witness_count: 2,
            witness_ips: vec![ip.to_owned()],
            rotation_detected: false,
            sentinel_checked_at: None,
            latency_ms: Some(120),
            country: Some("US".to_owned()),
            country_code: Some("US".to_owned()),
            city: None,
            timezone: None,
            asn: None,
            asn_type: None,
            org: None,
            company_type: None,
            is_dual_isp: Some(true),
            is_datacenter: Some(false),
            is_proxy: Some(false),
            is_vpn: Some(false),
            is_tor: Some(false),
            is_abuser: Some(false),
            degraded_risk_signals: false,
            score,
            grade: if score >= 85 { "A+" } else { "C" }.to_owned(),
            verdict: "ok".to_owned(),
            intel_provider: None,
            fraud_score: None,
            secondary_intel_source: None,
            lock_triggered: false,
            lock_message: None,
            probed_at: chrono::Utc::now(),
            error: None,
        }
    }

    #[test]
    fn batch_collision_annotator_flags_duplicates_pool_ip_and_subnet_24() {
        let existing_line = FixedLineConfig {
            id: "existing_1".to_owned(),
            name: "Existing US".to_owned(),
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
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: Some("203.0.113.10".to_owned()),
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

        let mut items = vec![
            BatchVerifyCandidateResult {
                index: 0,
                raw_proxy: "socks5://198.51.100.5:1080".to_owned(),
                label: "Clean 1".to_owned(),
                redacted_endpoint: "socks5://198.51.100.5:1080".to_owned(),
                report: mock_report("b0", "198.51.100.5", 95, true),
                subnet24: None,
                duplicate_in_batch: false,
                collides_with_pool_ip: false,
                collides_with_pool_subnet: false,
                recommended_import: false,
            },
            BatchVerifyCandidateResult {
                index: 1,
                raw_proxy: "socks5://198.51.100.5:1081".to_owned(),
                label: "Dup in batch".to_owned(),
                redacted_endpoint: "socks5://198.51.100.5:1081".to_owned(),
                report: mock_report("b1", "198.51.100.5", 95, true),
                subnet24: None,
                duplicate_in_batch: false,
                collides_with_pool_ip: false,
                collides_with_pool_subnet: false,
                recommended_import: false,
            },
            BatchVerifyCandidateResult {
                index: 2,
                raw_proxy: "socks5://203.0.113.55:1080".to_owned(),
                label: "Same /24".to_owned(),
                redacted_endpoint: "socks5://203.0.113.55:1080".to_owned(),
                report: mock_report("b2", "203.0.113.55", 90, true),
                subnet24: None,
                duplicate_in_batch: false,
                collides_with_pool_ip: false,
                collides_with_pool_subnet: false,
                recommended_import: false,
            },
            BatchVerifyCandidateResult {
                index: 3,
                raw_proxy: "socks5://203.0.113.10:1080".to_owned(),
                label: "Exact pool collision".to_owned(),
                redacted_endpoint: "socks5://203.0.113.10:1080".to_owned(),
                report: mock_report("b3", "203.0.113.10", 95, true),
                subnet24: None,
                duplicate_in_batch: false,
                collides_with_pool_ip: false,
                collides_with_pool_subnet: false,
                recommended_import: false,
            },
        ];

        annotate_batch_collisions(&mut items, &[existing_line], &HashMap::new());
        assert!(items[0].recommended_import);
        assert!(items[1].duplicate_in_batch && !items[1].recommended_import);
        assert!(items[2].collides_with_pool_subnet && !items[2].collides_with_pool_ip);
        assert!(items[3].collides_with_pool_ip && !items[3].recommended_import);

        // Unprobed pool/standby line without locked_ip still falls back to IP literal in exit.host
        let unprobed_ip_line = FixedLineConfig {
            id: "unprobed_1".to_owned(),
            name: "Unprobed Standby".to_owned(),
            region_tag: String::new(),
            local_port: 0,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.5".to_owned(),
                port: 1080,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::AlertOnly,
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
            standby: true,
            domain_guard: anchor_gateway::LineDomainGuard::default(),
            sticky_session: None,
            auto_failover_standby: false,
            failover_consecutive_threshold: 3,
            created_at: None,
            note: String::new(),
        };
        annotate_batch_collisions(&mut items[..1], &[unprobed_ip_line], &HashMap::new());
        assert!(items[0].collides_with_pool_ip && !items[0].recommended_import);
    }
}
