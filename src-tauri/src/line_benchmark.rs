//! Per-hop Latency Waterfall & AI Streaming Keep-Alive (SSE / Long-Connection) Benchmark.
//!
//! Runs exclusively over a temporary unguarded loopback listener (zero Domain Guard self-blocking,
//! zero disruption to production `:18101+` ports) and uses <30 KB total traffic so metered
//! residential GB quotas are never wasted.

use crate::model::FixedLineConfig;
use crate::probe::build_intel_attestation_headers;
use anchor_gateway::{
    GatewayManager, HopTimingSegment, LineSpec, UpstreamConfig, dial_for_line_timed,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::time::timeout;

const STREAM_PING_ENDPOINT: &str = "https://api.anchor-ip.cc/api/v1/stream-ping";
const FALLBACK_PING_URL: &str = "https://api.anchor-ip.cc/api/v1/ip-echo";
const OFFICIAL_BUILD_KEY: Option<&str> = option_env!("ANCHORIP_OFFICIAL_BUILD_KEY");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamStabilityReport {
    pub mode: String, // "sse" | "keepalive_fallback"
    pub target_frames: u32,
    pub received_frames: u32,
    pub duration_ms: u64,
    pub max_gap_ms: u64,
    pub dropped_early: bool,
    pub stable: bool,
    pub verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LineBenchmarkReport {
    pub line_id: String,
    pub line_name: String,
    pub target_host: String,
    pub segments: Vec<HopTimingSegment>,
    pub target_ttfb_ms: Option<u64>,
    pub total_waterfall_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bottleneck_role: Option<String>,
    pub bottleneck_advice: String,
    pub samples_ms: Vec<u64>,
    pub p50_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub loss_pct: u8,
    pub stream: StreamStabilityReport,
    pub tested_at: DateTime<Utc>,
}

pub fn compute_latency_stats(samples: &[u64]) -> (Option<u64>, Option<u64>, Option<u64>) {
    if samples.is_empty() {
        return (None, None, None);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let p50 = sorted[sorted.len() / 2];
    let p95_idx = ((sorted.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    let p95 = sorted[p95_idx];
    let jitter = if samples.len() >= 2 {
        let mut diffs: u64 = 0;
        for w in samples.windows(2) {
            diffs = diffs.saturating_add(w[0].abs_diff(w[1]));
        }
        diffs / (samples.len() as u64 - 1)
    } else {
        0
    };
    (Some(p50), Some(p95), Some(jitter))
}

pub fn analyze_bottleneck(
    segments: &[HopTimingSegment],
    target_ttfb_ms: Option<u64>,
) -> (Option<String>, String) {
    let mut items: Vec<(String, u64)> = segments
        .iter()
        .map(|s| (s.role.clone(), s.total_ms))
        .collect();
    if let Some(ttfb) = target_ttfb_ms {
        items.push(("target_tls_ttfb".to_owned(), ttfb));
    }
    let total: u64 = items.iter().map(|(_, ms)| *ms).sum();
    if total == 0 {
        return (None, "延迟极低，链路响应通畅".to_owned());
    }
    let Some((role, max_ms)) = items.into_iter().max_by_key(|(_, ms)| *ms) else {
        return (None, "链路延迟均衡".to_owned());
    };
    let share_pct = ((max_ms as f64 / total as f64) * 100.0).round() as u64;
    let advice = match role.as_str() {
        "upstream" if share_pct >= 45 => format!(
            "主要耗时在「本机上游通道」（{max_ms}ms，占 {share_pct}%）：建议切换更快的本地上游节点或对比备用上游"
        ),
        "jump" if share_pct >= 45 => format!(
            "主要耗时在「固定跳板机」（{max_ms}ms，占 {share_pct}%）：建议检查跳板 VPS 负载或选择更近区域的跳板"
        ),
        "exit" if share_pct >= 45 => format!(
            "主要耗时在「静态住宅代理本身」（{max_ms}ms，占 {share_pct}%）：该住宅段晚高峰负载较高，可结合 SSE 稳态决定是否换段"
        ),
        "target_tls_ttfb" => format!(
            "代理各跳均较快，主要耗时为出口至目标站 TLS/首包（{max_ms}ms，占 {share_pct}%），属于正常跨洋距离"
        ),
        _ => format!("各跳耗时分布较均衡（总耗时 {total}ms）"),
    };
    (Some(role), advice)
}

async fn spawn_temp_benchmark_port(spec: &LineSpec, upstream: &UpstreamConfig) -> Result<(GatewayManager, u16)> {
    let probe_sock = TcpListener::bind(("127.0.0.1", 0)).await?;
    let temp_port = probe_sock.local_addr()?.port();
    drop(probe_sock);

    let mut temp_spec = spec.clone();
    temp_spec.local_port = temp_port;
    temp_spec.lan_share = false;
    temp_spec.enabled = true;

    let temp_gw = GatewayManager::new();
    temp_gw.set_upstream(upstream.clone());
    temp_gw.sync_lines(vec![temp_spec]).await?;
    Ok((temp_gw, temp_port))
}

fn normalize_benchmark_target_host(raw: Option<&str>) -> String {
    let input = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("api.anthropic.com");
    if let Ok(parsed) = reqwest::Url::parse(input)
        && let Some(h) = parsed.host_str()
    {
        return h
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_owned();
    }
    let without_scheme = if input
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &input[8..]
    } else if input
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &input[7..]
    } else {
        input
    };
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let norm = anchor_gateway::domain_guard::normalize_target_host(authority);
    if norm.is_empty() {
        "api.anthropic.com".to_owned()
    } else {
        norm
    }
}

/// Runs a full per-hop latency breakdown + 6-sample P50/P95 jitter check + SSE streaming keep-alive test.
pub async fn benchmark_line_hops_and_stream(
    line: &FixedLineConfig,
    effective_spec: &LineSpec,
    upstream: &UpstreamConfig,
    target_host: Option<&str>,
    stream_frames: u32,
    stream_interval_ms: u64,
) -> Result<LineBenchmarkReport> {
    let clean_target_owned = normalize_benchmark_target_host(target_host);
    let clean_target = clean_target_owned.as_str();

    // 1. Per-hop timed dial directly to target_host:443
    let timed_res = dial_for_line_timed(effective_spec, upstream, clean_target, 443).await;
    let segments = match timed_res {
        Ok(out) => {
            drop(out.stream);
            out.segments
        }
        Err(err) => {
            return Ok(LineBenchmarkReport {
                line_id: line.id.clone(),
                line_name: line.name.clone(),
                target_host: clean_target.to_owned(),
                segments: Vec::new(),
                target_ttfb_ms: None,
                total_waterfall_ms: 0,
                bottleneck_role: Some("dial_failed".to_owned()),
                bottleneck_advice: format!("逐跳拨号失败：{err}"),
                samples_ms: Vec::new(),
                p50_ms: None,
                p95_ms: None,
                jitter_ms: None,
                loss_pct: 100,
                stream: StreamStabilityReport {
                    mode: "sse".to_owned(),
                    target_frames: stream_frames,
                    received_frames: 0,
                    duration_ms: 0,
                    max_gap_ms: 0,
                    dropped_early: true,
                    stable: false,
                    verdict: "链路拨号失败，未执行流式保活压测".to_owned(),
                    error: Some(err.to_string()),
                },
                tested_at: Utc::now(),
            });
        }
    };

    // 2. Spin up an isolated unguarded loopback port so Domain Guard never interferes.
    // Disable idle connection pooling (`pool_max_idle_per_host(0)`) so every sample measures
    // a genuine cold multi-hop dial + TLS + HEAD round-trip (preventing warm keep-alive samples
    // 2..6 from making `p50_ms < hop_sum` and clamping `target_ttfb_ms` to 1ms).
    let (temp_gw, temp_port) = spawn_temp_benchmark_port(effective_spec, upstream).await?;
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{temp_port}"))
        .context("build benchmark proxy")?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(12))
        .user_agent(format!("AnchorIP-Studio/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .context("build benchmark http client")?;

    // 3. 6-sample HTTPS HEAD latency & jitter check against target
    let url_host = if clean_target.contains(':') {
        format!("[{clean_target}]")
    } else {
        clean_target.to_owned()
    };
    let target_url = format!("https://{url_host}/");
    let mut samples_ms = Vec::new();
    let total_probes = 6u8;
    let mut failed_probes = 0u8;
    for _ in 0..total_probes {
        let t0 = Instant::now();
        match client.head(&target_url).send().await {
            Ok(_) => samples_ms.push(t0.elapsed().as_millis() as u64),
            Err(_) => failed_probes += 1,
        }
    }
    let (p50_ms, p95_ms, jitter_ms) = compute_latency_stats(&samples_ms);
    let loss_pct = ((failed_probes as f64 / total_probes as f64) * 100.0).round() as u8;

    let hop_sum: u64 = segments.iter().map(|s| s.total_ms).sum();
    let target_ttfb_ms = p50_ms.map(|p| p.saturating_sub(hop_sum).max(1));
    let total_waterfall_ms = hop_sum.saturating_add(target_ttfb_ms.unwrap_or(0));
    let (bottleneck_role, bottleneck_advice) = analyze_bottleneck(&segments, target_ttfb_ms);

    // 4. Streaming keep-alive stability check (SSE 10 frames x 3s = 30s default, < 5 KB total)
    let frames = stream_frames.clamp(3, 12);
    let interval_ms = stream_interval_ms.clamp(500, 4000);
    let stream = run_stream_stability_probe(temp_port, frames, interval_ms).await;

    temp_gw.shutdown_all();

    Ok(LineBenchmarkReport {
        line_id: line.id.clone(),
        line_name: line.name.clone(),
        target_host: clean_target.to_owned(),
        segments,
        target_ttfb_ms,
        total_waterfall_ms,
        bottleneck_role,
        bottleneck_advice,
        samples_ms,
        p50_ms,
        p95_ms,
        jitter_ms,
        loss_pct,
        stream,
        tested_at: Utc::now(),
    })
}

async fn run_stream_stability_probe(
    temp_port: u16,
    frames: u32,
    interval_ms: u64,
) -> StreamStabilityReport {
    let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{temp_port}")) else {
        return StreamStabilityReport {
            mode: "sse".to_owned(),
            target_frames: frames,
            received_frames: 0,
            duration_ms: 0,
            max_gap_ms: 0,
            dropped_early: true,
            stable: false,
            verdict: "无法初始化流式探针".to_owned(),
            error: None,
        };
    };
    let total_budget = Duration::from_millis(u64::from(frames) * interval_ms + 12_000);
    let Ok(stream_client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(total_budget)
        .user_agent(format!("AnchorIP-Studio/{}", env!("CARGO_PKG_VERSION")))
        .build()
    else {
        return StreamStabilityReport {
            mode: "sse".to_owned(),
            target_frames: frames,
            received_frames: 0,
            duration_ms: 0,
            max_gap_ms: 0,
            dropped_early: true,
            stable: false,
            verdict: "无法创建流式 HTTP 客户端".to_owned(),
            error: None,
        };
    };

    let url = format!("{STREAM_PING_ENDPOINT}?frames={frames}&intervalMs={interval_ms}");
    let mut req = stream_client.get(&url).header("Accept", "text/event-stream");
    for (k, v) in build_intel_attestation_headers("stream-ping", Utc::now().timestamp(), OFFICIAL_BUILD_KEY) {
        req = req.header(k, v);
    }

    let started = Instant::now();
    match req.send().await {
        Ok(mut resp) if resp.status().is_success() => {
            let mut received_frames = 0u32;
            let mut max_gap_ms = 0u64;
            let mut last_tick = Instant::now();
            let mut acc = String::new();
            let mut err_msg = None;

            loop {
                match timeout(Duration::from_millis(interval_ms + 7000), resp.chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        acc.push_str(&String::from_utf8_lossy(&chunk));
                        if acc.contains("\r\n") {
                            acc = acc.replace("\r\n", "\n");
                        }
                        while let Some(pos) = acc.find("\n\n") {
                            let frame = acc[..pos].to_owned();
                            acc.drain(..pos + 2);
                            let is_done = frame
                                .lines()
                                .any(|l| l.trim().eq_ignore_ascii_case("event: done"));
                            let has_data = frame
                                .lines()
                                .any(|l| l.trim_start().starts_with("data:"));
                            if !is_done && has_data {
                                let gap = last_tick.elapsed().as_millis() as u64;
                                last_tick = Instant::now();
                                received_frames += 1;
                                if received_frames > 1 {
                                    max_gap_ms = max_gap_ms.max(gap);
                                }
                                if received_frames >= frames {
                                    break;
                                }
                            }
                        }
                        if received_frames >= frames {
                            break;
                        }
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(e)) => {
                        err_msg = Some(e.to_string());
                        break;
                    }
                    Err(_) => {
                        err_msg = Some("流式帧接收超时（疑似 NAT 静默断流）".to_owned());
                        break;
                    }
                }
            }
            let duration_ms = started.elapsed().as_millis() as u64;
            let dropped_early = received_frames < frames;
            let stable = !dropped_early && err_msg.is_none() && max_gap_ms <= interval_ms + 3000;
            let verdict = if stable {
                format!("SSE 流式保活优秀（{received_frames}/{frames} 帧零断流），适合 Claude Code / Cursor 长时间输出")
            } else if dropped_early {
                format!("存在 NAT 静默断流风险（仅收到 {received_frames}/{frames} 帧，第 {}s 中断）", duration_ms / 1000)
            } else {
                format!("流式连接存在较大卡顿抖动（最大帧间隔 {max_gap_ms}ms）")
            };
            StreamStabilityReport {
                mode: "sse".to_owned(),
                target_frames: frames,
                received_frames,
                duration_ms,
                max_gap_ms,
                dropped_early,
                stable,
                verdict,
                error: err_msg,
            }
        }
        // Graceful fallback if cloud `/api/v1/stream-ping` has not been deployed yet (HTTP 404/501):
        // reuse a single HTTP/1.1 Keep-Alive connection across `frames` spaced requests!
        _ => {
            let mut received = 0u32;
            let mut max_gap_ms = 0u64;
            let mut last_tick = Instant::now();
            let mut err_msg = None;
            let fallback_frames = frames.min(6);
            let fallback_interval = interval_ms.min(2000);
            for idx in 0..fallback_frames {
                if idx > 0 {
                    tokio::time::sleep(Duration::from_millis(fallback_interval)).await;
                }
                match timeout(Duration::from_secs(6), stream_client.get(FALLBACK_PING_URL).send()).await {
                    Ok(Ok(r)) if r.status().is_success() => {
                        let _ = r.bytes().await;
                        let gap = last_tick.elapsed().as_millis() as u64;
                        last_tick = Instant::now();
                        received += 1;
                        if received > 1 {
                            max_gap_ms = max_gap_ms.max(gap);
                        }
                    }
                    Ok(Ok(r)) => {
                        err_msg = Some(format!("HTTP {}", r.status().as_u16()));
                        break;
                    }
                    Ok(Err(e)) => {
                        err_msg = Some(e.to_string());
                        break;
                    }
                    Err(_) => {
                        err_msg = Some("长连接保活请求超时".to_owned());
                        break;
                    }
                }
            }
            let duration_ms = started.elapsed().as_millis() as u64;
            let dropped_early = received < fallback_frames;
            let stable = !dropped_early && err_msg.is_none();
            let verdict = if stable {
                format!("HTTP Keep-Alive 复用保活通过（{received}/{fallback_frames} 轮连续稳定）")
            } else {
                format!("长连接复用在第 {received}/{fallback_frames} 轮中断，存在抖动风险")
            };
            StreamStabilityReport {
                mode: "keepalive_fallback".to_owned(),
                target_frames: fallback_frames,
                received_frames: received,
                duration_ms,
                max_gap_ms,
                dropped_early,
                stable,
                verdict,
                error: err_msg,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_percentiles_jitter_and_identifies_bottleneck_hop() {
        let (p50, p95, jitter) = compute_latency_stats(&[100, 120, 110, 260, 115, 105]);
        assert_eq!(p50, Some(115));
        assert_eq!(p95, Some(260));
        assert!(jitter.unwrap() > 0);

        let segments = vec![
            HopTimingSegment {
                role: "upstream".to_owned(),
                label: "http://127.0.0.1:7897".to_owned(),
                connect_ms: 1,
                handshake_ms: 280,
                total_ms: 281,
            },
            HopTimingSegment {
                role: "exit".to_owned(),
                label: "socks5://203.0.113.1:1080".to_owned(),
                connect_ms: 0,
                handshake_ms: 90,
                total_ms: 90,
            },
        ];
        let (role, advice) = analyze_bottleneck(&segments, Some(60));
        assert_eq!(role.as_deref(), Some("upstream"));
        assert!(advice.contains("本机上游"));
    }
}
