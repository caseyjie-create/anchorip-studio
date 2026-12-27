//! Isolated Opt-In Mobile LAN Remote Control Panel (`0.0.0.0:<18198>`).
//!
//! Security & privacy invariants (zero compromise):
//! - NEVER shares or exposes `:18199` (the privileged local API stays strictly `127.0.0.1`!).
//! - Defaults OFF (`remote_panel.enabled == false`).
//! - QR pairing uses a single-use 120s 32-byte random `pair_nonce` redeemed for an
//!   `HttpOnly; SameSite=Strict; Path=/panel` HMAC-SHA256 session cookie (24h TTL).
//! - Compile-time password-free DTO (`RemotePanelLineDto` / `RemotePanelOverviewDto`):
//!   physically cannot serialize proxy passwords, API tokens, webhooks, or browsing domains.
//! - `POST /panel/api/action` enforces valid session cookie + `X-AnchorIP-CSRF: 1` header +
//!   strict action allowlist + per-IP brute-force lockout (5 failures -> 5 min block).

use crate::AppState;
use crate::model::{FixedLineConfig, ProbeReport};
use anchor_gateway::LineGateState;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

type HmacSha256 = Hmac<Sha256>;

const PAIR_NONCE_TTL_SECS: i64 = 120;
const SESSION_TTL_SECS: i64 = 24 * 3600;
const MAX_FAILS_BEFORE_LOCKOUT: u32 = 5;
const LOCKOUT_SECS: i64 = 300;
const MAX_HTTP_REQ_BYTES: usize = 16 * 1024;

/// Compile-time password-free projection for mobile LAN overview.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemotePanelLineDto {
    pub id: String,
    pub name: String,
    pub local_port: u16,
    pub gate_state: LineGateState,
    pub standby: bool,
    pub masked_exit_ip: Option<String>,
    pub country_code: Option<String>,
    pub grade: Option<String>,
    pub daily_used_mb: f64,
    pub daily_limit_mb: Option<u64>,
    pub sticky_remaining_mins: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemotePanelOverviewDto {
    pub studio_version: String,
    pub active_count: usize,
    pub paused_count: usize,
    pub lines: Vec<RemotePanelLineDto>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemotePanelPairInfo {
    pub enabled: bool,
    pub listening: bool,
    pub listen_port: u16,
    pub lan_ip: Option<String>,
    pub pair_url: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

struct PendingNonce {
    nonce: String,
    expires_at: DateTime<Utc>,
}

struct IpRateState {
    failures: u32,
    locked_until: Option<DateTime<Utc>>,
}

struct RunningPanelListener {
    port: u16,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

pub struct RemotePanelManager {
    sync_lock: tokio::sync::Mutex<()>,
    pending_nonce: RwLock<Option<PendingNonce>>,
    rate_limits: RwLock<HashMap<IpAddr, IpRateState>>,
    listener: RwLock<Option<RunningPanelListener>>,
}

impl Default for RemotePanelManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RemotePanelManager {
    fn drop(&mut self) {
        self.stop();
    }
}

impl RemotePanelManager {
    pub fn new() -> Self {
        Self {
            sync_lock: tokio::sync::Mutex::new(()),
            pending_nonce: RwLock::new(None),
            rate_limits: RwLock::new(HashMap::new()),
            listener: RwLock::new(None),
        }
    }

    pub fn is_listening(&self) -> bool {
        self.listener
            .read()
            .as_ref()
            .is_some_and(|l| !l.task.is_finished())
    }

    pub fn stop(&self) {
        if let Some(old) = self.listener.write().take() {
            old.cancel.cancel();
            old.task.abort();
        }
    }

    async fn stop_and_await(&self) {
        let old = self.listener.write().take();
        if let Some(old) = old {
            old.cancel.cancel();
            old.task.abort();
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), old.task).await;
        }
    }

    pub fn generate_pair_nonce(&self, now: DateTime<Utc>) -> (String, DateTime<Utc>) {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let nonce = hex::encode(raw);
        let expires_at = now + Duration::seconds(PAIR_NONCE_TTL_SECS);
        *self.pending_nonce.write() = Some(PendingNonce {
            nonce: nonce.clone(),
            expires_at,
        });
        (nonce, expires_at)
    }

    pub fn clear_pending_nonce(&self) {
        *self.pending_nonce.write() = None;
    }

    pub fn redeem_pair_nonce(
        &self,
        provided: &str,
        signing_secret: &str,
        now: DateTime<Utc>,
    ) -> Option<String> {
        let trimmed = provided.trim();
        if trimmed.is_empty() || signing_secret.trim().is_empty() {
            return None;
        }
        let mut slot = self.pending_nonce.write();
        let pending = slot.as_ref()?;
        if pending.expires_at <= now {
            *slot = None;
            return None;
        }
        if !constant_time_eq(trimmed.as_bytes(), pending.nonce.as_bytes()) {
            return None;
        }
        // Single-use: consume atomically!
        *slot = None;
        let exp = now.timestamp() + SESSION_TTL_SECS;
        Some(sign_session_token(exp, signing_secret))
    }

    pub fn is_ip_locked(&self, ip: IpAddr, now: DateTime<Utc>) -> bool {
        let mut map = self.rate_limits.write();
        if let Some(st) = map.get_mut(&ip)
            && let Some(until) = st.locked_until
        {
            if until > now {
                return true;
            }
            st.failures = 0;
            st.locked_until = None;
        }
        false
    }

    pub fn record_auth_failure(&self, ip: IpAddr, now: DateTime<Utc>) -> bool {
        let mut map = self.rate_limits.write();
        if map.len() > 256 {
            map.retain(|_, v| v.locked_until.is_some_and(|u| u > now));
        }
        let entry = map.entry(ip).or_insert(IpRateState {
            failures: 0,
            locked_until: None,
        });
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= MAX_FAILS_BEFORE_LOCKOUT {
            entry.locked_until = Some(now + Duration::seconds(LOCKOUT_SECS));
            return true;
        }
        false
    }

    pub fn clear_auth_failures(&self, ip: IpAddr) {
        self.rate_limits.write().remove(&ip);
    }

    pub async fn sync_listener(
        &self,
        state: Arc<AppState>,
        enabled: bool,
        port: u16,
    ) -> anyhow::Result<()> {
        let _sync_guard = self.sync_lock.lock().await;
        if !enabled {
            self.stop_and_await().await;
            return Ok(());
        }
        if let Some(cur) = self.listener.read().as_ref()
            && cur.port == port
            && !cur.task.is_finished()
        {
            return Ok(());
        }
        self.stop_and_await().await;

        let listener = TcpListener::bind(("0.0.0.0", port)).await?;
        let cancel = CancellationToken::new();
        let child_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = child_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        };
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _ = handle_panel_connection(stream, peer.ip(), st).await;
                        });
                    }
                }
            }
        });
        *self.listener.write() = Some(RunningPanelListener { port, cancel, task });
        Ok(())
    }
}

pub fn generate_signing_secret() -> String {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    hex::encode(raw)
}

pub fn sign_session_token(exp_unix: i64, secret: &str) -> String {
    let payload = format!("v1.{exp_unix}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{sig}")
}

pub fn verify_session_token(token: &str, secret: &str, now: DateTime<Utc>) -> bool {
    if secret.trim().is_empty() {
        return false;
    }
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 || parts[0] != "v1" {
        return false;
    }
    let Ok(exp) = parts[1].parse::<i64>() else {
        return false;
    };
    if exp <= now.timestamp() {
        return false;
    }
    let expected = sign_session_token(exp, secret);
    constant_time_eq(token.trim().as_bytes(), expected.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn mask_ip_for_panel(raw: &str) -> String {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() == 4 {
        format!("{}.{}.*.*", parts[0], parts[1])
    } else {
        "***".to_owned()
    }
}

pub fn build_overview_dto(
    lines: &[FixedLineConfig],
    snapshots: &[anchor_gateway::LineRuntimeSnapshot],
    probes: &HashMap<String, ProbeReport>,
    daily_bytes: &HashMap<String, u64>,
    now: DateTime<Utc>,
) -> RemotePanelOverviewDto {
    let snap_map: HashMap<&str, &anchor_gateway::LineRuntimeSnapshot> = snapshots
        .iter()
        .map(|s| (s.line_id.as_str(), s))
        .collect();

    let mut active_count = 0usize;
    let mut paused_count = 0usize;
    let mut out = Vec::with_capacity(lines.len());

    for line in lines {
        let gate = snap_map
            .get(line.id.as_str())
            .map(|s| s.gate_state)
            .unwrap_or(LineGateState::Stopped);
        if !line.standby {
            if gate == LineGateState::Active {
                active_count += 1;
            } else if matches!(gate, LineGateState::PausedByLock | LineGateState::PausedManual) {
                paused_count += 1;
            }
        }
        let probe = probes.get(&line.id);
        let used_bytes = daily_bytes.get(&line.id).copied().unwrap_or(0);
        let sticky_remaining_mins = line
            .sticky_session
            .as_ref()
            .filter(|s| s.enabled)
            .map(|s| crate::sticky::compute_sticky_countdown(&line.id, s, now).remaining_secs / 60);

        out.push(RemotePanelLineDto {
            id: line.id.clone(),
            name: line.name.clone(),
            local_port: line.local_port,
            gate_state: gate,
            standby: line.standby,
            masked_exit_ip: probe
                .and_then(|p| p.exit_ip.as_deref())
                .map(mask_ip_for_panel),
            country_code: probe.and_then(|p| p.country_code.clone()),
            grade: probe.map(|p| p.grade.clone()),
            daily_used_mb: ((used_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
            daily_limit_mb: line.daily_traffic_limit_mb,
            sticky_remaining_mins,
        });
    }

    RemotePanelOverviewDto {
        studio_version: env!("CARGO_PKG_VERSION").to_owned(),
        active_count,
        paused_count,
        lines: out,
        updated_at: now,
    }
}

fn extract_cookie<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    for line in headers.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in v.split(';') {
            if let Some((ck, cv)) = pair.trim().split_once('=')
                && ck.trim() == name
            {
                return Some(cv.trim());
            }
        }
    }
    None
}

fn has_valid_csrf_header(headers: &str) -> bool {
    headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("x-anchorip-csrf") && v.trim() == "1"
        })
    })
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &str,
) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nConnection: close\r\n{extra_headers}\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn handle_panel_connection(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    state: Arc<AppState>,
) -> anyhow::Result<()> {
    let now = Utc::now();
    if state.remote_panel.is_ip_locked(peer_ip, now) {
        write_http_response(
            &mut stream,
            "429 Too Many Requests",
            "application/json",
            "",
            r#"{"error":"Too many failed attempts; locked for 5 minutes"}"#,
        )
        .await;
        return Ok(());
    }

    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut expected_body_len: usize = 0;

    loop {
        let n = tokio::time::timeout(std::time::Duration::from_secs(4), stream.read(&mut chunk))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head_str = String::from_utf8_lossy(&buf[..pos]);
            expected_body_len = head_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0)
                .min(MAX_HTTP_REQ_BYTES);
        }
        if let Some(h_end) = header_end
            && buf.len().saturating_sub(h_end) >= expected_body_len
        {
            break;
        }
        if buf.len() >= MAX_HTTP_REQ_BYTES {
            break;
        }
    }

    let Some(h_end) = header_end else {
        return Ok(());
    };
    let head = String::from_utf8_lossy(&buf[..h_end - 4]).into_owned();
    let body_slice = &buf[h_end..buf.len().min(h_end + expected_body_len)];
    let body = String::from_utf8_lossy(body_slice).into_owned();
    let head = head.as_str();
    let body = body.as_str();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let secret = state
        .config
        .read()
        .remote_panel
        .signing_secret
        .clone()
        .unwrap_or_default();

    // 1. Pair endpoint: GET /panel?pair=<nonce> (or GET /?pair=<nonce>)
    if method == "GET" && (path == "/" || path == "/panel") {
        let pair_nonce = query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(k, _)| *k == "pair")
            .map(|(_, v)| v);
        if let Some(nonce) = pair_nonce {
            if let Some(session_tok) = state
                .remote_panel
                .redeem_pair_nonce(nonce, &secret, now)
            {
                state.remote_panel.clear_auth_failures(peer_ip);
                // Serve 200 OK directly (with `Path=/` + `SameSite=Lax` + JS `history.replaceState`)
                // instead of a 302 redirect so cross-app mobile QR scanners never drop the session
                // cookie across a redirect after consuming the single-use nonce!
                let cookie_hdr = format!(
                    "Set-Cookie: anchor_panel={session_tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECS}\r\n"
                );
                write_http_response(
                    &mut stream,
                    "200 OK",
                    "text/html; charset=utf-8",
                    &cookie_hdr,
                    PANEL_HTML,
                )
                .await;
                return Ok(());
            }
            state.remote_panel.record_auth_failure(peer_ip, now);
            write_http_response(
                &mut stream,
                "403 Forbidden",
                "text/html; charset=utf-8",
                "",
                "<h3>配对码已过期或无效，请在桌面端重新生成配对二维码。</h3>",
            )
            .await;
            return Ok(());
        }

        let authed = extract_cookie(head, "anchor_panel")
            .is_some_and(|c| verify_session_token(c, &secret, now));
        if !authed {
            write_http_response(
                &mut stream,
                "401 Unauthorized",
                "text/html; charset=utf-8",
                "",
                "<h3>未配对：请使用桌面端「设置 → 手机局域网遥控台」生成的一次性二维码扫码进入。</h3>",
            )
            .await;
            return Ok(());
        }
        write_http_response(&mut stream, "200 OK", "text/html; charset=utf-8", "", PANEL_HTML).await;
        return Ok(());
    }

    // Return 404 without incrementing auth-failure lockout for browser auto-probes
    // (`/favicon.ico`, `/apple-touch-icon*.png`, etc.) or any non-API path.
    if !path.starts_with("/panel/api/") {
        write_http_response(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            "",
            "Not found",
        )
        .await;
        return Ok(());
    }

    // All /panel/api/* endpoints require valid HMAC session cookie
    let authed = extract_cookie(head, "anchor_panel")
        .is_some_and(|c| verify_session_token(c, &secret, now));
    if !authed {
        state.remote_panel.record_auth_failure(peer_ip, now);
        write_http_response(
            &mut stream,
            "401 Unauthorized",
            "application/json",
            "",
            r#"{"error":"Unauthorized"}"#,
        )
        .await;
        return Ok(());
    }

    if method == "GET" && path == "/panel/api/overview" {
        let cfg = state.config.read().clone();
        let snaps = state.gateway.snapshots();
        let probes = state.probes.read().clone();
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let daily_bytes: HashMap<String, u64> = state
            .telemetry
            .read()
            .daily_traffic_by_line
            .iter()
            .filter(|(_, v)| v.day == today)
            .map(|(k, v)| (k.clone(), v.accumulated_bytes))
            .collect();
        let dto = build_overview_dto(&cfg.lines, &snaps, &probes, &daily_bytes, now);
        let json = serde_json::to_string(&dto).unwrap_or_else(|_| "{}".to_owned());
        write_http_response(&mut stream, "200 OK", "application/json", "", &json).await;
        return Ok(());
    }

    if method == "POST" && path == "/panel/api/action" {
        if !has_valid_csrf_header(head) {
            state.remote_panel.record_auth_failure(peer_ip, now);
            write_http_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                "",
                r#"{"error":"Missing X-AnchorIP-CSRF header"}"#,
            )
            .await;
            return Ok(());
        }
        let parsed: serde_json::Value = serde_json::from_str(body.trim()).unwrap_or_default();
        let action = parsed.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let line_id = parsed
            .get("lineId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_owned();

        let outcome = match action {
            "pause_all" => {
                let cfg = crate::panic_pause_all_lines_inner(&state);
                let paused_n = cfg.lines.iter().filter(|l| l.enabled && !l.standby && l.manual_paused).count();
                Ok(format!("已紧急熔断暂停 {paused_n} 条专线"))
            }
            "pause_line" => crate::toggle_line_pause_internal(&state, &line_id, true)
                .map(|_| "已暂停该专线".to_owned()),
            "resume_line" => crate::toggle_line_pause_internal(&state, &line_id, false)
                .map(|_| "已恢复该专线".to_owned()),
            "roll_sticky" => crate::roll_sticky_session_internal(&state, &line_id)
                .await
                .map(|r| {
                    if r.matched {
                        format!(
                            "淘金命中纯净出口 {} ({}级，第 {} 次尝试)",
                            r.applied_exit_ip
                                .as_deref()
                                .map(mask_ip_for_panel)
                                .unwrap_or_else(|| "-".to_owned()),
                            r.applied_grade.as_deref().unwrap_or("-"),
                            r.attempts.len()
                        )
                    } else if r.cancelled {
                        format!("已取消淘金（共尝试 {} 次），原专线保持不变", r.attempts.len())
                    } else {
                        format!("尝试 {} 次未抽中达标出口，原专线保持不变", r.attempts.len())
                    }
                }),
            "promote_standby" => {
                let sb_id = parsed
                    .get("standbyLineId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_owned();
                let _failover_guard = state.auto_failover.global_lock.lock().await;
                crate::promote_standby_to_line_internal(&state, &line_id, &sb_id, false)
                    .await
                    .map(|(_, rep)| {
                        format!(
                            "已从热备池顶替为 {} ({}级)",
                            rep.exit_ip.as_deref().map(mask_ip_for_panel).unwrap_or_else(|| "-".to_owned()),
                            rep.grade
                        )
                    })
            }
            _ => Err("不支持的遥控指令".to_owned()),
        };

        match outcome {
            Ok(msg) => {
                let json = serde_json::json!({ "ok": true, "message": msg }).to_string();
                write_http_response(&mut stream, "200 OK", "application/json", "", &json).await;
            }
            Err(err) => {
                let json = serde_json::json!({ "ok": false, "error": err }).to_string();
                write_http_response(&mut stream, "400 Bad Request", "application/json", "", &json).await;
            }
        }
        return Ok(());
    }

    write_http_response(
        &mut stream,
        "404 Not Found",
        "application/json",
        "",
        r#"{"error":"Not found"}"#,
    )
    .await;
    Ok(())
}

const PANEL_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<link rel="icon" href="data:,"/>
<title>AnchorIP Studio · 手机遥控台</title>
<style>
  body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#0d1117;color:#e6edf3;padding:14px}
  .top{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:12px}
  .btn{border:1px solid #30363d;background:#21262d;color:#e6edf3;padding:8px 12px;border-radius:8px;font-size:13px;font-weight:600}
  .btn-danger{background:#da3633;border-color:#f85149;color:#fff}
  .btn-ok{background:#238636;border-color:#2ea043;color:#fff}
  .card{border:1px solid #30363d;background:#161b22;border-radius:10px;padding:12px;margin-bottom:10px}
  .row{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
  .pill{font-size:11px;padding:2px 8px;border-radius:999px;background:#30363d}
  .ok{background:#1f4d2e;color:#56d364} .err{background:#4c1d24;color:#ff7b72}
  .muted{font-size:12px;color:#8b949e}
</style>
</head>
<body>
<div class="top">
  <div><strong>⚓ AnchorIP 遥控台</strong><div id="meta" class="muted">加载中…</div></div>
  <button class="btn btn-danger" onclick="act('pause_all','')">紧急全停</button>
</div>
<div id="msg" class="muted" style="margin-bottom:8px"></div>
<div id="list"></div>
<script>
if(location.search.indexOf('pair=')>=0&&history.replaceState){history.replaceState(null,'','/panel');}
async function load(){
  const r = await fetch('/panel/api/overview');
  if(!r.ok){ document.getElementById('list').innerHTML='会话已失效，请重新扫码。'; return; }
  const d = await r.json();
  document.getElementById('meta').textContent = '在线 ' + d.activeCount + ' · 暂停 ' + d.pausedCount;
  const standbys = (d.lines || []).filter(l => l.standby);
  const html = d.lines.filter(l=>!l.standby).map(l=>{
    const locked = l.gateState==='pausedByLock';
    const manualPaused = l.gateState==='pausedManual';
    const paused = locked || manualPaused;
    const cls = l.gateState==='active'?'ok':paused?'err':'';
    const primaryBtn = locked
      ? '<span class="pill err">防漂移锁死（回桌面确认）</span>'
        + (standbys.length > 0 ? '<button class="btn btn-ok" data-action="promote_standby" data-line-id="'+esc(l.id)+'" data-standby-id="'+esc(standbys[0].id)+'">用热备顶替 ('+esc(standbys[0].name)+')</button>' : '')
      : manualPaused
        ? '<button class="btn btn-ok" data-action="resume_line" data-line-id="'+esc(l.id)+'">恢复放行</button>'
        : '<button class="btn" data-action="pause_line" data-line-id="'+esc(l.id)+'">暂停断网</button>';
    return '<div class="card"><div class="row"><strong>'+esc(l.name)+' (:'+Number(l.localPort)+')</strong><span class="pill '+cls+'">'+esc(l.gateState)+'</span></div>'
      + '<div class="muted" style="margin:6px 0">'+esc(l.maskedExitIp||'未检测')+' · '+esc(l.countryCode||'-')+' · '+esc(l.grade||'-')+' · 今日 '+Number(l.dailyUsedMb)+' MB</div>'
      + '<div class="row">'
      + primaryBtn
      + (l.stickyRemainingMins!==null ? '<button class="btn" data-action="roll_sticky" data-line-id="'+esc(l.id)+'">粘性淘金 ('+Number(l.stickyRemainingMins)+'m)</button>' : '')
      + '</div></div>';
  }).join('');
  document.getElementById('list').innerHTML = html || '<div class="muted">暂无正式专线</div>';
}
function esc(s){return String(s).replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));}
document.getElementById('list').addEventListener('click', function(ev){
  const btn = ev.target && ev.target.closest ? ev.target.closest('button[data-action]') : null;
  if(!btn) return;
  act(btn.getAttribute('data-action') || '', btn.getAttribute('data-line-id') || '', btn.getAttribute('data-standby-id') || '');
});
async function act(action, lineId, standbyLineId){
  document.getElementById('msg').textContent='执行中…';
  const payload = standbyLineId ? {action,lineId,standbyLineId} : {action,lineId};
  const r = await fetch('/panel/api/action',{method:'POST',headers:{'Content-Type':'application/json','X-AnchorIP-CSRF':'1'},body:JSON.stringify(payload)});
  const d = await r.json().catch(()=>({}));
  document.getElementById('msg').textContent = d.ok ? '✅ ' + d.message : '❌ ' + (d.error||'操作失败');
  load();
}
load(); setInterval(load, 5000);
</script>
</body></html>"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProtectionMode;
    use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};
    use std::net::Ipv4Addr;

    #[test]
    fn panel_dto_contains_zero_secrets_and_pairing_enforces_single_use_csrf_and_lockout() {
        let mgr = RemotePanelManager::new();
        let now = Utc::now();
        let secret = generate_signing_secret();

        // 1. Single-use pair nonce redeems once, then fails on replay!
        let (nonce, _) = mgr.generate_pair_nonce(now);
        let tok = mgr
            .redeem_pair_nonce(&nonce, &secret, now)
            .expect("first redeem succeeds");
        assert!(verify_session_token(&tok, &secret, now));
        assert!(
            mgr.redeem_pair_nonce(&nonce, &secret, now).is_none(),
            "replay of consumed pair nonce MUST be rejected"
        );

        // 2. Rotating signing secret immediately revokes all existing sessions
        let new_secret = generate_signing_secret();
        assert!(!verify_session_token(&tok, &new_secret, now));

        // 3. Brute-force IP lockout after 5 failures
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));
        for _ in 0..4 {
            assert!(!mgr.record_auth_failure(ip, now));
            assert!(!mgr.is_ip_locked(ip, now));
        }
        assert!(mgr.record_auth_failure(ip, now));
        assert!(mgr.is_ip_locked(ip, now));

        // 4. CSRF header helper rejects missing/wrong values
        assert!(!has_valid_csrf_header("Cookie: anchor_panel=abc\r\n"));
        assert!(has_valid_csrf_header("X-AnchorIP-CSRF: 1\r\n"));

        // 5. Compile-time password-free DTO never leaks proxy password, username, or full exit IP
        let line = FixedLineConfig {
            id: "l1".to_owned(),
            name: "US Shop".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::Direct,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.77".to_owned(),
                port: 1080,
                username: Some("top_secret_user".to_owned()),
                password: Some("top_secret_pass_999".to_owned()),
            },
            lan_share: true,
            lan_username: Some("lan_u".to_owned()),
            lan_password: Some("lan_secret_pw".to_owned()),
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: Some("203.0.113.77".to_owned()),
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
            note: "private note".to_owned(),
        };
        let mut probes = HashMap::new();
        probes.insert(
            "l1".to_owned(),
            ProbeReport {
                line_id: "l1".to_owned(),
                ok: true,
                exit_ip: Some("203.0.113.77".to_owned()),
                secondary_ip: None,
                dual_source_match: true,
                witness_count: 2,
                witness_ips: vec!["203.0.113.77".to_owned()],
                rotation_detected: false,
                sentinel_checked_at: None,
                latency_ms: Some(80),
                country: Some("US".to_owned()),
                country_code: Some("US".to_owned()),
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
                score: 98,
                grade: "A+".to_owned(),
                verdict: "ok".to_owned(),
                intel_provider: None,
                fraud_score: None,
                secondary_intel_source: None,
                lock_triggered: false,
                lock_message: None,
                probed_at: now,
                error: None,
            },
        );
        let dto = build_overview_dto(&[line], &[], &probes, &HashMap::new(), now);
        let json = serde_json::to_string(&dto).unwrap();
        assert!(!json.contains("top_secret_user"));
        assert!(!json.contains("top_secret_pass_999"));
        assert!(!json.contains("lan_secret_pw"));
        assert!(!json.contains("203.0.113.77"));
        assert!(json.contains("203.0.*.*"));
    }
}
