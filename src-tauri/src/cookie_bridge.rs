//! Offline Chromium CDP Cookie Bridge & Multi-Format Converter (Playwright / EditThisCookie / Netscape).
//!
//! ZERO-BUG DESIGN (Chrome 127+ App-Bound Encryption safe):
//! - NEVER tries to decrypt Windows DPAPI v20 SQLite `Cookies` files directly from disk.
//! - Uses a pure-Rust zero-dependency RFC 6455 loopback WebSocket client to talk to Chromium's
//!   local DevTools Protocol (`Storage.getCookies` / `Network.setCookies`), letting Chromium itself
//!   decrypt/encrypt cookies in memory cleanly on Windows & macOS.
//! - NEVER passes `--remote-allow-origins=*`; connects directly from Rust without an `Origin` header.
//! - Handles all 3 workspace runtime states safely:
//!   1) Running with CDP -> attach to live loopback CDP;
//!   2) Running without CDP -> refuse safely with clear prompt to close window first;
//!   3) Not running -> spawn hidden `--headless=new --remote-debugging-port=0` with `CREATE_NO_WINDOW`,
//!      read `<profile>/DevToolsActivePort`, execute CDP op, call `Browser.close` and wait for WAL flush.

use crate::launcher::{discover_browsers, workspace_profile_dir};
use crate::model::{BrowserKind, FixedLineConfig, WorkspaceConfig};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UniversalCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    #[serde(default = "default_path")]
    pub path: String,
    /// Unix timestamp in seconds (`-1` or `None` for session cookies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<f64>,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub secure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

fn default_path() -> String {
    "/".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieDomainHealth {
    pub domain: String,
    pub total_cookies: usize,
    pub expiring_soon: usize,
    pub expired: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earliest_expiry: Option<DateTime<Utc>>,
    pub status: String, // "healthy" | "expiring_soon" | "expired" | "session_only"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieExportResult {
    pub format: String,
    pub cookie_count: usize,
    pub content: String,
    pub health: Vec<CookieDomainHealth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieImportResult {
    pub imported_count: usize,
    pub skipped_count: usize,
    pub message: String,
}

pub fn format_cookies_as(cookies: &[UniversalCookie], format: &str) -> Result<String> {
    match format.trim().to_ascii_lowercase().as_str() {
        "playwright" => {
            let pw_cookies: Vec<serde_json::Value> = cookies
                .iter()
                .map(|c| {
                    let same_site = match c.same_site.as_deref().unwrap_or("Lax") {
                        s if s.eq_ignore_ascii_case("strict") => "Strict",
                        s if s.eq_ignore_ascii_case("none") => "None",
                        _ => "Lax",
                    };
                    serde_json::json!({
                        "name": c.name,
                        "value": c.value,
                        "domain": c.domain,
                        "path": if c.path.is_empty() { "/" } else { &c.path },
                        "expires": c.expires.unwrap_or(-1.0),
                        "httpOnly": c.http_only,
                        "secure": c.secure,
                        "sameSite": same_site,
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&serde_json::json!({
                "cookies": pw_cookies,
                "origins": []
            }))?)
        }
        "netscape" => {
            let mut lines = vec![
                "# Netscape HTTP Cookie File".to_owned(),
                "# Exported offline by AnchorIP Studio".to_owned(),
            ];
            for c in cookies {
                let include_sub = if c.domain.starts_with('.') { "TRUE" } else { "FALSE" };
                let secure = if c.secure { "TRUE" } else { "FALSE" };
                let exp = c
                    .expires
                    .filter(|v| *v > 0.0)
                    .map(|v| v.round() as i64)
                    .unwrap_or(0);
                let path = if c.path.is_empty() { "/" } else { &c.path };
                let domain_col = if c.http_only {
                    format!("#HttpOnly_{}", c.domain)
                } else {
                    c.domain.clone()
                };
                lines.push(format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    domain_col, include_sub, path, secure, exp, c.name, c.value
                ));
            }
            Ok(lines.join("\n") + "\n")
        }
        _ => {
            // Standard EditThisCookie / Cookie-Editor JSON array
            let arr: Vec<serde_json::Value> = cookies
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "name": c.name,
                        "value": c.value,
                        "domain": c.domain,
                        "path": if c.path.is_empty() { "/" } else { &c.path },
                        "expirationDate": c.expires.filter(|v| *v > 0.0),
                        "httpOnly": c.http_only,
                        "secure": c.secure,
                        "sameSite": c.same_site.as_deref().unwrap_or("lax").to_ascii_lowercase(),
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&arr)?)
        }
    }
}

/// Auto-detects and parses Playwright `storageState.json`, EditThisCookie JSON array, or Netscape `cookies.txt`.
pub fn parse_cookies_auto(raw: &str) -> Result<Vec<UniversalCookie>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Cookie 内容为空");
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let val: serde_json::Value =
            serde_json::from_str(trimmed).context("Cookie JSON 格式解析失败")?;
        let arr = if let Some(list) = val.as_array() {
            list
        } else if let Some(list) = val.get("cookies").and_then(|v| v.as_array()) {
            list
        } else {
            bail!("未在 JSON 中找到 Cookie 数组（支持 Playwright storageState.json 或 Cookie-Editor JSON）");
        };
        let mut out = Vec::new();
        for item in arr {
            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
            let raw_domain = item
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let url_fallback = item
                .get("url")
                .and_then(|v| v.as_str())
                .and_then(|u| reqwest::Url::parse(u.trim()).ok());
            let domain = if !raw_domain.is_empty() {
                raw_domain.to_owned()
            } else if let Some(ref u) = url_fallback
                && let Some(h) = u.host_str()
            {
                h.to_owned()
            } else {
                String::new()
            };
            if name.is_empty() || domain.is_empty() {
                continue;
            }
            let value = item
                .get("value")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let path = item
                .get("path")
                .and_then(|v| v.as_str())
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .or_else(|| url_fallback.as_ref().map(|u| u.path().to_owned()))
                .unwrap_or_else(|| "/".to_owned());
            let expires = item
                .get("expires")
                .or_else(|| item.get("expirationDate"))
                .and_then(|v| v.as_f64())
                .filter(|v| v.is_finite() && *v > 0.0);
            let http_only = item
                .get("httpOnly")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let secure = item
                .get("secure")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    url_fallback
                        .as_ref()
                        .is_some_and(|u| u.scheme().eq_ignore_ascii_case("https"))
                });
            let same_site = item
                .get("sameSite")
                .and_then(|v| v.as_str())
                .map(|s| match s.to_ascii_lowercase().as_str() {
                    "strict" => "Strict".to_owned(),
                    "none" | "no_restriction" => "None".to_owned(),
                    _ => "Lax".to_owned(),
                });
            out.push(UniversalCookie {
                name: name.to_owned(),
                value,
                domain,
                path,
                expires,
                http_only,
                secure,
                same_site,
            });
        }
        return Ok(out);
    }

    // Netscape TSV format (preserve trailing tabs for empty cookie values!)
    let mut out = Vec::new();
    for line in raw.lines() {
        let no_eol = line.trim_end_matches(['\r', '\n']);
        let lead_trimmed = no_eol.trim_start();
        if lead_trimmed.is_empty()
            || (lead_trimmed.starts_with('#') && !lead_trimmed.starts_with("#HttpOnly_"))
        {
            continue;
        }
        let (http_only, rest) = if let Some(stripped) = lead_trimmed.strip_prefix("#HttpOnly_") {
            (true, stripped)
        } else {
            (false, lead_trimmed)
        };
        let cols: Vec<&str> = rest.split('\t').collect();
        if cols.len() < 7 {
            continue;
        }
        let domain = cols[0].trim();
        let path = cols[2].trim();
        let secure = cols[3].trim().eq_ignore_ascii_case("TRUE");
        let expires = cols[4].trim().parse::<f64>().ok().filter(|v| *v > 0.0);
        let name = cols[5].trim();
        let value = cols[6].to_owned();
        if domain.is_empty() || name.is_empty() {
            continue;
        }
        out.push(UniversalCookie {
            name: name.to_owned(),
            value,
            domain: domain.to_owned(),
            path: if path.is_empty() { "/".to_owned() } else { path.to_owned() },
            expires,
            http_only,
            secure,
            same_site: None,
        });
    }
    if out.is_empty() {
        bail!("未能从文本中解析出任何有效 Cookie（支持 JSON 与 Netscape cookies.txt）");
    }
    Ok(out)
}

pub fn analyze_cookie_health(cookies: &[UniversalCookie], now: DateTime<Utc>) -> Vec<CookieDomainHealth> {
    let now_ts = now.timestamp() as f64;
    let soon_ts = now_ts + 3.0 * 86400.0;
    let mut grouped: HashMap<String, Vec<&UniversalCookie>> = HashMap::new();
    for c in cookies {
        let root = c
            .domain
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if root.is_empty() {
            continue;
        }
        let parts: Vec<&str> = root.split('.').collect();
        let key = if parts.len() >= 2 {
            format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
        } else {
            root
        };
        grouped.entry(key).or_default().push(c);
    }

    let mut out: Vec<CookieDomainHealth> = grouped
        .into_iter()
        .map(|(domain, list)| {
            let mut expiring_soon = 0usize;
            let mut expired = 0usize;
            let mut earliest: Option<f64> = None;
            let mut has_persistent = false;
            for c in &list {
                if let Some(exp) = c.expires.filter(|v| *v > 0.0) {
                    has_persistent = true;
                    if exp <= now_ts {
                        expired += 1;
                    } else {
                        if exp <= soon_ts {
                            expiring_soon += 1;
                        }
                        earliest = Some(earliest.map_or(exp, |e| e.min(exp)));
                    }
                }
            }
            let status = if expired > 0 && expired == list.len() {
                "expired"
            } else if expiring_soon > 0 {
                "expiring_soon"
            } else if !has_persistent {
                "session_only"
            } else {
                "healthy"
            };
            CookieDomainHealth {
                domain,
                total_cookies: list.len(),
                expiring_soon,
                expired,
                earliest_expiry: earliest.and_then(|ts| DateTime::from_timestamp(ts as i64, 0)),
                status: status.to_owned(),
            }
        })
        .collect();
    out.sort_by(|a, b| b.total_cookies.cmp(&a.total_cookies).then_with(|| a.domain.cmp(&b.domain)));
    out.truncate(24);
    out
}

/// Minimal pure-Rust RFC 3174 SHA-1 used strictly for RFC 6455 `Sec-WebSocket-Accept` handshake
/// validation (zero extra crate dependencies).
fn sha1_digest(msg: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (msg.len() as u64).wrapping_mul(8);
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

struct LoopbackCdpWs {
    stream: TcpStream,
    next_id: u64,
}

impl LoopbackCdpWs {
    async fn connect(ws_url: &str) -> Result<Self> {
        let rest = ws_url
            .strip_prefix("ws://")
            .ok_or_else(|| anyhow!("CDP WebSocket URL 必须为回环 ws:// 协议"))?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port_str) = host_port
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("CDP 地址缺少端口"))?;
        if host != "127.0.0.1" && host != "localhost" {
            bail!("安全拦截：CDP Cookie 互通仅允许连接本机回环地址");
        }
        let port: u16 = port_str.parse().context("CDP 端口无效")?;
        let mut stream = timeout(Duration::from_secs(4), TcpStream::connect(("127.0.0.1", port)))
            .await
            .context("连接回环 CDP 超时")?
            .context("连接回环 CDP 失败")?;

        let mut key_raw = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_raw);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;

        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 8192 {
            let n = timeout(Duration::from_secs(4), stream.read(&mut b)).await??;
            if n == 0 {
                bail!("CDP WebSocket 握手提前断开");
            }
            hdr.push(b[0]);
        }
        let hdr_str = String::from_utf8_lossy(&hdr);
        if !hdr_str.starts_with("HTTP/1.1 101") {
            bail!("CDP WebSocket 升级失败: {}", hdr_str.lines().next().unwrap_or(""));
        }
        let expected_accept = base64::engine::general_purpose::STANDARD
            .encode(sha1_digest(format!("{ws_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()));
        if !hdr_str.contains(&expected_accept) {
            bail!("CDP WebSocket 握手校验失败");
        }
        Ok(Self { stream, next_id: 1 })
    }

    async fn send_text(&mut self, text: &str) -> Result<()> {
        let payload = text.as_bytes();
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x81); // FIN + Text
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).await?;
        Ok(())
    }

    async fn read_text_message(&mut self) -> Result<String> {
        let mut full = Vec::new();
        loop {
            let mut h2 = [0u8; 2];
            timeout(Duration::from_secs(8), self.stream.read_exact(&mut h2)).await??;
            let fin = (h2[0] & 0x80) != 0;
            let opcode = h2[0] & 0x0F;
            let masked = (h2[1] & 0x80) != 0;
            let mut len = (h2[1] & 0x7F) as u64;
            if len == 126 {
                let mut ext = [0u8; 2];
                self.stream.read_exact(&mut ext).await?;
                len = u16::from_be_bytes(ext) as u64;
            } else if len == 127 {
                let mut ext = [0u8; 8];
                self.stream.read_exact(&mut ext).await?;
                len = u64::from_be_bytes(ext);
            }
            if len > 16 * 1024 * 1024 {
                bail!("CDP 响应帧过大");
            }
            let mask_key = if masked {
                let mut mk = [0u8; 4];
                self.stream.read_exact(&mut mk).await?;
                Some(mk)
            } else {
                None
            };
            let mut payload = vec![0u8; len as usize];
            if len > 0 {
                self.stream.read_exact(&mut payload).await?;
            }
            if let Some(mk) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mk[i % 4];
                }
            }
            if opcode == 0x08 {
                bail!("CDP 连接已关闭");
            }
            if opcode == 0x09 {
                // RFC 6455 Ping -> reply masked Pong and skip appending to text buffer
                let mut mask = [0u8; 4];
                rand::thread_rng().fill_bytes(&mut mask);
                let mut pong = Vec::with_capacity(6 + payload.len().min(125));
                pong.push(0x8A);
                let plen = payload.len().min(125);
                pong.push(0x80 | (plen as u8));
                pong.extend_from_slice(&mask);
                for (i, &b) in payload[..plen].iter().enumerate() {
                    pong.push(b ^ mask[i % 4]);
                }
                let _ = self.stream.write_all(&pong).await;
                continue;
            }
            if opcode == 0x0A || opcode >= 0x08 {
                // Ignore unsolicited Pong or other control frames so JSON buffer is never corrupted
                continue;
            }
            full.extend_from_slice(&payload);
            if fin && (opcode == 0x01 || opcode == 0x00) {
                return Ok(String::from_utf8_lossy(&full).into_owned());
            }
        }
    }

    async fn call(&mut self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        let id = self.next_id;
        self.next_id += 1;
        let req = serde_json::json!({ "id": id, "method": method, "params": params });
        self.send_text(&req.to_string()).await?;
        for _ in 0..64 {
            let txt = self.read_text_message().await?;
            let val: serde_json::Value = serde_json::from_str(&txt)?;
            if val.get("id").and_then(|v| v.as_u64()) == Some(id) {
                if let Some(err) = val.get("error") {
                    bail!("CDP {method} 失败: {err}");
                }
                return Ok(val.get("result").cloned().unwrap_or(serde_json::Value::Null));
            }
        }
        bail!("CDP {method} 未收到响应")
    }
}

async fn fetch_cdp_ws_url(port: u16) -> Option<String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(900))
        .build()
        .ok()?;
    let resp = client
        .get(format!("http://127.0.0.1:{port}/json/version"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    body.get("webSocketDebuggerUrl")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

fn resolve_chromium_exe_for_workspace(ws: &WorkspaceConfig) -> Result<String> {
    let preferred = ws.browser.unwrap_or(BrowserKind::Chrome);
    if matches!(preferred, BrowserKind::Firefox | BrowserKind::Camoufox) {
        bail!("Firefox / Camoufox 内核请使用「纯净快照」整包迁移，离线 Cookie 格式互通目前仅支持 Chromium 系内核");
    }
    if preferred == BrowserKind::Custom {
        let raw = ws
            .custom_browser_path
            .as_deref()
            .map(|s| s.trim().trim_matches('"'))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("请先配置自定义 Chromium 浏览器路径"))?;
        if raw.to_ascii_lowercase().contains("firefox") || raw.to_ascii_lowercase().contains("camoufox") {
            bail!("Firefox / Camoufox 内核请使用「纯净快照」整包迁移");
        }
        return Ok(raw.to_owned());
    }
    let browsers = discover_browsers();
    browsers
        .iter()
        .find(|b| b.kind == preferred)
        .or_else(|| {
            browsers.iter().find(|b| {
                matches!(
                    b.kind,
                    BrowserKind::Chrome
                        | BrowserKind::Edge
                        | BrowserKind::Brave
                        | BrowserKind::CloakBrowser
                )
            })
        })
        .map(|b| b.executable.clone())
        .ok_or_else(|| anyhow!("未找到本机 Chromium 系浏览器（Chrome / Edge / Brave / CloakBrowser）"))
}

struct EphemeralCdpSession {
    ws_url: String,
    child: Option<std::process::Child>,
    cleanup_port_file: Option<std::path::PathBuf>,
}

impl Drop for EphemeralCdpSession {
    fn drop(&mut self) {
        // Ensure cancelled async futures NEVER leak a headless Chromium process holding SingletonLock!
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(port_file) = self.cleanup_port_file.take() {
            let _ = std::fs::remove_file(port_file);
        }
    }
}

struct ChildAbortGuard(Option<std::process::Child>);

impl Drop for ChildAbortGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl EphemeralCdpSession {
    async fn close(mut self, ws: Option<&mut LoopbackCdpWs>) {
        if let Some(conn) = ws
            && self.child.is_some()
        {
            let _ = conn.call("Browser.close", serde_json::json!({})).await;
        }
        if let Some(mut child) = self.child.take() {
            for _ in 0..25 {
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(port_file) = self.cleanup_port_file.take() {
            let _ = std::fs::remove_file(port_file);
        }
    }
}

fn read_active_port_ws_url(profile_dir: &Path) -> Option<(u16, String)> {
    let text = std::fs::read_to_string(profile_dir.join("DevToolsActivePort")).ok()?;
    let mut lines = text.lines();
    let port = lines.next()?.trim().parse::<u16>().ok().filter(|&p| p > 0)?;
    let ws_path = lines.next()?.trim();
    if !ws_path.starts_with('/') {
        return None;
    }
    Some((port, format!("ws://127.0.0.1:{port}{ws_path}")))
}

async fn open_cdp_for_workspace(
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    profile_dir: &Path,
    is_running: bool,
    active_cdp_port: Option<u16>,
) -> Result<EphemeralCdpSession> {
    let profile_locked = is_running || crate::snapshots::has_browser_profile_lock(profile_dir);

    // 1. ONLY attach to live CDP when THIS workspace profile is actually running/locked
    //    AND we can prove the CDP endpoint belongs to THIS profile (exact `DevToolsActivePort`
    //    UUID match, or the explicit `active_cdp_port` recorded by Studio when launching THIS
    //    instance). NEVER fall back blindly to `ws.cdp_port` on a non-CDP running profile!
    if profile_locked {
        if let Some((port, active_ws_url)) = read_active_port_ws_url(profile_dir)
            && fetch_cdp_ws_url(port).await.as_deref() == Some(active_ws_url.as_str())
        {
            return Ok(EphemeralCdpSession {
                ws_url: active_ws_url,
                child: None,
                cleanup_port_file: None,
            });
        }
        if let Some(port) = active_cdp_port
            && let Some(ws_url) = fetch_cdp_ws_url(port).await
        {
            return Ok(EphemeralCdpSession {
                ws_url,
                child: None,
                cleanup_port_file: None,
            });
        }
        bail!(
            "该工作空间浏览器正在运行但未开启专属 CDP 端口：请先关闭该窗口后再导入/导出 Cookie，或编辑工作空间勾选「启用本机回环 CDP」并重新启动"
        );
    }

    // 2. Closed profile -> launch hidden headless Chromium bound strictly to loopback discard port :9 + CDP :0
    let exe = resolve_chromium_exe_for_workspace(ws)?;
    std::fs::create_dir_all(profile_dir)?;
    let port_file = profile_dir.join("DevToolsActivePort");
    let _ = std::fs::remove_file(&port_file);

    let mut cmd = Command::new(&exe);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = line;
    cmd.args([
        "--headless=new".to_owned(),
        format!("--user-data-dir={}", profile_dir.display()),
        "--proxy-server=http://127.0.0.1:9".to_owned(),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_owned(),
        "--disable-quic".to_owned(),
        "--remote-debugging-address=127.0.0.1".to_owned(),
        "--remote-debugging-port=0".to_owned(),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "about:blank".to_owned(),
    ]);
    let mut child_guard = ChildAbortGuard(Some(
        cmd.spawn()
            .with_context(|| format!("启动临时无头浏览器读取 Cookie 失败: {exe}"))?,
    ));

    for _ in 0..40 {
        if let Some((_, ws_url)) = read_active_port_ws_url(profile_dir) {
            return Ok(EphemeralCdpSession {
                ws_url,
                child: child_guard.0.take(),
                cleanup_port_file: Some(port_file),
            });
        }
        if let Some(ref mut ch) = child_guard.0
            && let Ok(Some(status)) = ch.try_wait()
        {
            bail!("临时无头浏览器已提前退出 ({status})，请检查该工作空间是否仍被占用");
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    drop(child_guard);
    bail!("临时无头浏览器未在 6 秒内就绪 DevToolsActivePort，请确认本机浏览器版本正常")
}

pub(crate) fn build_cdp_cookie_param(c: &UniversalCookie) -> serde_json::Value {
    let is_host_prefix = c.name.starts_with("__Host-");
    let is_secure_prefix = c.name.starts_with("__Secure-");
    let has_leading_dot = c.domain.starts_with('.');
    let bare_host = c.domain.trim().trim_start_matches('.');
    let eff_path = if is_host_prefix || c.path.is_empty() {
        "/".to_owned()
    } else if c.path.starts_with('/') {
        c.path.clone()
    } else {
        format!("/{}", c.path)
    };
    let is_same_site_none = c
        .same_site
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("none"));
    let eff_secure = c.secure || is_host_prefix || is_secure_prefix || is_same_site_none;
    let scheme = if eff_secure { "https" } else { "http" };
    let url = format!("{scheme}://{bare_host}{eff_path}");

    // RFC 6265bis + Chromium `MakeCookieFromProtocolValues` invariant:
    // `__Host-*` cookies MUST NOT specify `domain` (only `url` + `path: "/"` + `secure: true`).
    // Non-dot domains also omit `domain` so host-only cookies are never widened into `.domain` cookies.
    let mut obj = serde_json::json!({
        "name": c.name,
        "value": c.value,
        "url": url,
        "path": eff_path,
        "httpOnly": c.http_only,
        "secure": eff_secure,
    });
    if !is_host_prefix && has_leading_dot {
        obj["domain"] = serde_json::json!(c.domain);
    }
    if let Some(exp) = c.expires.filter(|v| v.is_finite() && *v > 0.0) {
        obj["expires"] = serde_json::json!(exp);
    }
    if let Some(ref ss) = c.same_site {
        obj["sameSite"] = serde_json::json!(ss);
    }
    obj
}

pub async fn export_workspace_cookies(
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    format: &str,
    is_running: bool,
    active_cdp_port: Option<u16>,
) -> Result<CookieExportResult> {
    let profile_dir = workspace_profile_dir(&ws.id)?;
    let session = open_cdp_for_workspace(ws, line, &profile_dir, is_running, active_cdp_port).await?;
    let mut conn = match LoopbackCdpWs::connect(&session.ws_url).await {
        Ok(c) => c,
        Err(err) => {
            session.close(None).await;
            return Err(err);
        }
    };

    let res = conn.call("Storage.getCookies", serde_json::json!({})).await;
    session.close(Some(&mut conn)).await;
    let body = res?;

    let mut cookies = Vec::new();
    if let Some(arr) = body.get("cookies").and_then(|v| v.as_array()) {
        for item in arr {
            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let domain = item.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            if name.is_empty() || domain.is_empty() {
                continue;
            }
            cookies.push(UniversalCookie {
                name: name.to_owned(),
                value: item.get("value").and_then(|v| v.as_str()).unwrap_or("").to_owned(),
                domain: domain.to_owned(),
                path: item.get("path").and_then(|v| v.as_str()).unwrap_or("/").to_owned(),
                expires: item.get("expires").and_then(|v| v.as_f64()).filter(|v| *v > 0.0),
                http_only: item.get("httpOnly").and_then(|v| v.as_bool()).unwrap_or(false),
                secure: item.get("secure").and_then(|v| v.as_bool()).unwrap_or(false),
                same_site: item.get("sameSite").and_then(|v| v.as_str()).map(str::to_owned),
            });
        }
    }

    let health = analyze_cookie_health(&cookies, Utc::now());
    let content = format_cookies_as(&cookies, format)?;
    Ok(CookieExportResult {
        format: format.to_owned(),
        cookie_count: cookies.len(),
        content,
        health,
    })
}

pub async fn import_workspace_cookies(
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    raw_content: &str,
    is_running: bool,
    active_cdp_port: Option<u16>,
) -> Result<CookieImportResult> {
    let parsed = parse_cookies_auto(raw_content)?;
    let profile_dir = workspace_profile_dir(&ws.id)?;
    let session = open_cdp_for_workspace(ws, line, &profile_dir, is_running, active_cdp_port).await?;
    let mut conn = match LoopbackCdpWs::connect(&session.ws_url).await {
        Ok(c) => c,
        Err(err) => {
            session.close(None).await;
            return Err(err);
        }
    };

    let cdp_cookies: Vec<serde_json::Value> = parsed.iter().map(build_cdp_cookie_param).collect();

    let mut imported_count = 0usize;
    let mut skipped_count = 0usize;
    match conn
        .call("Storage.setCookies", serde_json::json!({ "cookies": cdp_cookies }))
        .await
    {
        Ok(_) => {
            imported_count = cdp_cookies.len();
        }
        Err(_) => {
            // One invalid cookie in a large export should not abort all valid cookies: retry individually.
            for param in &cdp_cookies {
                if conn
                    .call("Storage.setCookies", serde_json::json!({ "cookies": [param] }))
                    .await
                    .is_ok()
                {
                    imported_count += 1;
                } else {
                    skipped_count += 1;
                }
            }
        }
    }
    session.close(Some(&mut conn)).await;
    if imported_count == 0 && skipped_count > 0 {
        bail!("所有 Cookie 均被 Chromium 内核拒绝（共 {skipped_count} 条无效字段）");
    }

    Ok(CookieImportResult {
        imported_count,
        skipped_count,
        message: if skipped_count > 0 {
            format!(
                "已通过本机回环 CDP 写入 {imported_count} 条 Cookie（自动跳过 {skipped_count} 条无效字段）"
            )
        } else {
            format!(
                "已通过本机回环 CDP 写入 {imported_count} 条 Cookie（兼容 Chrome 127+ 加密格式）"
            )
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_rfc6455_websocket_accept_vector() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let accept = base64::engine::general_purpose::STANDARD
            .encode(sha1_digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()));
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn roundtrips_playwright_json_and_netscape_formats_and_detects_expiring_cookies() {
        let now = Utc::now();
        let soon_ts = (now + chrono::Duration::hours(24)).timestamp() as f64;
        let long_ts = (now + chrono::Duration::days(60)).timestamp() as f64;
        let cookies = vec![
            UniversalCookie {
                name: "sessionKey".to_owned(),
                value: "sk_test_123".to_owned(),
                domain: ".claude.ai".to_owned(),
                path: "/".to_owned(),
                expires: Some(soon_ts),
                http_only: true,
                secure: true,
                same_site: Some("Lax".to_owned()),
            },
            UniversalCookie {
                name: "session-id".to_owned(),
                value: "amz_999".to_owned(),
                domain: ".amazon.com".to_owned(),
                path: "/".to_owned(),
                expires: Some(long_ts),
                http_only: false,
                secure: true,
                same_site: Some("None".to_owned()),
            },
        ];

        let pw = format_cookies_as(&cookies, "playwright").unwrap();
        let parsed_pw = parse_cookies_auto(&pw).unwrap();
        assert_eq!(parsed_pw.len(), 2);
        assert_eq!(parsed_pw[0].name, "sessionKey");

        let netscape = format_cookies_as(&cookies, "netscape").unwrap();
        let parsed_ns = parse_cookies_auto(&netscape).unwrap();
        assert_eq!(parsed_ns.len(), 2);
        assert_eq!(parsed_ns[1].domain, ".amazon.com");

        let json_arr = format_cookies_as(&cookies, "json").unwrap();
        let parsed_json = parse_cookies_auto(&json_arr).unwrap();
        assert_eq!(parsed_json.len(), 2);

        let health = analyze_cookie_health(&cookies, now);
        let claude_h = health.iter().find(|h| h.domain == "claude.ai").unwrap();
        assert_eq!(claude_h.status, "expiring_soon");
        let amz_h = health.iter().find(|h| h.domain == "amazon.com").unwrap();
        assert_eq!(amz_h.status, "healthy");
    }

    #[test]
    fn preserves_httponly_empty_netscape_cookies_and_builds_host_prefix_cdp_params() {
        let cookies = vec![
            UniversalCookie {
                name: "__Host-next-auth.csrf-token".to_owned(),
                value: String::new(),
                domain: "claude.ai".to_owned(),
                path: "/".to_owned(),
                expires: None,
                http_only: true,
                secure: true,
                same_site: Some("Lax".to_owned()),
            },
            UniversalCookie {
                name: "sub_sid".to_owned(),
                value: "v123".to_owned(),
                domain: ".claude.ai".to_owned(),
                path: "/".to_owned(),
                expires: None,
                http_only: false,
                secure: true,
                same_site: None,
            },
        ];

        let ns = format_cookies_as(&cookies, "netscape").unwrap();
        assert!(ns.contains("#HttpOnly_claude.ai\tFALSE\t/\tTRUE\t0\t__Host-next-auth.csrf-token\t"));
        let parsed = parse_cookies_auto(&ns).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parsed[0].http_only);
        assert_eq!(parsed[0].value, "");

        // `__Host-` / host-only cookie must omit `domain` and pass `url` so Chromium CDP accepts it.
        let host_param = build_cdp_cookie_param(&cookies[0]);
        assert!(host_param.get("domain").is_none());
        assert_eq!(host_param["url"], "https://claude.ai/");

        // Domain cookie with leading dot keeps `domain` + `url`.
        let dom_param = build_cdp_cookie_param(&cookies[1]);
        assert_eq!(dom_param["domain"], ".claude.ai");
        assert_eq!(dom_param["url"], "https://claude.ai/");
    }
}
