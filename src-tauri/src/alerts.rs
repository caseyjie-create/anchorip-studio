use crate::model::{AlertChannelKind, AlertSettings};
use anchor_gateway::{ProxyEndpoint, ProxyProtocol};
use anyhow::{Result, bail};
use chrono::{Local, Timelike, Utc};
use std::time::Duration;

/// Checks whether `local_hour` (0..24) falls inside `[start_hour, end_hour)`.
/// Supports both same-day windows (e.g. `13..15`) and cross-midnight windows (e.g. `23..08`).
pub fn is_in_quiet_hours(local_hour: u8, start_hour: u8, end_hour: u8) -> bool {
    let h = local_hour % 24;
    let s = start_hour % 24;
    let e = end_hour % 24;
    if s == e {
        return false;
    }
    if s < e {
        h >= s && h < e
    } else {
        h >= s || h < e
    }
}

/// Returns true if an alert event should be suppressed due to configured quiet hours.
/// Fail-Closed `lock_paused` alerts bypass quiet hours when `quiet_allow_lock_pause` is enabled.
pub fn should_suppress_for_quiet_hours(
    settings: &AlertSettings,
    event_kind: &str,
    local_hour: u8,
) -> bool {
    if !settings.quiet_hours_enabled {
        return false;
    }
    if matches!(event_kind, "lock_paused" | "auto_failover_promoted" | "agent_handoff")
        && settings.quiet_allow_lock_pause
    {
        return false;
    }
    is_in_quiet_hours(local_hour, settings.quiet_start_hour, settings.quiet_end_hour)
}

pub fn current_local_hour() -> u8 {
    Local::now().hour() as u8
}

/// Resolves the HTTP POST endpoint for a given alert channel.
/// For Telegram, accepts either a full `https://api.telegram.org/bot<TOKEN>/sendMessage` URL
/// or a raw Bot Token (`123456:ABC...`) which is expanded safely at send time.
pub fn resolve_alert_endpoint(settings: &AlertSettings) -> Result<String> {
    let raw = settings.webhook_url.trim();
    if raw.is_empty() {
        bail!("请填写有效的 Webhook 地址或 Bot Token");
    }
    match settings.channel {
        AlertChannelKind::Telegram => {
            if settings.telegram_chat_id.trim().is_empty() {
                bail!("Telegram 通道需要填写 Chat ID（可向 @userinfobot 获取）");
            }
            if raw.starts_with("https://") || raw.starts_with("http://") {
                Ok(raw.to_owned())
            } else {
                let token = raw.strip_prefix("bot").unwrap_or(raw);
                if !token.contains(':') {
                    bail!("Telegram Bot Token 格式无效（应类似 123456:ABC...）");
                }
                Ok(format!("https://api.telegram.org/bot{token}/sendMessage"))
            }
        }
        AlertChannelKind::Bark => {
            if !(raw.starts_with("https://") || raw.starts_with("http://")) {
                bail!("请填写有效的 Webhook 地址（以 https:// 开头）");
            }
            Ok(raw.trim_end_matches('/').to_owned())
        }
        _ => {
            if !(raw.starts_with("https://") || raw.starts_with("http://")) {
                bail!("请填写有效的 Webhook 地址（以 https:// 开头）");
            }
            Ok(raw.to_owned())
        }
    }
}

/// Builds a privacy-safe JSON payload tailored to Feishu / DingTalk / WeCom / Telegram / Discord /
/// Slack / Bark / Generic Webhook. Zero proxy credentials or browsing history are ever included.
pub fn build_webhook_payload(
    channel: AlertChannelKind,
    title: &str,
    message: &str,
    severity: &str,
    telegram_chat_id: &str,
) -> serde_json::Value {
    let icon = match severity {
        "error" => "🔴",
        "warn" => "🟠",
        _ => "🟢",
    };
    let full_text = format!(
        "{icon} [AnchorIP Studio] {title}\n{message}\n时间: {}",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    );
    match channel {
        AlertChannelKind::Feishu => serde_json::json!({
            "msg_type": "text",
            "content": { "text": full_text }
        }),
        AlertChannelKind::Dingtalk => serde_json::json!({
            "msgtype": "text",
            "text": { "content": full_text }
        }),
        AlertChannelKind::Wecom => serde_json::json!({
            "msgtype": "text",
            "text": { "content": full_text }
        }),
        AlertChannelKind::Telegram => serde_json::json!({
            "chat_id": telegram_chat_id.trim(),
            "text": full_text,
            "disable_web_page_preview": true,
        }),
        AlertChannelKind::Discord => serde_json::json!({
            "content": full_text
        }),
        AlertChannelKind::Slack => serde_json::json!({
            "text": full_text
        }),
        AlertChannelKind::Bark => serde_json::json!({
            "title": format!("{icon} AnchorIP Studio · {title}"),
            "body": message,
            "group": "AnchorIP Studio",
            "level": if severity == "error" { "timeSensitive" } else { "active" },
        }),
        AlertChannelKind::GenericWebhook => serde_json::json!({
            "source": "anchorip-studio",
            "severity": severity,
            "title": title,
            "message": message,
            "timestamp": Utc::now().to_rfc3339(),
        }),
    }
}

/// Formats a proxy base URL (`http://host:port` or `socks5h://[ipv6]:port`) WITHOUT embedding
/// credentials in the URL string, preventing `@`, `:`, `#`, or `%` in passwords from breaking URL parsing.
pub fn format_proxy_base_url(ep: &ProxyEndpoint) -> String {
    let scheme = match ep.protocol {
        ProxyProtocol::Http => "http",
        ProxyProtocol::Socks5 => "socks5h",
    };
    let clean_host = ep.host.trim().trim_matches(|c| c == '[' || c == ']');
    let host_part = if clean_host.contains(':') {
        format!("[{clean_host}]")
    } else {
        clean_host.to_owned()
    };
    format!("{scheme}://{host_part}:{}", ep.port)
}

/// Builds a `reqwest::Proxy` safely handling IPv6 bracketed hosts and special characters
/// (`@`, `:`, `#`, empty password) via `.basic_auth(user, pass)`.
pub fn build_reqwest_proxy(ep: &ProxyEndpoint) -> Result<reqwest::Proxy> {
    let mut proxy = reqwest::Proxy::all(format_proxy_base_url(ep))?;
    if let Some(u) = ep.username.as_deref().filter(|u| !u.is_empty()) {
        proxy = proxy.basic_auth(u, ep.password.as_deref().unwrap_or(""));
    }
    Ok(proxy)
}

/// Collects `[primary, backup]` local upstream endpoints in failover order.
pub fn collect_upstream_fallbacks(up: &anchor_gateway::UpstreamConfig) -> Vec<ProxyEndpoint> {
    let mut out = Vec::with_capacity(2);
    if let Some(ref p) = up.primary {
        out.push(p.clone());
    }
    if let Some(ref b) = up.backup {
        out.push(b.clone());
    }
    out
}

async fn post_json_alert(
    url: &str,
    payload: &serde_json::Value,
    proxy: Option<&ProxyEndpoint>,
) -> Result<()> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10));
    if let Some(ep) = proxy {
        builder = builder.proxy(build_reqwest_proxy(ep)?);
    } else {
        builder = builder.no_proxy();
    }
    let client = builder.build()?;
    let resp = client.post(url).json(payload).send().await?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!(
            "Webhook 返回 HTTP {code}: {}",
            body.chars().take(120).collect::<String>()
        );
    }
    Ok(())
}

/// Sends an alert notification. Tries direct connection first; when `use_upstream_fallback` is
/// enabled and local upstream proxies (`primary`, then `backup`) are available, automatically
/// fails over through them in order — NEVER via a residential exit line.
pub async fn send_alert(
    settings: &AlertSettings,
    title: &str,
    message: &str,
    severity: &str,
    force_test: bool,
    upstream_fallbacks: &[ProxyEndpoint],
) -> Result<()> {
    if !force_test && !settings.enabled {
        return Ok(());
    }
    let url = resolve_alert_endpoint(settings)?;
    let payload = build_webhook_payload(
        settings.channel,
        title,
        message,
        severity,
        &settings.telegram_chat_id,
    );

    match post_json_alert(&url, &payload, None).await {
        Ok(()) => Ok(()),
        Err(direct_err) => {
            if settings.use_upstream_fallback && !upstream_fallbacks.is_empty() {
                let mut last_up_err = None;
                for ep in upstream_fallbacks {
                    match post_json_alert(&url, &payload, Some(ep)).await {
                        Ok(()) => return Ok(()),
                        Err(e) => last_up_err = Some(e),
                    }
                }
                let up_err = last_up_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "未知错误".to_owned());
                Err(anyhow::anyhow!(
                    "直连失败（{direct_err}）；经本地上游重试仍失败（{up_err}）"
                ))
            } else {
                Err(direct_err)
            }
        }
    }
}

/// Builds a concise, zero-PII daily guard digest summary suitable for morning check-ins.
pub fn build_daily_digest_message(
    active_lines: usize,
    paused_by_lock: usize,
    standby_lines: usize,
    total_today_mb: f64,
    expiring_lines: &[String],
    top_traffic_line: Option<(&str, f64)>,
) -> String {
    let mut parts = vec![format!(
        "运行专线：{active_lines} 条 | 熔断暂停：{paused_by_lock} 条 | 热备池：{standby_lines} 条"
    )];
    parts.push(format!("近期累计转发流量：{total_today_mb:.1} MB"));
    if let Some((name, mb)) = top_traffic_line
        && mb > 0.0
    {
        parts.push(format!("耗流最高专线：{name}（{mb:.1} MB）"));
    }
    if expiring_lines.is_empty() {
        parts.push("7 天内到期：无".to_owned());
    } else {
        parts.push(format!("7 天内到期：{}", expiring_lines.join("、")));
    }
    parts.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_correct_payload_shapes_for_all_8_channels() {
        let f = build_webhook_payload(AlertChannelKind::Feishu, "熔断", "IP 漂移", "error", "");
        assert_eq!(f["msg_type"], "text");
        assert!(f["content"]["text"].as_str().unwrap().contains("IP 漂移"));

        let d = build_webhook_payload(AlertChannelKind::Dingtalk, "熔断", "IP 漂移", "error", "");
        assert_eq!(d["msgtype"], "text");
        assert!(d["text"]["content"].as_str().unwrap().contains("AnchorIP Studio"));

        let w = build_webhook_payload(AlertChannelKind::Wecom, "恢复", "已恢复", "ok", "");
        assert_eq!(w["msgtype"], "text");

        let tg = build_webhook_payload(AlertChannelKind::Telegram, "熔断", "IP 漂移", "error", "987654");
        assert_eq!(tg["chat_id"], "987654");
        assert!(tg["text"].as_str().unwrap().contains("IP 漂移"));

        let dc = build_webhook_payload(AlertChannelKind::Discord, "熔断", "IP 漂移", "error", "");
        assert!(dc["content"].as_str().unwrap().contains("AnchorIP Studio"));

        let sl = build_webhook_payload(AlertChannelKind::Slack, "熔断", "IP 漂移", "error", "");
        assert!(sl["text"].as_str().unwrap().contains("AnchorIP Studio"));

        let bk = build_webhook_payload(AlertChannelKind::Bark, "熔断", "IP 漂移", "error", "");
        assert_eq!(bk["body"], "IP 漂移");
        assert_eq!(bk["level"], "timeSensitive");

        let g = build_webhook_payload(AlertChannelKind::GenericWebhook, "测试", "OK", "ok", "");
        assert_eq!(g["source"], "anchorip-studio");
        assert_eq!(g["severity"], "ok");
    }

    #[test]
    fn resolves_telegram_bot_token_and_validates_chat_id() {
        let mut s = AlertSettings {
            channel: AlertChannelKind::Telegram,
            webhook_url: "123456:ABCDEF_token".to_owned(),
            telegram_chat_id: String::new(),
            ..AlertSettings::default()
        };
        assert!(resolve_alert_endpoint(&s).is_err());
        s.telegram_chat_id = "-100123456".to_owned();
        assert_eq!(
            resolve_alert_endpoint(&s).unwrap(),
            "https://api.telegram.org/bot123456:ABCDEF_token/sendMessage"
        );

        let bark = AlertSettings {
            channel: AlertChannelKind::Bark,
            webhook_url: "https://api.day.app/AbCdEfGh123///".to_owned(),
            ..AlertSettings::default()
        };
        assert_eq!(
            resolve_alert_endpoint(&bark).unwrap(),
            "https://api.day.app/AbCdEfGh123"
        );
    }

    #[test]
    fn proxy_builder_handles_ipv6_special_passwords_and_empty_password() {
        let ipv6_special = ProxyEndpoint {
            protocol: ProxyProtocol::Socks5,
            host: "::1".to_owned(),
            port: 7897,
            username: Some("acct@corp.com".to_owned()),
            password: Some("p@ss:w#rd%99".to_owned()),
        };
        assert_eq!(format_proxy_base_url(&ipv6_special), "socks5h://[::1]:7897");
        assert!(build_reqwest_proxy(&ipv6_special).is_ok());

        let empty_pw = ProxyEndpoint {
            protocol: ProxyProtocol::Http,
            host: "[2001:db8::1]".to_owned(),
            port: 8080,
            username: Some("onlyuser".to_owned()),
            password: None,
        };
        assert_eq!(format_proxy_base_url(&empty_pw), "http://[2001:db8::1]:8080");
        assert!(build_reqwest_proxy(&empty_pw).is_ok());
    }

    #[test]
    fn quiet_hours_handles_cross_midnight_and_lock_override() {
        assert!(is_in_quiet_hours(23, 23, 8));
        assert!(is_in_quiet_hours(0, 23, 8));
        assert!(is_in_quiet_hours(7, 23, 8));
        assert!(!is_in_quiet_hours(8, 23, 8));
        assert!(!is_in_quiet_hours(22, 23, 8));

        // Same-day window 13:00 - 15:00
        assert!(is_in_quiet_hours(13, 13, 15));
        assert!(!is_in_quiet_hours(15, 13, 15));

        let settings = AlertSettings {
            quiet_hours_enabled: true,
            quiet_start_hour: 23,
            quiet_end_hour: 8,
            quiet_allow_lock_pause: true,
            ..AlertSettings::default()
        };
        assert!(should_suppress_for_quiet_hours(&settings, "line_expiry", 2));
        assert!(
            !should_suppress_for_quiet_hours(&settings, "lock_paused", 2),
            "Fail-Closed drift lock must penetrate quiet hours when quiet_allow_lock_pause=true"
        );
    }
}
