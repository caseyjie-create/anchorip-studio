use crate::model::{AlertChannelKind, AlertSettings};
use anyhow::{Result, bail};
use chrono::Utc;
use std::time::Duration;

/// Builds a privacy-safe JSON payload tailored to Feishu / DingTalk / WeCom / Generic Webhook.
/// Zero proxy credentials or user browsing history are ever included.
pub fn build_webhook_payload(
    channel: AlertChannelKind,
    title: &str,
    message: &str,
    severity: &str,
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
        AlertChannelKind::GenericWebhook => serde_json::json!({
            "source": "anchorip-studio",
            "severity": severity,
            "title": title,
            "message": message,
            "timestamp": Utc::now().to_rfc3339(),
        }),
    }
}

pub async fn send_alert(
    settings: &AlertSettings,
    title: &str,
    message: &str,
    severity: &str,
    force_test: bool,
) -> Result<()> {
    if !force_test && !settings.enabled {
        return Ok(());
    }
    let url = settings.webhook_url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        bail!("请填写有效的 Webhook 地址（以 https:// 开头）");
    }

    let payload = build_webhook_payload(settings.channel, title, message, severity);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let resp = client.post(url).json(&payload).send().await?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("Webhook 返回 HTTP {code}: {}", body.chars().take(120).collect::<String>());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_correct_payload_shapes_for_all_channels() {
        let f = build_webhook_payload(AlertChannelKind::Feishu, "熔断", "IP 漂移", "error");
        assert_eq!(f["msg_type"], "text");
        assert!(f["content"]["text"].as_str().unwrap().contains("IP 漂移"));

        let d = build_webhook_payload(AlertChannelKind::Dingtalk, "熔断", "IP 漂移", "error");
        assert_eq!(d["msgtype"], "text");
        assert!(d["text"]["content"].as_str().unwrap().contains("AnchorIP Studio"));

        let w = build_webhook_payload(AlertChannelKind::Wecom, "恢复", "已恢复", "ok");
        assert_eq!(w["msgtype"], "text");

        let g = build_webhook_payload(AlertChannelKind::GenericWebhook, "测试", "OK", "ok");
        assert_eq!(g["source"], "anchorip-studio");
        assert_eq!(g["severity"], "ok");
    }
}
