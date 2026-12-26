use crate::model::SiteCheckResult;
use chrono::Utc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct SiteTarget {
    pub id: String,
    pub name: String,
    pub url: String,
    pub category: String,
    pub is_api_endpoint: bool,
}

/// Returns curated standard target sites for a scenario suite (`core`, `ai`, `ecommerce`, `finance`)
/// plus any user-supplied custom URLs/hostnames.
pub fn targets_for_suite(suite: &str, custom_urls: &[String]) -> Vec<SiteTarget> {
    let ai = vec![
        SiteTarget {
            id: "claude".to_owned(),
            name: "Claude".to_owned(),
            url: "https://claude.ai/".to_owned(),
            category: "ai".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "anthropic-api".to_owned(),
            name: "Anthropic API".to_owned(),
            url: "https://api.anthropic.com/".to_owned(),
            category: "ai".to_owned(),
            is_api_endpoint: true,
        },
        SiteTarget {
            id: "chatgpt".to_owned(),
            name: "ChatGPT".to_owned(),
            url: "https://chatgpt.com/".to_owned(),
            category: "ai".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "openai-api".to_owned(),
            name: "OpenAI API".to_owned(),
            url: "https://api.openai.com/".to_owned(),
            category: "ai".to_owned(),
            is_api_endpoint: true,
        },
        SiteTarget {
            id: "gemini".to_owned(),
            name: "Gemini".to_owned(),
            url: "https://gemini.google.com/".to_owned(),
            category: "ai".to_owned(),
            is_api_endpoint: false,
        },
    ];

    let ecommerce = vec![
        SiteTarget {
            id: "amazon".to_owned(),
            name: "Amazon Seller".to_owned(),
            url: "https://sellercentral.amazon.com/".to_owned(),
            category: "ecommerce".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "tiktok-shop".to_owned(),
            name: "TikTok Shop".to_owned(),
            url: "https://seller-us.tiktok.com/".to_owned(),
            category: "ecommerce".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "shopify".to_owned(),
            name: "Shopify".to_owned(),
            url: "https://www.shopify.com/".to_owned(),
            category: "ecommerce".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "ebay".to_owned(),
            name: "eBay".to_owned(),
            url: "https://www.ebay.com/".to_owned(),
            category: "ecommerce".to_owned(),
            is_api_endpoint: false,
        },
    ];

    let finance = vec![
        SiteTarget {
            id: "stripe".to_owned(),
            name: "Stripe".to_owned(),
            url: "https://stripe.com/".to_owned(),
            category: "finance".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "paypal".to_owned(),
            name: "PayPal".to_owned(),
            url: "https://www.paypal.com/".to_owned(),
            category: "finance".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "wise".to_owned(),
            name: "Wise".to_owned(),
            url: "https://wise.com/".to_owned(),
            category: "finance".to_owned(),
            is_api_endpoint: false,
        },
    ];

    let mut out = match suite.trim().to_ascii_lowercase().as_str() {
        "ai" => ai,
        "ecommerce" => ecommerce,
        "finance" => finance,
        "custom" => Vec::new(),
        _ => vec![
            ai[0].clone(),        // Claude
            ai[2].clone(),        // ChatGPT
            ai[4].clone(),        // Gemini
            ecommerce[0].clone(), // Amazon Seller
            ecommerce[1].clone(), // TikTok Shop
            finance[0].clone(),   // Stripe
        ],
    };

    for raw in custom_urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let url = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            trimmed.to_owned()
        } else {
            format!("https://{trimmed}")
        };
        let host = url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("custom")
            .to_owned();
        out.push(SiteTarget {
            id: format!("custom_{}", host.replace('.', "_")),
            name: host,
            url,
            category: "custom".to_owned(),
            is_api_endpoint: false,
        });
    }

    out
}

/// Honestly classifies a standard HTTPS response into `reachable`, `challenge`, `blocked`, or `unreachable`.
/// Never attempts to bypass any CAPTCHA or anti-bot gate — strictly observes HTTP status & challenge headers.
pub fn classify_http_response(
    status: u16,
    cf_mitigated: Option<&str>,
    body_snippet: &str,
    is_api_endpoint: bool,
) -> (&'static str, String) {
    let lower_body = body_snippet.to_ascii_lowercase();
    let cf_challenge_header = cf_mitigated
        .map(|v| v.to_ascii_lowercase().contains("challenge"))
        .unwrap_or(false);
    let challenge_marker = cf_challenge_header
        || lower_body.contains("just a moment...")
        || lower_body.contains("cf-browser-verification")
        || lower_body.contains("challenge-platform")
        || lower_body.contains("verify you are human")
        || lower_body.contains("g-recaptcha");

    if challenge_marker {
        return ("challenge", format!("HTTP {status} · 触发人机校验"));
    }

    if status == 451 {
        return ("blocked", "HTTP 451 · 地区法规限制".to_owned());
    }

    if status == 403 {
        if lower_body.contains("access denied")
            || lower_body.contains("attention required")
            || lower_body.contains("unsupported_country")
            || lower_body.contains("not available in your country")
        {
            return ("blocked", "HTTP 403 · 出口风控/地区拒绝".to_owned());
        }
        return ("blocked", "HTTP 403 · 目标站拦截".to_owned());
    }

    if (200..400).contains(&status) {
        return ("reachable", format!("HTTP {status} · 可直通"));
    }

    if is_api_endpoint && matches!(status, 401 | 404 | 405) {
        return ("reachable", format!("HTTP {status} · API 网关直通"));
    }

    if status == 429 {
        return ("challenge", "HTTP 429 · 出口频控限流".to_owned());
    }

    ("unreachable", format!("HTTP {status} · 异常响应"))
}

/// Concurrently probes all target sites through the specified local loopback proxy port (`127.0.0.1:<local_port>`).
pub async fn probe_targets_via_local_port(
    local_port: u16,
    suite: &str,
    custom_urls: &[String],
) -> Vec<SiteCheckResult> {
    let targets = targets_for_suite(suite, custom_urls);
    if targets.is_empty() {
        return Vec::new();
    }

    let proxy_url = format!("http://127.0.0.1:{local_port}");
    let Ok(proxy) = reqwest::Proxy::all(&proxy_url) else {
        return Vec::new();
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return Vec::new();
    };

    let mut handles = Vec::with_capacity(targets.len());
    for target in targets {
        let cli = client.clone();
        handles.push(tokio::spawn(async move { probe_single_target(&cli, target).await }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            results.push(item);
        }
    }
    results
}

async fn probe_single_target(client: &reqwest::Client, target: SiteTarget) -> SiteCheckResult {
    let checked_at = Utc::now();
    let start = Instant::now();
    match client
        .get(&target.url)
        .header("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
        .header("Accept-Language", "en-US,en;q=0.9")
        .send()
        .await
    {
        Ok(mut resp) => {
            let latency_ms = start.elapsed().as_millis() as u64;
            let status = resp.status().as_u16();
            let cf_mitigated = resp
                .headers()
                .get("cf-mitigated")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let anchor_block = resp
                .headers()
                .get("x-anchorip-block")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if anchor_block
                .as_deref()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("domain-guard"))
            {
                return SiteCheckResult {
                    id: target.id,
                    name: target.name,
                    url: target.url,
                    category: target.category,
                    status: "blocked".to_owned(),
                    http_status: Some(status),
                    latency_ms: Some(latency_ms),
                    detail: format!("HTTP {status} · 本机专线域名防火墙已拦截"),
                    checked_at,
                };
            }

            // Read only a small prefix (up to 8 KiB) so probes stay fast and lightweight
            let mut snippet_bytes = Vec::with_capacity(4096);
            while snippet_bytes.len() < 8192 {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        let remain = 8192 - snippet_bytes.len();
                        snippet_bytes.extend_from_slice(&chunk[..chunk.len().min(remain)]);
                    }
                    _ => break,
                }
            }
            let snippet = String::from_utf8_lossy(&snippet_bytes);
            let (verdict_status, detail) =
                classify_http_response(status, cf_mitigated.as_deref(), &snippet, target.is_api_endpoint);

            SiteCheckResult {
                id: target.id,
                name: target.name,
                url: target.url,
                category: target.category,
                status: verdict_status.to_owned(),
                http_status: Some(status),
                latency_ms: Some(latency_ms),
                detail,
                checked_at,
            }
        }
        Err(err) => {
            let detail = if err.is_timeout() {
                "连接超时 (>10s)".to_owned()
            } else {
                format!("连接失败: {}", err.to_string().chars().take(60).collect::<String>())
            };
            SiteCheckResult {
                id: target.id,
                name: target.name,
                url: target.url,
                category: target.category,
                status: "unreachable".to_owned(),
                http_status: None,
                latency_ms: None,
                detail,
                checked_at,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_direct_challenge_blocked_and_api_responses_accurately() {
        assert_eq!(classify_http_response(200, None, "<html>ok</html>", false).0, "reachable");
        assert_eq!(classify_http_response(302, None, "", false).0, "reachable");
        assert_eq!(
            classify_http_response(403, Some("challenge"), "<html>Just a moment...</html>", false).0,
            "challenge"
        );
        assert_eq!(
            classify_http_response(403, None, "<html>Access denied: unsupported_country</html>", false).0,
            "blocked"
        );
        assert_eq!(classify_http_response(451, None, "", false).0, "blocked");
        assert_eq!(classify_http_response(401, None, "{\"error\":\"auth\"}", true).0, "reachable");
        assert_eq!(classify_http_response(404, None, "{\"error\":\"not_found\"}", true).0, "reachable");
        assert_eq!(classify_http_response(429, None, "Too Many Requests", false).0, "challenge");
        assert_eq!(classify_http_response(502, None, "Bad Gateway", false).0, "unreachable");
    }

    #[test]
    fn builds_suite_targets_with_custom_domain_normalization() {
        let core = targets_for_suite("core", &["x.com".to_owned()]);
        assert_eq!(core.len(), 7);
        assert_eq!(core.last().unwrap().url, "https://x.com");
        assert_eq!(targets_for_suite("ai", &[]).len(), 5);
        assert_eq!(targets_for_suite("ecommerce", &[]).len(), 4);
        assert_eq!(targets_for_suite("finance", &[]).len(), 3);
    }
}
