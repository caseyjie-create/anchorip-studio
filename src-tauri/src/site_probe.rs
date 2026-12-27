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

struct BuiltinSiteCatalog {
    ai: Vec<SiteTarget>,
    social: Vec<SiteTarget>,
    ecommerce: Vec<SiteTarget>,
    finance: Vec<SiteTarget>,
    streaming: Vec<SiteTarget>,
}

fn builtin_catalog() -> BuiltinSiteCatalog {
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

    let social = vec![
        SiteTarget {
            id: "x-twitter".to_owned(),
            name: "X (Twitter)".to_owned(),
            url: "https://x.com/".to_owned(),
            category: "social".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "tiktok".to_owned(),
            name: "TikTok".to_owned(),
            url: "https://www.tiktok.com/".to_owned(),
            category: "social".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "instagram".to_owned(),
            name: "Instagram".to_owned(),
            url: "https://www.instagram.com/".to_owned(),
            category: "social".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "reddit".to_owned(),
            name: "Reddit".to_owned(),
            url: "https://www.reddit.com/".to_owned(),
            category: "social".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "discord".to_owned(),
            name: "Discord".to_owned(),
            url: "https://discord.com/".to_owned(),
            category: "social".to_owned(),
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

    let streaming = vec![
        SiteTarget {
            id: "netflix".to_owned(),
            name: "Netflix".to_owned(),
            // Non-original licensed title `81280792` (Breaking Bad / regional catalog probe);
            // falls back to Netflix Original `80018499` when 404 to distinguish Full vs Originals Only.
            url: "https://www.netflix.com/title/81280792".to_owned(),
            category: "streaming".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "youtube-premium".to_owned(),
            name: "YouTube Premium".to_owned(),
            url: "https://www.youtube.com/premium".to_owned(),
            category: "streaming".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "disney-plus".to_owned(),
            name: "Disney+".to_owned(),
            url: "https://www.disneyplus.com/".to_owned(),
            category: "streaming".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "spotify".to_owned(),
            name: "Spotify".to_owned(),
            url: "https://www.spotify.com/".to_owned(),
            category: "streaming".to_owned(),
            is_api_endpoint: false,
        },
        SiteTarget {
            id: "openai-region".to_owned(),
            name: "OpenAI Edge Region".to_owned(),
            url: "https://chatgpt.com/cdn-cgi/trace".to_owned(),
            category: "streaming".to_owned(),
            is_api_endpoint: true,
        },
    ];

    BuiltinSiteCatalog {
        ai,
        social,
        ecommerce,
        finance,
        streaming,
    }
}

/// Returns curated standard target sites for a scenario suite
/// (`core`, `ai`, `social`, `ecommerce`, `finance`, `streaming`, `all_deep`, `single:<id>`)
/// plus any user-supplied custom URLs/hostnames.
pub fn targets_for_suite(suite: &str, custom_urls: &[String]) -> Vec<SiteTarget> {
    let BuiltinSiteCatalog {
        ai,
        social,
        ecommerce,
        finance,
        streaming,
    } = builtin_catalog();
    let lower_suite = suite.trim().to_ascii_lowercase();

    let mut out = if let Some(single_id) = lower_suite.strip_prefix("single:") {
        let wanted = single_id.trim();
        let all = [ai, social, ecommerce, finance, streaming].concat();
        all.into_iter().filter(|t| t.id == wanted).collect()
    } else {
        match lower_suite.as_str() {
            "ai" => ai,
            "social" => social,
            "ecommerce" => ecommerce,
            "finance" => finance,
            "streaming" => streaming,
            "all_deep" => [ai, social, streaming, ecommerce, finance].concat(),
            "custom" => Vec::new(),
            _ => vec![
                ai[0].clone(),        // Claude
                ai[2].clone(),        // ChatGPT
                ai[4].clone(),        // Gemini
                ecommerce[0].clone(), // Amazon Seller
                ecommerce[1].clone(), // TikTok Shop
                finance[0].clone(),   // Stripe
            ],
        }
    };

    for raw in custom_urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let s = if trimmed.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
            format!("https://{}", &trimmed[8..])
        } else if trimmed.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
            format!("http://{}", &trimmed[7..])
        } else {
            format!("https://{trimmed}")
        };
        let host = s
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("custom")
            .to_owned();
        out.push(SiteTarget {
            id: format!("custom_{}", host.replace('.', "_")),
            name: host,
            url: s,
            category: "custom".to_owned(),
            is_api_endpoint: false,
        });
    }

    out
}

fn extract_uppercase_iso2(s: &str) -> Option<String> {
    let clean = s.trim();
    if clean.len() == 2 && clean.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(clean.to_ascii_uppercase())
    } else {
        None
    }
}

fn extract_quoted_iso2_after_marker(body: &str, marker: &str) -> Option<String> {
    for (idx, _) in body.match_indices(marker) {
        let bytes = &body.as_bytes()[idx + marker.len()..];
        if bytes.len() >= 3
            && bytes[2] == b'"'
            && let Ok(raw) = std::str::from_utf8(&bytes[..2])
            && let Some(cc) = extract_uppercase_iso2(raw)
        {
            return Some(cc);
        }
    }
    None
}

fn is_language_only_segment(cc: &str) -> bool {
    matches!(
        cc,
        "EN" | "ZH" | "JA" | "KO" | "AR" | "EL" | "HE" | "HI" | "CS" | "DA" | "SV" | "UK" | "VI" | "FA" | "UR"
    )
}

pub(crate) fn extract_streaming_region(target_id: &str, final_url: &str, body: &str) -> Option<String> {
    match target_id {
        "openai-region" => {
            for line in body.lines() {
                if let Some(loc) = line.strip_prefix("loc=")
                    && let Some(cc) = extract_uppercase_iso2(loc)
                {
                    return Some(cc);
                }
            }
            None
        }
        "youtube-premium" => {
            for marker in ["\"INNERTUBE_CONTEXT_GL\":\"", "\"countryCode\":\""] {
                if let Some(cc) = extract_quoted_iso2_after_marker(body, marker) {
                    return Some(cc);
                }
            }
            None
        }
        "netflix" => {
            // Netflix redirects non-US regions to e.g. `https://www.netflix.com/jp/title/...` or `/sg-zh/title/...`
            if let Some(after_host) = final_url.split("netflix.com/").nth(1)
                && let Some(seg) = after_host.split(['/', '?', '#']).next()
                && !seg.is_empty()
                && !seg.eq_ignore_ascii_case("title")
                && !seg.eq_ignore_ascii_case("notavailable")
                && !seg.eq_ignore_ascii_case("login")
            {
                let first = seg.split('-').next().unwrap_or("");
                if let Some(cc) = extract_uppercase_iso2(first) {
                    return Some(cc);
                }
            }
            for marker in [
                "\"requestCountry\":{\"id\":\"",
                "\"currentCountry\":\"",
                "data-country=\"",
            ] {
                if let Some(cc) = extract_quoted_iso2_after_marker(body, marker) {
                    return Some(cc);
                }
            }
            None
        }
        "spotify" | "disney-plus" => {
            if let Some(after_host) = final_url
                .split("spotify.com/")
                .nth(1)
                .or_else(|| final_url.split("disneyplus.com/").nth(1))
                && let Some(seg) = after_host.split(['/', '?', '#']).next()
            {
                // Matches `/us/`, `/jp/`, `/en-us/`, `/zh-hk/`
                let parts: Vec<&str> = seg.split('-').collect();
                if parts.len() == 2
                    && let Some(cc) = extract_uppercase_iso2(parts[1])
                {
                    return Some(cc);
                }
                if parts.len() == 1
                    && let Some(cc) = extract_uppercase_iso2(parts[0])
                    && !is_language_only_segment(&cc)
                {
                    return Some(cc);
                }
            }
            extract_quoted_iso2_after_marker(body, "\"countryCode\":\"")
        }
        _ => None,
    }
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
            || lower_body.contains("unavailable in your location")
        {
            return ("blocked", "HTTP 403 · 出口风控/地区拒绝".to_owned());
        }
        return ("blocked", "HTTP 403 · 目标站拦截".to_owned());
    }

    if (200..400).contains(&status) {
        if lower_body.contains("youtube premium is not available in your country")
            || lower_body.contains("disney+ is not available in your region")
            || lower_body.contains("spotify is currently not available in your country")
        {
            return ("blocked", "地区暂不支持该服务".to_owned());
        }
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
        .redirect(reqwest::redirect::Policy::limited(4))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return Vec::new();
    };

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut handles = Vec::with_capacity(targets.len());
    for target in targets {
        let cli = client.clone();
        let sem_clone = std::sync::Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem_clone.acquire_owned().await;
            probe_single_target(&cli, target).await
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            results.push(item);
        }
    }
    results
}

async fn read_snippet(resp: &mut reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(4096.min(max_bytes));
    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remain = max_bytes - buf.len();
                buf.extend_from_slice(&chunk[..chunk.len().min(remain)]);
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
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
            let final_url = resp.url().as_str().to_owned();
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
                    region: None,
                    unlock_tier: Some("blocked".to_owned()),
                    detail: format!("HTTP {status} · 本机专线域名防火墙已拦截"),
                    checked_at,
                };
            }

            let snippet = read_snippet(&mut resp, 16 * 1024).await;

            // Dedicated Netflix 2-step check: distinguish Full Non-Original Catalog vs Originals Only vs Blocked!
            if target.id == "netflix" {
                let first_region = extract_streaming_region("netflix", &final_url, &snippet);
                let lower_url = final_url.to_ascii_lowercase();
                let lower_snip = snippet.to_ascii_lowercase();
                let (base_cls, base_detail) =
                    classify_http_response(status, cf_mitigated.as_deref(), &snippet, false);
                if base_cls == "challenge" {
                    return SiteCheckResult {
                        id: target.id,
                        name: target.name,
                        url: target.url,
                        category: target.category,
                        status: "challenge".to_owned(),
                        http_status: Some(status),
                        latency_ms: Some(latency_ms),
                        region: first_region,
                        unlock_tier: Some("challenged".to_owned()),
                        detail: base_detail,
                        checked_at,
                    };
                }
                if lower_url.contains("notavailable")
                    || lower_snip.contains("nsez-403")
                    || status == 403
                    || status == 451
                {
                    return SiteCheckResult {
                        id: target.id,
                        name: target.name,
                        url: target.url,
                        category: target.category,
                        status: "blocked".to_owned(),
                        http_status: Some(status),
                        latency_ms: Some(latency_ms),
                        region: first_region,
                        unlock_tier: Some("blocked".to_owned()),
                        detail: "Netflix 识别到代理或该地区不支持".to_owned(),
                        checked_at,
                    };
                }
                if status == 200 && lower_url.contains("/title/") {
                    let reg_tag = first_region
                        .as_deref()
                        .map(|r| format!(" [{r}]"))
                        .unwrap_or_default();
                    return SiteCheckResult {
                        id: target.id,
                        name: target.name,
                        url: target.url,
                        category: target.category,
                        status: "reachable".to_owned(),
                        http_status: Some(status),
                        latency_ms: Some(latency_ms),
                        region: first_region,
                        unlock_tier: Some("full".to_owned()),
                        detail: format!("全量非自制剧解锁{reg_tag}"),
                        checked_at,
                    };
                }
                if status == 404 {
                    // Non-original title blocked/unavailable; probe Netflix Original `80018499`
                    let mut fallback_region = first_region;
                    if let Ok(mut orig_resp) = client
                        .get("https://www.netflix.com/title/80018499")
                        .header("Accept-Language", "en-US,en;q=0.9")
                        .send()
                        .await
                    {
                        let orig_status = orig_resp.status().as_u16();
                        let orig_url = orig_resp.url().as_str().to_owned();
                        let orig_lower_url = orig_url.to_ascii_lowercase();
                        let orig_body = read_snippet(&mut orig_resp, 8192).await;
                        let region = extract_streaming_region("netflix", &orig_url, &orig_body)
                            .or(fallback_region.take());
                        if orig_status == 200
                            && orig_lower_url.contains("/title/")
                            && !orig_lower_url.contains("notavailable")
                        {
                            let reg_tag = region
                                .as_deref()
                                .map(|r| format!(" [{r}]"))
                                .unwrap_or_default();
                            return SiteCheckResult {
                                id: target.id,
                                name: target.name,
                                url: target.url,
                                category: target.category,
                                status: "challenge".to_owned(),
                                http_status: Some(orig_status),
                                latency_ms: Some(start.elapsed().as_millis() as u64),
                                region,
                                unlock_tier: Some("originals_only".to_owned()),
                                detail: format!("仅解锁 Netflix 自制剧{reg_tag}（非自制受限）"),
                                checked_at,
                            };
                        }
                        fallback_region = region;
                    }
                    return SiteCheckResult {
                        id: target.id,
                        name: target.name,
                        url: target.url,
                        category: target.category,
                        status: "blocked".to_owned(),
                        http_status: Some(status),
                        latency_ms: Some(latency_ms),
                        region: fallback_region,
                        unlock_tier: Some("blocked".to_owned()),
                        detail: "Netflix 版权与自制剧均受限".to_owned(),
                        checked_at,
                    };
                }
            }

            let region = extract_streaming_region(&target.id, &final_url, &snippet);
            let (verdict_status, mut detail) = classify_http_response(
                status,
                cf_mitigated.as_deref(),
                &snippet,
                target.is_api_endpoint,
            );
            if let Some(ref cc) = region {
                detail = format!("{detail} · 识别地区 {cc}");
            }
            let unlock_tier = Some(
                match verdict_status {
                    "reachable" => "full",
                    "challenge" => "challenged",
                    _ => "blocked",
                }
                .to_owned(),
            );

            SiteCheckResult {
                id: target.id,
                name: target.name,
                url: target.url,
                category: target.category,
                status: verdict_status.to_owned(),
                http_status: Some(status),
                latency_ms: Some(latency_ms),
                region,
                unlock_tier,
                detail,
                checked_at,
            }
        }
        Err(err) => {
            let detail = if err.is_timeout() {
                "连接超时 (>10s)".to_owned()
            } else {
                format!(
                    "连接失败: {}",
                    err.to_string().chars().take(60).collect::<String>()
                )
            };
            SiteCheckResult {
                id: target.id,
                name: target.name,
                url: target.url,
                category: target.category,
                status: "unreachable".to_owned(),
                http_status: None,
                latency_ms: None,
                region: None,
                unlock_tier: None,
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
        assert_eq!(
            classify_http_response(
                200,
                None,
                "<html>YouTube Premium is not available in your country</html>",
                false
            )
            .0,
            "blocked"
        );
        assert_eq!(classify_http_response(451, None, "", false).0, "blocked");
        assert_eq!(classify_http_response(401, None, "{\"error\":\"auth\"}", true).0, "reachable");
        assert_eq!(classify_http_response(404, None, "{\"error\":\"not_found\"}", true).0, "reachable");
        assert_eq!(classify_http_response(429, None, "Too Many Requests", false).0, "challenge");
        assert_eq!(classify_http_response(502, None, "Bad Gateway", false).0, "unreachable");
    }

    #[test]
    fn builds_suite_targets_with_social_streaming_single_and_region_extraction() {
        let core = targets_for_suite("core", &["x.com".to_owned()]);
        assert_eq!(core.len(), 7);
        assert_eq!(core.last().unwrap().url, "https://x.com");
        assert_eq!(targets_for_suite("ai", &[]).len(), 5);
        assert_eq!(targets_for_suite("social", &[]).len(), 5);
        assert_eq!(targets_for_suite("streaming", &[]).len(), 5);
        assert_eq!(targets_for_suite("ecommerce", &[]).len(), 4);
        assert_eq!(targets_for_suite("finance", &[]).len(), 3);
        assert_eq!(targets_for_suite("single:netflix", &[]).len(), 1);
        assert_eq!(targets_for_suite("single:x-twitter", &[])[0].id, "x-twitter");

        assert_eq!(
            extract_streaming_region(
                "netflix",
                "https://www.netflix.com/jp-en/title/81280792",
                ""
            )
            .as_deref(),
            Some("JP")
        );
        assert_eq!(
            extract_streaming_region(
                "youtube-premium",
                "https://www.youtube.com/premium",
                "{\"INNERTUBE_CONTEXT_GL\":\"US\"}"
            )
            .as_deref(),
            Some("US")
        );
        assert_eq!(
            extract_streaming_region("openai-region", "https://chatgpt.com/cdn-cgi/trace", "ip=1.1.1.1\nloc=SG\n")
                .as_deref(),
            Some("SG")
        );

        // Non-ASCII UTF-8 custom URLs and multi-byte/unquoted HTML markers must never panic or misparse
        let utf8_custom = targets_for_suite("custom", &["亚马逊店铺.com".to_owned()]);
        assert_eq!(utf8_custom.len(), 1);
        assert_eq!(utf8_custom[0].url, "https://亚马逊店铺.com");
        assert_eq!(
            extract_streaming_region(
                "youtube-premium",
                "https://www.youtube.com/premium",
                "{\"countryCode\":\"中国\",\"INNERTUBE_CONTEXT_GL\":\"null\",\"countryCode\":\"GB\"}"
            )
            .as_deref(),
            Some("GB")
        );
        assert_eq!(
            extract_streaming_region(
                "netflix",
                "https://www.netflix.com/title/81280792",
                "{\"requestCountry\":{\"id\":\"US\"}}"
            )
            .as_deref(),
            Some("US")
        );
        assert_eq!(
            extract_streaming_region("disney-plus", "https://www.disneyplus.com/ja", ""),
            None
        );
        assert_eq!(
            extract_streaming_region("disney-plus", "https://www.disneyplus.com/en-gb?foo=1", "")
                .as_deref(),
            Some("GB")
        );
    }
}
