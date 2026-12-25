use crate::model::{FixedLineConfig, ProbeReport};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

pub const DEFAULT_ADSPOWER_API_PORT: u16 = 50325;
pub const DEFAULT_BITBROWSER_API_PORT: u16 = 54345;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntidetectStatus {
    pub adspower_online: bool,
    pub adspower_port: u16,
    pub bitbrowser_online: bool,
    pub bitbrowser_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntidetectPushResult {
    pub vendor: String,
    pub created_count: usize,
    pub failed_count: usize,
    pub details: Vec<String>,
}

async fn probe_local_port_http(port: u16, path: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(650))
        .build()
    else {
        return false;
    };
    if let Ok(resp) = client
        .get(format!("http://127.0.0.1:{port}{path}"))
        .send()
        .await
    {
        return resp.status().as_u16() < 500;
    }
    tokio::time::timeout(
        Duration::from_millis(350),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}

pub async fn detect_antidetect_services(
    adspower_port: Option<u16>,
    bitbrowser_port: Option<u16>,
) -> AntidetectStatus {
    let ads_port = adspower_port.filter(|&p| p > 0).unwrap_or(DEFAULT_ADSPOWER_API_PORT);
    let bit_port = bitbrowser_port
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_BITBROWSER_API_PORT);
    let (adspower_online, bitbrowser_online) = tokio::join!(
        probe_local_port_http(ads_port, "/status"),
        probe_local_port_http(bit_port, "/"),
    );
    AntidetectStatus {
        adspower_online,
        adspower_port: ads_port,
        bitbrowser_online,
        bitbrowser_port: bit_port,
    }
}

pub async fn push_lines_to_antidetect(
    vendor: &str,
    api_port: Option<u16>,
    api_key: Option<&str>,
    lines: &[FixedLineConfig],
    probes: &HashMap<String, ProbeReport>,
    local_api_port: u16,
) -> Result<AntidetectPushResult, String> {
    if lines.is_empty() {
        return Err("请至少选择一条固定 IP 专线".to_owned());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;

    let vendor_clean = vendor.trim().to_ascii_lowercase();
    let clean_key = api_key.map(str::trim).filter(|s| !s.is_empty());
    let mut created_count = 0usize;
    let mut failed_count = 0usize;
    let mut details = Vec::new();
    let verify_base_port = if local_api_port == 0 { 18199 } else { local_api_port };

    for line in lines {
        let probe = probes.get(&line.id);
        let exit_tag = probe
            .and_then(|p| p.exit_ip.as_deref())
            .or(line.locked_ip.as_deref())
            .unwrap_or(&line.exit.host);
        let cc_tag = probe
            .and_then(|p| p.country_code.as_deref())
            .or(line.locked_country_code.as_deref())
            .unwrap_or("IP");
        let verify_url = format!(
            "http://127.0.0.1:{verify_base_port}/verify?port={}",
            line.local_port
        );
        let profile_name = format!("AnchorIP · {} [{}] :{}", line.name, cc_tag, line.local_port);

        if vendor_clean == "adspower" {
            let port = api_port
                .filter(|&p| p > 0)
                .unwrap_or(DEFAULT_ADSPOWER_API_PORT);
            let url = format!("http://127.0.0.1:{port}/api/v1/user/create");
            let body = serde_json::json!({
                "name": profile_name,
                "group_id": "0",
                "open_urls": [verify_url],
                "remark": format!("AnchorIP Fixed Exit {} ({})", exit_tag, cc_tag),
                "user_proxy_config": {
                    "proxy_soft": "other",
                    "proxy_type": "socks5",
                    "proxy_host": "127.0.0.1",
                    "proxy_port": line.local_port.to_string(),
                }
            });
            let mut req = client.post(&url).json(&body);
            if let Some(k) = clean_key {
                req = req
                    .header("Authorization", format!("Bearer {k}"))
                    .header("api-key", k);
            }
            match req.send().await {
                Ok(resp) => {
                    let v: serde_json::Value = resp.json().await.unwrap_or_default();
                    if v.get("code").and_then(|c| c.as_i64()) == Some(0) {
                        created_count += 1;
                        let uid = v
                            .pointer("/data/id")
                            .and_then(|x| x.as_str())
                            .unwrap_or("ok");
                        details.push(format!("✓ {} → AdsPower 环境 {}", line.name, uid));
                    } else {
                        failed_count += 1;
                        let msg = v
                            .get("msg")
                            .and_then(|m| m.as_str())
                            .unwrap_or("请确认 AdsPower 已登录并开启 Local API 权限");
                        details.push(format!("✗ {}：{}", line.name, msg));
                    }
                }
                Err(e) => {
                    failed_count += 1;
                    details.push(format!(
                        "✗ {}：无法连接本机 AdsPower Local API (127.0.0.1:{port}) - {e}",
                        line.name
                    ));
                }
            }
            // AdsPower Local API rate limit is 1 req/sec on free/base plans
            if lines.len() > 1 {
                tokio::time::sleep(Duration::from_millis(1050)).await;
            }
        } else if vendor_clean == "bitbrowser" {
            let port = api_port
                .filter(|&p| p > 0)
                .unwrap_or(DEFAULT_BITBROWSER_API_PORT);
            let url = format!("http://127.0.0.1:{port}/browser/update");
            let body = serde_json::json!({
                "name": profile_name,
                "remark": format!("AnchorIP Fixed Exit {} ({})", exit_tag, cc_tag),
                "proxyMethod": 2,
                "proxyType": "socks5",
                "host": "127.0.0.1",
                "port": line.local_port,
                "homepage": verify_url,
                "browserFingerPrint": {
                    "coreVersion": "124"
                }
            });
            let mut req = client.post(&url).json(&body);
            if let Some(k) = clean_key {
                req = req.header("x-api-key", k);
            }
            match req.send().await {
                Ok(resp) => {
                    let v: serde_json::Value = resp.json().await.unwrap_or_default();
                    if v.get("success").and_then(|c| c.as_bool()) == Some(true) {
                        created_count += 1;
                        details.push(format!("✓ {} → 比特浏览器环境创建成功", line.name));
                    } else {
                        failed_count += 1;
                        let msg = v
                            .get("msg")
                            .and_then(|m| m.as_str())
                            .unwrap_or("请确认比特浏览器已启动并开启本地 API");
                        details.push(format!("✗ {}：{}", line.name, msg));
                    }
                }
                Err(e) => {
                    failed_count += 1;
                    details.push(format!(
                        "✗ {}：无法连接比特浏览器 Local API (127.0.0.1:{port}) - {e}",
                        line.name
                    ));
                }
            }
        } else {
            return Err(format!("不支持的指纹浏览器类型: {vendor}"));
        }
    }

    Ok(AntidetectPushResult {
        vendor: vendor_clean,
        created_count,
        failed_count,
        details,
    })
}

fn csv_escape(field: &str) -> String {
    let clean = field.replace(['\r', '\n'], " ");
    if clean.contains(',') || clean.contains('"') {
        format!("\"{}\"", clean.replace('"', "\"\""))
    } else {
        clean
    }
}

/// Generates ready-to-import port-pool files/snippets for mainstream antidetect browsers.
/// NOTE: Only exports local `127.0.0.1:<local_port>` endpoints and public country/grade metadata —
/// NEVER leaks upstream residential proxy usernames or passwords.
pub fn render_port_pool_template(
    format: &str,
    lines: &[FixedLineConfig],
    probes: &HashMap<String, ProbeReport>,
    local_api_port: u16,
) -> String {
    let verify_port = if local_api_port == 0 { 18199 } else { local_api_port };
    match format {
        "adspower_csv" => {
            let mut rows = vec!["name,proxytype,proxy,remark,open_urls".to_owned()];
            for l in lines {
                let p = probes.get(&l.id);
                let cc = p
                    .and_then(|r| r.country_code.as_deref())
                    .or(l.locked_country_code.as_deref())
                    .unwrap_or("IP");
                let grade = p.map(|r| r.grade.as_str()).unwrap_or("-");
                let remark = format!("AnchorIP :{} ({} {})", l.local_port, cc, grade);
                let verify = format!("http://127.0.0.1:{verify_port}/verify?port={}", l.local_port);
                rows.push(format!(
                    "{},socks5,127.0.0.1:{},{},{}",
                    csv_escape(&l.name),
                    l.local_port,
                    csv_escape(&remark),
                    verify
                ));
            }
            rows.join("\n")
        }
        "bitbrowser_csv" => {
            let mut rows = vec!["名称,代理类型,代理主机,代理端口,备注,启动主页".to_owned()];
            for l in lines {
                let p = probes.get(&l.id);
                let cc = p
                    .and_then(|r| r.country_code.as_deref())
                    .or(l.locked_country_code.as_deref())
                    .unwrap_or("IP");
                let verify = format!("http://127.0.0.1:{verify_port}/verify?port={}", l.local_port);
                rows.push(format!(
                    "{},socks5,127.0.0.1,{},{},{}",
                    csv_escape(&l.name),
                    l.local_port,
                    csv_escape(&format!("AnchorIP {cc}")),
                    verify
                ));
            }
            rows.join("\n")
        }
        "hubstudio" => lines
            .iter()
            .map(|l| {
                let cc = probes
                    .get(&l.id)
                    .and_then(|r| r.country_code.as_deref())
                    .or(l.locked_country_code.as_deref())
                    .unwrap_or("IP");
                format!("socks5://127.0.0.1:{}#{} ({})", l.local_port, l.name, cc)
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "mapping_table" => {
            let mut rows = vec![
                "# 本地端口\t专线名称\t连接地址(HTTP/SOCKS5)\t实测出口国家\t纯净度\t防漂移保护".to_owned(),
            ];
            for l in lines {
                let p = probes.get(&l.id);
                let cc = p
                    .and_then(|r| r.country_code.as_deref())
                    .or(l.locked_country_code.as_deref())
                    .unwrap_or("-");
                let grade = p.map(|r| format!("{} ({})", r.grade, r.score)).unwrap_or_else(|| "-".to_owned());
                rows.push(format!(
                    ":{}\t{}\t127.0.0.1:{}\t{}\t{}\t{:?}",
                    l.local_port, l.name, l.local_port, cc, grade, l.protection_mode
                ));
            }
            rows.join("\n")
        }
        _ => lines
            .iter()
            .map(|l| format!("127.0.0.1:{}", l.local_port))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProtectionMode;
    use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};

    #[test]
    fn port_pool_templates_export_clean_loopback_ports_without_leaking_proxy_credentials() {
        let line = FixedLineConfig {
            id: "l1".to_owned(),
            name: "TikTok, US #1".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::UpstreamChain,
            jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.77".to_owned(),
                port: 12321,
                username: Some("secret_vendor_user".to_owned()),
                password: Some("secret_vendor_pass".to_owned()),
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
            manual_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: Some("198.51.100.77".to_owned()),
            locked_country_code: Some("US".to_owned()),
            provider_name: Some("IPDeep".to_owned()),
            expires_at: None,
            monthly_cost_usd: None,
            daily_traffic_limit_mb: None,
            pause_on_traffic_limit: true,
            note: String::new(),
        };

        let ads_csv = render_port_pool_template("adspower_csv", std::slice::from_ref(&line), &HashMap::new(), 18199);
        assert!(ads_csv.starts_with("name,proxytype,proxy,remark,open_urls\n"));
        assert!(ads_csv.contains("\"TikTok, US #1\",socks5,127.0.0.1:18101"));
        assert!(ads_csv.contains("http://127.0.0.1:18199/verify?port=18101"));
        assert!(!ads_csv.contains("secret_vendor_user"));
        assert!(!ads_csv.contains("secret_vendor_pass"));
        assert!(!ads_csv.contains("198.51.100.77"));

        let bit_csv = render_port_pool_template("bitbrowser_csv", std::slice::from_ref(&line), &HashMap::new(), 18199);
        assert!(bit_csv.contains("127.0.0.1,18101"));
        assert!(!bit_csv.contains("secret_vendor_pass"));
    }
}
