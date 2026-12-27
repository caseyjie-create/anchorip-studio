use crate::batch_verify::ipv4_subnet_24;
use crate::model::{FixedLineConfig, ProbeReport};
use crate::storage::data_dir;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::time::Duration;

pub const DEFAULT_ADSPOWER_API_PORT: u16 = 50325;
pub const DEFAULT_BITBROWSER_API_PORT: u16 = 54345;
pub const DEFAULT_HUBSTUDIO_API_PORT: u16 = 6873;
pub const DEFAULT_MORELOGIN_API_PORT: u16 = 40000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntidetectStatus {
    pub adspower_online: bool,
    pub adspower_port: u16,
    pub bitbrowser_online: bool,
    pub bitbrowser_port: u16,
    #[serde(default)]
    pub hubstudio_online: bool,
    #[serde(default)]
    pub hubstudio_port: u16,
    #[serde(default)]
    pub morelogin_online: bool,
    #[serde(default)]
    pub morelogin_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntidetectAuditedProfile {
    pub vendor: String,
    pub profile_id: String,
    pub profile_name: String,
    pub proxy_type: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub bound_anchor_line_id: Option<String>,
    pub bound_anchor_line_name: Option<String>,
    pub effective_exit_ip: Option<String>,
    pub risk_flags: Vec<String>,
    pub raw_proxy_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntidetectAuditReport {
    pub vendor: String,
    pub total_profiles: usize,
    pub protected_count: usize,
    pub unprotected_count: usize,
    pub collision_count: usize,
    pub profiles: Vec<AntidetectAuditedProfile>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntidetectProfileBinding {
    pub profile_id: String,
    pub profile_name: String,
    pub line_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_proxy_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_proxy_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_proxy_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_raw_proxy_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntidetectUpdateResult {
    pub vendor: String,
    pub updated_count: usize,
    pub failed_count: usize,
    pub backup_path: Option<String>,
    pub details: Vec<String>,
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
    let (adspower_online, bitbrowser_online, hubstudio_online, morelogin_online) = tokio::join!(
        probe_local_port_http(ads_port, "/status"),
        probe_local_port_http(bit_port, "/"),
        probe_local_port_http(DEFAULT_HUBSTUDIO_API_PORT, "/"),
        probe_local_port_http(DEFAULT_MORELOGIN_API_PORT, "/"),
    );
    AntidetectStatus {
        adspower_online,
        adspower_port: ads_port,
        bitbrowser_online,
        bitbrowser_port: bit_port,
        hubstudio_online,
        hubstudio_port: DEFAULT_HUBSTUDIO_API_PORT,
        morelogin_online,
        morelogin_port: DEFAULT_MORELOGIN_API_PORT,
    }
}

/// Classifies raw pulled antidetect profiles against AnchorIP Studio's local fixed-IP pool,
/// flagging unprotected external proxies, paused lines, duplicate exit IPs, and `/24` collisions.
pub fn classify_audited_profiles(
    vendor: &str,
    raw_profiles: Vec<(String, String, String, String, u16)>,
    lines: &[FixedLineConfig],
    probes: &HashMap<String, ProbeReport>,
    paused_line_ids: &HashSet<String>,
) -> AntidetectAuditReport {
    let active_by_port: HashMap<u16, &FixedLineConfig> = lines
        .iter()
        .filter(|l| !l.standby && l.local_port > 0)
        .map(|l| (l.local_port, l))
        .collect();

    let mut profiles: Vec<AntidetectAuditedProfile> = Vec::with_capacity(raw_profiles.len());
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut subnet_counts: HashMap<String, usize> = HashMap::new();

    for (profile_id, profile_name, proxy_type, proxy_host, proxy_port) in raw_profiles {
        let host_clean = proxy_host.trim().to_ascii_lowercase();
        let is_loopback = host_clean == "127.0.0.1" || host_clean == "localhost";
        let bound_line = if is_loopback && proxy_port > 0 {
            active_by_port.get(&proxy_port).copied()
        } else {
            None
        };

        let effective_exit_ip = if let Some(line) = bound_line {
            probes
                .get(&line.id)
                .and_then(|p| p.exit_ip.as_deref())
                .or(line.locked_ip.as_deref())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        } else if !host_clean.is_empty()
            && !is_loopback
            && proxy_type != "noproxy"
            && host_clean.parse::<std::net::IpAddr>().is_ok()
        {
            Some(host_clean.clone())
        } else {
            None
        };

        if let Some(ip) = effective_exit_ip.as_deref() {
            *ip_counts.entry(ip.to_ascii_lowercase()).or_insert(0) += 1;
            if let Some(sub) = ipv4_subnet_24(ip) {
                *subnet_counts.entry(sub).or_insert(0) += 1;
            }
        }

        let raw_proxy_label = if host_clean.is_empty() || proxy_port == 0 {
            "无代理 / 直连".to_owned()
        } else {
            format!(
                "{}://{}:{}",
                if proxy_type.is_empty() { "proxy" } else { &proxy_type },
                proxy_host.trim(),
                proxy_port
            )
        };

        let mut risk_flags = Vec::new();
        if let Some(line) = bound_line {
            if !line.enabled || line.manual_paused || paused_line_ids.contains(&line.id) {
                risk_flags.push("line_paused".to_owned());
            }
        } else {
            risk_flags.push("direct_unprotected".to_owned());
        }

        profiles.push(AntidetectAuditedProfile {
            vendor: vendor.to_owned(),
            profile_id,
            profile_name,
            proxy_type,
            proxy_host,
            proxy_port,
            bound_anchor_line_id: bound_line.map(|l| l.id.clone()),
            bound_anchor_line_name: bound_line.map(|l| l.name.clone()),
            effective_exit_ip,
            risk_flags,
            raw_proxy_label,
        });
    }

    let mut collision_count = 0usize;
    for p in &mut profiles {
        let mut collided = false;
        if let Some(ip) = p.effective_exit_ip.as_deref() {
            let low = ip.to_ascii_lowercase();
            if ip_counts.get(&low).copied().unwrap_or(0) > 1 {
                p.risk_flags.push("duplicate_exit_ip".to_owned());
                collided = true;
            } else if let Some(sub) = ipv4_subnet_24(&low)
                && subnet_counts.get(&sub).copied().unwrap_or(0) > 1
            {
                p.risk_flags.push("shared_subnet_24".to_owned());
                collided = true;
            }
        }
        if collided {
            collision_count += 1;
        }
    }

    let total_profiles = profiles.len();
    let protected_count = profiles
        .iter()
        .filter(|p| p.bound_anchor_line_id.is_some())
        .count();
    let unprotected_count = total_profiles.saturating_sub(protected_count);

    AntidetectAuditReport {
        vendor: vendor.to_owned(),
        total_profiles,
        protected_count,
        unprotected_count,
        collision_count,
        profiles,
        warnings: Vec::new(),
    }
}

/// Strictly READ-ONLY paginated pull & risk audit of existing AdsPower / BitBrowser profiles.
pub async fn audit_antidetect_profiles(
    vendor: &str,
    api_port: Option<u16>,
    api_key: Option<&str>,
    lines: &[FixedLineConfig],
    probes: &HashMap<String, ProbeReport>,
    paused_line_ids: &HashSet<String>,
) -> Result<AntidetectAuditReport, String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;
    let vendor_clean = vendor.trim().to_ascii_lowercase();
    let clean_key = api_key.map(str::trim).filter(|s| !s.is_empty());
    let mut raw_profiles: Vec<(String, String, String, String, u16)> = Vec::new();
    let mut warnings = Vec::new();

    if vendor_clean == "adspower" {
        let port = api_port.filter(|&p| p > 0).unwrap_or(DEFAULT_ADSPOWER_API_PORT);
        for page in 1..=10 {
            let url = format!("http://127.0.0.1:{port}/api/v1/user/list?page={page}&page_size=50");
            let mut req = client.get(&url);
            if let Some(k) = clean_key {
                req = req
                    .header("Authorization", format!("Bearer {k}"))
                    .header("api-key", k);
            }
            let resp = req.send().await.map_err(|e| {
                format!("无法连接本机 AdsPower Local API (127.0.0.1:{port})：{e}")
            })?;
            let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
            if v.get("code").and_then(|c| c.as_i64()) != Some(0) {
                let msg = v
                    .get("msg")
                    .and_then(|m| m.as_str())
                    .unwrap_or("请确认 AdsPower 已登录并开启 Local API 权限");
                return Err(format!("AdsPower API 返回错误：{msg}"));
            }
            let list = v
                .pointer("/data/list")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default();
            let batch_len = list.len();
            for item in list {
                let pid = item
                    .get("user_id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_owned();
                if pid.is_empty() {
                    continue;
                }
                let pname = item
                    .get("name")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&pid)
                    .to_owned();
                let p_cfg = item.get("user_proxy_config");
                let ptype = p_cfg
                    .and_then(|c| c.get("proxy_type"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("noproxy")
                    .to_ascii_lowercase();
                let phost = p_cfg
                    .and_then(|c| c.get("proxy_host"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_owned();
                let pport = p_cfg
                    .and_then(|c| c.get("proxy_port"))
                    .and_then(|x| {
                        x.as_u64()
                            .or_else(|| x.as_str().and_then(|s| s.parse::<u64>().ok()))
                    })
                    .unwrap_or(0) as u16;
                raw_profiles.push((pid, pname, ptype, phost, pport));
            }
            if batch_len < 50 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1050)).await;
        }
    } else if vendor_clean == "bitbrowser" {
        let port = api_port
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_BITBROWSER_API_PORT);
        for page in 0..10 {
            let url = format!("http://127.0.0.1:{port}/browser/list");
            let mut req = client.post(&url).json(&serde_json::json!({
                "page": page,
                "pageSize": 50
            }));
            if let Some(k) = clean_key {
                req = req.header("x-api-key", k);
            }
            let resp = req.send().await.map_err(|e| {
                format!("无法连接本机比特浏览器 Local API (127.0.0.1:{port})：{e}")
            })?;
            let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
            if v.get("success").and_then(|c| c.as_bool()) != Some(true) {
                let msg = v
                    .get("msg")
                    .and_then(|m| m.as_str())
                    .unwrap_or("请确认比特浏览器已启动并开启本地 API");
                return Err(format!("比特浏览器 API 返回错误：{msg}"));
            }
            let list = v
                .pointer("/data/list")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default();
            let batch_len = list.len();
            for item in list {
                let pid = item
                    .get("id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_owned();
                if pid.is_empty() {
                    continue;
                }
                let pname = item
                    .get("name")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&pid)
                    .to_owned();
                let ptype = item
                    .get("proxyType")
                    .and_then(|x| x.as_str())
                    .unwrap_or("noproxy")
                    .to_ascii_lowercase();
                let phost = item
                    .get("host")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_owned();
                let pport = item
                    .get("port")
                    .and_then(|x| {
                        x.as_u64()
                            .or_else(|| x.as_str().and_then(|s| s.parse::<u64>().ok()))
                    })
                    .unwrap_or(0) as u16;
                raw_profiles.push((pid, pname, ptype, phost, pport));
            }
            if batch_len < 50 {
                break;
            }
        }
    } else if vendor_clean == "morelogin" {
        let port = api_port
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_MORELOGIN_API_PORT);
        let url = format!("http://127.0.0.1:{port}/api/env/page");
        let mut req = client.post(&url).json(&serde_json::json!({
            "pageNo": 1,
            "pageSize": 100
        }));
        if let Some(k) = clean_key {
            req = req.header("Authorization", format!("Bearer {k}"));
        }
        match req.send().await {
            Ok(resp) => {
                let v: serde_json::Value = resp.json().await.unwrap_or_default();
                let list = v
                    .pointer("/data/dataList")
                    .and_then(|x| x.as_array())
                    .cloned()
                    .unwrap_or_default();
                if list.is_empty() {
                    warnings.push("MoreLogin 本地 API 未返回环境列表（可能需要团队 API 签名）；您也可以直接使用下方 CSV/TXT 端口池导出模板安全导入。".to_owned());
                }
                for item in list {
                    let pid = item
                        .get("id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_owned();
                    if pid.is_empty() {
                        continue;
                    }
                    let pname = item
                        .get("envName")
                        .and_then(|x| x.as_str())
                        .unwrap_or(&pid)
                        .to_owned();
                    let phost = item
                        .pointer("/proxy/proxyIp")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_owned();
                    let pport = item
                        .pointer("/proxy/proxyPort")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0) as u16;
                    raw_profiles.push((pid, pname, "socks5".to_owned(), phost, pport));
                }
            }
            Err(e) => {
                return Err(format!(
                    "无法连接本机 MoreLogin Local API (127.0.0.1:{port})：{e}（可改用端口池模板导入）"
                ));
            }
        }
    } else if vendor_clean == "hubstudio" {
        return Err("HubStudio 本地接口需团队 AppID/GroupCode 鉴权，建议直接使用「端口池清单导出 → HubStudio 批量导入格式」零密码安全导入。".to_owned());
    } else {
        return Err(format!("暂不支持巡检指纹浏览器类型: {vendor}"));
    }

    let mut report =
        classify_audited_profiles(&vendor_clean, raw_profiles, lines, probes, paused_line_ids);
    report.warnings.extend(warnings);
    Ok(report)
}

fn save_pre_update_backup(
    vendor: &str,
    bindings: &[AntidetectProfileBinding],
) -> Option<String> {
    let dir = data_dir().ok()?.join("antidetect-backups");
    fs::create_dir_all(&dir).ok()?;
    let fname = format!("backup-{vendor}-{}.json", Utc::now().format("%Y%m%d-%H%M%S"));
    let path = dir.join(fname);
    let snapshot = serde_json::json!({
        "vendor": vendor,
        "createdAt": Utc::now().to_rfc3339(),
        "note": "Pre-update proxy binding snapshot (zero upstream credentials stored).",
        "bindings": bindings,
    });
    fs::write(&path, serde_json::to_string_pretty(&snapshot).ok()?).ok()?;
    Some(path.display().to_string())
}

/// Safely updates ONLY the proxy configuration of existing AdsPower / BitBrowser profiles
/// to point to AnchorIP Studio's Fail-Closed local fixed-IP ports (`127.0.0.1:<local_port>`).
/// Preserves existing browser fingerprints, cookies, and groups, and writes a pre-update backup snapshot first.
pub async fn update_antidetect_profiles_proxy(
    vendor: &str,
    api_port: Option<u16>,
    api_key: Option<&str>,
    bindings: &[AntidetectProfileBinding],
    lines: &[FixedLineConfig],
) -> Result<AntidetectUpdateResult, String> {
    if bindings.is_empty() {
        return Err("请至少勾选 1 个要更新代理的指纹环境".to_owned());
    }
    let vendor_clean = vendor.trim().to_ascii_lowercase();
    let clean_key = api_key.map(str::trim).filter(|s| !s.is_empty());
    let backup_path = save_pre_update_backup(&vendor_clean, bindings);

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;
    let line_map: HashMap<&str, &FixedLineConfig> = lines
        .iter()
        .filter(|l| !l.standby && l.local_port > 0)
        .map(|l| (l.id.as_str(), l))
        .collect();

    let mut updated_count = 0usize;
    let mut failed_count = 0usize;
    let mut details = Vec::new();

    for b in bindings {
        let Some(line) = line_map.get(b.line_id.as_str()) else {
            failed_count += 1;
            details.push(format!("✗ {}：目标专线不存在或处于热备状态", b.profile_name));
            continue;
        };

        if vendor_clean == "adspower" {
            let port = api_port.filter(|&p| p > 0).unwrap_or(DEFAULT_ADSPOWER_API_PORT);
            let url = format!("http://127.0.0.1:{port}/api/v1/user/update");
            let body = serde_json::json!({
                "user_id": b.profile_id,
                "user_proxy_config": {
                    "proxy_soft": "other",
                    "proxy_type": "socks5",
                    "proxy_host": "127.0.0.1",
                    "proxy_port": line.local_port.to_string(),
                    "proxy_user": "",
                    "proxy_password": "",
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
                        updated_count += 1;
                        details.push(format!(
                            "✓ {} → 已绑定至 AnchorIP :{} ({})",
                            b.profile_name, line.local_port, line.name
                        ));
                    } else {
                        failed_count += 1;
                        let msg = v.get("msg").and_then(|m| m.as_str()).unwrap_or("API 拒绝更新");
                        details.push(format!("✗ {}：{}", b.profile_name, msg));
                    }
                }
                Err(e) => {
                    failed_count += 1;
                    details.push(format!("✗ {}：连接失败 - {e}", b.profile_name));
                }
            }
            if bindings.len() > 1 {
                tokio::time::sleep(Duration::from_millis(1050)).await;
            }
        } else if vendor_clean == "bitbrowser" {
            let port = api_port
                .filter(|&p| p > 0)
                .unwrap_or(DEFAULT_BITBROWSER_API_PORT);
            // Dedicated proxy-only endpoint in BitBrowser so existing fingerprints/UA/cookies stay untouched!
            let url = format!("http://127.0.0.1:{port}/browser/proxy/update");
            let body = serde_json::json!({
                "ids": [b.profile_id],
                "proxyMethod": 2,
                "proxyType": "socks5",
                "host": "127.0.0.1",
                "port": line.local_port,
                "proxyUserName": "",
                "proxyPassword": "",
            });
            let mut req = client.post(&url).json(&body);
            if let Some(k) = clean_key {
                req = req.header("x-api-key", k);
            }
            match req.send().await {
                Ok(resp) => {
                    let v: serde_json::Value = resp.json().await.unwrap_or_default();
                    if v.get("success").and_then(|c| c.as_bool()) == Some(true) {
                        updated_count += 1;
                        details.push(format!(
                            "✓ {} → 已无损更新代理为 :{} ({})",
                            b.profile_name, line.local_port, line.name
                        ));
                    } else {
                        failed_count += 1;
                        let msg = v.get("msg").and_then(|m| m.as_str()).unwrap_or("API 拒绝更新");
                        details.push(format!("✗ {}：{}", b.profile_name, msg));
                    }
                }
                Err(e) => {
                    failed_count += 1;
                    details.push(format!("✗ {}：连接失败 - {e}", b.profile_name));
                }
            }
        } else {
            return Err(format!("原地更新代理目前支持 AdsPower 与比特浏览器（{vendor} 请使用模板导入）"));
        }
    }

    Ok(AntidetectUpdateResult {
        vendor: vendor_clean,
        updated_count,
        failed_count,
        backup_path,
        details,
    })
}

pub async fn push_lines_to_antidetect(
    vendor: &str,
    api_port: Option<u16>,
    api_key: Option<&str>,
    lines: &[FixedLineConfig],
    probes: &HashMap<String, ProbeReport>,
    local_api_port: u16,
) -> Result<AntidetectPushResult, String> {
    let active_lines: Vec<&FixedLineConfig> = lines
        .iter()
        .filter(|l| !l.standby && l.local_port > 0)
        .collect();
    if active_lines.is_empty() {
        return Err("请至少选择一条固定 IP 专线（热备池未分配本地端口的条目不可直接推送）".to_owned());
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
    let active_count = active_lines.len();

    for line in active_lines {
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
            if active_count > 1 {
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
    let active_lines: Vec<&FixedLineConfig> = lines
        .iter()
        .filter(|l| !l.standby && l.local_port > 0)
        .collect();
    match format {
        "adspower_csv" => {
            let mut rows = vec!["name,proxytype,proxy,remark,open_urls".to_owned()];
            for l in &active_lines {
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
            for l in &active_lines {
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
        "hubstudio" => active_lines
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
            for l in &active_lines {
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
        _ => active_lines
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
            ssh_jump: None,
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
            quota_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: Some("198.51.100.77".to_owned()),
            locked_country_code: Some("US".to_owned()),
            provider_name: Some("IPDeep".to_owned()),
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

        let ads_csv = render_port_pool_template("adspower_csv", std::slice::from_ref(&line), &HashMap::new(), 18199);
        assert!(ads_csv.starts_with("name,proxytype,proxy,remark,open_urls\n"));
        assert!(ads_csv.contains("\"TikTok, US #1\",socks5,127.0.0.1:18101"));
        assert!(ads_csv.contains("http://127.0.0.1:18199/verify?port=18101"));
        assert!(!ads_csv.contains("secret_vendor_user"));
        assert!(!ads_csv.contains("secret_vendor_pass"));
        assert!(!ads_csv.contains("198.51.100.77"));

        // Standby lines (:0) MUST never be exported into port-pool templates
        let mut standby_line = line.clone();
        standby_line.id = "l_standby".to_owned();
        standby_line.name = "Standby Pool".to_owned();
        standby_line.standby = true;
        standby_line.local_port = 0;
        let combined_csv = render_port_pool_template(
            "adspower_csv",
            &[line.clone(), standby_line],
            &HashMap::new(),
            18199,
        );
        assert!(!combined_csv.contains("Standby Pool"));
        assert!(!combined_csv.contains("127.0.0.1:0"));

        let bit_csv = render_port_pool_template("bitbrowser_csv", std::slice::from_ref(&line), &HashMap::new(), 18199);
        assert!(bit_csv.contains("127.0.0.1,18101"));
        assert!(!bit_csv.contains("secret_vendor_pass"));
    }

    #[test]
    fn audit_classifier_flags_unprotected_duplicate_ip_and_subnet_collisions() {
        let line1 = FixedLineConfig {
            id: "l1".to_owned(),
            name: "US Shop 1".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::UpstreamChain,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "198.51.100.10".to_owned(),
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
            locked_ip: Some("198.51.100.10".to_owned()),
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
        let mut line2 = line1.clone();
        line2.id = "l2".to_owned();
        line2.name = "US Shop 2".to_owned();
        line2.local_port = 18102;
        line2.locked_ip = Some("198.51.100.22".to_owned());

        let raw = vec![
            ("p1".to_owned(), "Shop A".to_owned(), "socks5".to_owned(), "127.0.0.1".to_owned(), 18101),
            ("p2".to_owned(), "Shop B".to_owned(), "socks5".to_owned(), "127.0.0.1".to_owned(), 18101),
            ("p3".to_owned(), "Shop C".to_owned(), "socks5".to_owned(), "127.0.0.1".to_owned(), 18102),
            ("p4".to_owned(), "Raw Legacy".to_owned(), "socks5".to_owned(), "203.0.113.5".to_owned(), 9000),
            ("p5".to_owned(), "Vendor Domain 1".to_owned(), "socks5".to_owned(), "gate.vendor.example".to_owned(), 10001),
            ("p6".to_owned(), "Vendor Domain 2".to_owned(), "socks5".to_owned(), "gate.vendor.example".to_owned(), 10002),
        ];

        let report = classify_audited_profiles(
            "adspower",
            raw,
            &[line1, line2],
            &HashMap::new(),
            &HashSet::new(),
        );
        assert_eq!(report.total_profiles, 6);
        assert_eq!(report.protected_count, 3);
        assert_eq!(report.unprotected_count, 3);
        assert!(report.profiles[0].risk_flags.contains(&"duplicate_exit_ip".to_owned()));
        assert!(report.profiles[1].risk_flags.contains(&"duplicate_exit_ip".to_owned()));
        assert!(report.profiles[2].risk_flags.contains(&"shared_subnet_24".to_owned()));
        assert!(report.profiles[3].risk_flags.contains(&"direct_unprotected".to_owned()));
        // Shared external gateway hostname on distinct ports must NOT false-positive as duplicate_exit_ip
        assert!(report.profiles[4].effective_exit_ip.is_none());
        assert!(!report.profiles[4].risk_flags.contains(&"duplicate_exit_ip".to_owned()));
        assert!(!report.profiles[5].risk_flags.contains(&"duplicate_exit_ip".to_owned()));

        // Pre-update binding serializes optional previous proxy metadata cleanly
        let binding = AntidetectProfileBinding {
            profile_id: "p5".to_owned(),
            profile_name: "Vendor Domain 1".to_owned(),
            line_id: "l1".to_owned(),
            prev_proxy_type: Some("socks5".to_owned()),
            prev_proxy_host: Some("gate.vendor.example".to_owned()),
            prev_proxy_port: Some(10001),
            prev_raw_proxy_label: Some("socks5://gate.vendor.example:10001".to_owned()),
        };
        let b_json = serde_json::to_value(&binding).unwrap();
        assert_eq!(b_json["prevProxyHost"], "gate.vendor.example");
        assert_eq!(b_json["prevProxyPort"], 10001);
    }
}
