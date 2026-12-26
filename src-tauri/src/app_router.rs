use crate::model::{AppRouteBinding, FixedLineConfig};
use crate::storage::data_dir;
use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRouterStatus {
    pub addon_installed: bool,
    pub addon_dir: String,
    pub config_path: String,
    pub active_rules: usize,
}

pub fn addon_dir() -> Result<PathBuf> {
    let dir = data_dir()?.join("addons").join("proxifyre");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Generates a clean ProxiFyre-compatible `app-config.json` that transparently routes bound
/// Windows desktop executables (and their child processes!) into AnchorIP Studio's local
/// SOCKS5 fixed-IP ports (`127.0.0.1:18101+`). Core installer stays 100% driver-free.
pub fn sync_app_router_config(
    bindings: &[AppRouteBinding],
    lines: &[FixedLineConfig],
) -> Result<AppRouterStatus> {
    let dir = addon_dir()?;
    let cfg_path = dir.join("app-config.json");

    let mut proxies_json = Vec::new();
    let mut active_rules = 0usize;

    for line in lines.iter().filter(|l| l.enabled && !l.standby && l.local_port > 0) {
        let apps: Vec<String> = bindings
            .iter()
            .filter(|b| b.enabled && b.line_id == line.id && !b.executable_name.trim().is_empty())
            .map(|b| b.executable_name.trim().to_owned())
            .collect();
        if apps.is_empty() {
            continue;
        }
        active_rules += apps.len();
        proxies_json.push(serde_json::json!({
            "appNames": apps,
            "socks5ProxyEndpoint": format!("127.0.0.1:{}", line.local_port),
            "supportedProtocols": ["TCP"],
            "includeChildren": bindings.iter().any(|b| b.enabled && b.line_id == line.id && b.include_children),
        }));
    }

    let doc = serde_json::json!({
        "logLevel": "Error",
        "proxies": proxies_json,
    });
    let rendered = serde_json::to_string_pretty(&doc)?;
    let unchanged = fs::read_to_string(&cfg_path)
        .ok()
        .is_some_and(|existing| existing == rendered);
    if !unchanged {
        fs::write(&cfg_path, rendered)
            .with_context(|| format!("写入 {} 失败", cfg_path.display()))?;
    }

    let addon_installed = dir.join("ProxiFyre.exe").is_file();
    Ok(AppRouterStatus {
        addon_installed,
        addon_dir: dir.display().to_string(),
        config_path: cfg_path.display().to_string(),
        active_rules,
    })
}
