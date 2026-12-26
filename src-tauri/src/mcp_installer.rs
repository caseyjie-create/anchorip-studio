use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpInstallResult {
    pub target: String,
    pub config_path: String,
    pub backup_path: Option<String>,
    pub message: String,
}

fn user_home_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        if let Ok(p) = std::env::var("USERPROFILE")
            && !p.trim().is_empty()
        {
            return Ok(PathBuf::from(p));
        }
    }
    if let Ok(p) = std::env::var("HOME")
        && !p.trim().is_empty()
    {
        return Ok(PathBuf::from(p));
    }
    bail!("无法定位当前用户主目录")
}

pub fn resolve_ide_mcp_config_path(target: &str) -> Result<PathBuf> {
    let home = user_home_dir()?;
    match target.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude-code" | "claude_code" => Ok(home.join(".claude.json")),
        "cursor" => Ok(home.join(".cursor").join("mcp.json")),
        other => bail!("不支持的一键写入目标 IDE：{other}（支持 claude / cursor）"),
    }
}

/// Safely upserts `mcpServers["anchorip-studio"]` into a target JSON file (Claude Code or Cursor).
///
/// SAFETY INVARIANTS:
/// 1. Always creates `<file>.anchorip.bak` before touching an existing file.
/// 2. Preserves every sibling key and existing MCP server untouched.
/// 3. Aborts cleanly WITHOUT modifying the file if the existing JSON cannot be parsed (e.g. JSONC comments).
pub fn upsert_mcp_server_in_file(
    config_path: &Path,
    target_label: &str,
    mcp_server_script: &str,
    local_api_port: u16,
    api_token: &str,
) -> Result<McpInstallResult> {
    let clean_script = mcp_server_script.trim();
    if clean_script.is_empty() {
        bail!("未检测到本机 MCP 服务脚本路径（anchorip-studio-mcp/bin/mcp-server.mjs）");
    }
    if api_token.trim().is_empty() {
        bail!("本地 API 配对令牌为空，无法写入 MCP 配置");
    }
    let effective_port = if local_api_port == 0 {
        18199
    } else {
        local_api_port
    };

    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("无法创建目录 {}", parent.display()))?;
    }

    let mut backup_path = None;
    let mut root: serde_json::Value = if config_path.exists() {
        let raw = fs::read_to_string(config_path)
            .with_context(|| format!("读取 {} 失败", config_path.display()))?;
        let trimmed = raw.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() {
            serde_json::json!({})
        } else {
            let parsed: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
                anyhow::anyhow!(
                    "现有配置文件 {} 包含注释或非法 JSON，为避免覆盖您原有配置已中止自动写入（{e}）。请改用「复制配置」手动粘贴。",
                    config_path.display()
                )
            })?;
            if !parsed.is_object() {
                bail!("现有配置文件 {} 顶层不是 JSON 对象，已中止写入", config_path.display());
            }
            let bak = PathBuf::from(format!("{}.anchorip.bak", config_path.display()));
            fs::copy(config_path, &bak)
                .with_context(|| format!("备份原配置至 {} 失败", bak.display()))?;
            backup_path = Some(bak.display().to_string());
            parsed
        }
    } else {
        serde_json::json!({})
    };

    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("JSON 顶层不是对象"))?;
    let servers_val = obj
        .entry("mcpServers")
        .or_insert_with(|| serde_json::json!({}));
    let servers_obj = servers_val.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!("现有配置文件中 mcpServers 字段不是 JSON 对象，已中止写入")
    })?;

    servers_obj.insert(
        "anchorip-studio".to_owned(),
        serde_json::json!({
            "command": "node",
            "args": [clean_script],
            "env": {
                "ANCHORIP_STUDIO_PORT": effective_port.to_string(),
                "ANCHORIP_STUDIO_TOKEN": api_token,
            }
        }),
    );

    let rendered = serde_json::to_string_pretty(&root)?;
    let tmp = PathBuf::from(format!("{}.anchorip.tmp", config_path.display()));
    fs::write(&tmp, rendered.as_bytes())
        .with_context(|| format!("写入临时配置 {} 失败", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, config_path) {
        fs::copy(&tmp, config_path)
            .with_context(|| format!("替换配置文件失败（{err}）"))?;
        let _ = fs::remove_file(&tmp);
    }

    Ok(McpInstallResult {
        target: target_label.to_owned(),
        config_path: config_path.display().to_string(),
        backup_path,
        message: format!(
            "已安全写入 {target_label} 的只读 MCP 配置（原有其他 MCP 服务已完整保留，重启 IDE 即生效）"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn mcp_installer_preserves_existing_servers_creates_backup_and_refuses_corrupt_json() {
        let dir = std::env::temp_dir().join(format!("anchorip_mcp_test_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("mcp.json");

        // 1. Existing config with sibling server & extra settings
        fs::write(
            &cfg_path,
            r#"{
              "theme": "dark",
              "mcpServers": {
                "existing-server": { "command": "npx", "args": ["-y", "foo"] }
              }
            }"#,
        )
        .unwrap();

        let res = upsert_mcp_server_in_file(
            &cfg_path,
            "Cursor",
            "D:\\AnchorIP Studio\\packages\\anchorip-studio-mcp\\bin\\mcp-server.mjs",
            18199,
            "ast_test_tok_123",
        )
        .unwrap();
        assert!(res.backup_path.is_some());
        assert!(Path::new(res.backup_path.as_deref().unwrap()).exists());

        let after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(after["theme"], "dark");
        assert_eq!(after["mcpServers"]["existing-server"]["command"], "npx");
        assert_eq!(after["mcpServers"]["anchorip-studio"]["command"], "node");
        assert_eq!(
            after["mcpServers"]["anchorip-studio"]["env"]["ANCHORIP_STUDIO_PORT"],
            "18199"
        );

        // 2. Corrupted / JSONC file MUST be refused without overwriting!
        let corrupt_path = dir.join("corrupt.json");
        let original_bad = "{ // user comment\n \"mcpServers\": {} }";
        fs::write(&corrupt_path, original_bad).unwrap();
        assert!(
            upsert_mcp_server_in_file(&corrupt_path, "Cursor", "/tmp/mcp.mjs", 18199, "ast_1")
                .is_err()
        );
        assert_eq!(fs::read_to_string(&corrupt_path).unwrap(), original_bad);

        let _ = fs::remove_dir_all(&dir);
    }
}
