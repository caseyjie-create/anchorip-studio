use crate::model::FixedLineConfig;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::Path;

/// Writes a credential-free `.anchor-ip.yaml` plus PowerShell/Shell activation helpers
/// into a developer project folder so Claude Code / Codex / Git / Node automatically
/// inherit the project's locked fixed IP local port.
pub fn write_project_env_files(project_dir: &str, line: &FixedLineConfig) -> Result<String> {
    if line.standby || line.local_port == 0 {
        bail!("所选条目位于热备池（未分配本地端口），请先激活或选择正式固定专线");
    }
    let dir = Path::new(project_dir.trim());
    if !dir.is_dir() {
        bail!("项目目录不存在：{}", dir.display());
    }

    let yaml = format!(
        "# AnchorIP Studio project network environment (zero credentials stored)\n\
         line: \"{}\"\n\
         line_id: \"{}\"\n\
         local_port: {}\n\
         verify_exit: true\n\
         strict_mode: true\n",
        line.name.replace('"', ""),
        line.id,
        line.local_port
    );
    let yaml_path = dir.join(".anchor-ip.yaml");
    fs::write(&yaml_path, yaml).with_context(|| format!("写入 {} 失败", yaml_path.display()))?;

    let ps1 = format!(
        "# Run `. .\\anchor-env.ps1` to attach this terminal to AnchorIP Studio ({name} :{port})\n\
         $env:HTTP_PROXY = 'http://127.0.0.1:{port}'\n\
         $env:HTTPS_PROXY = 'http://127.0.0.1:{port}'\n\
         $env:ALL_PROXY = 'socks5h://127.0.0.1:{port}'\n\
         $env:NO_PROXY = '127.0.0.1,localhost'\n\
         $env:ANCHOR_IP_LINE = '{name}'\n\
         Write-Host '[AnchorIP Studio] 已挂载固定专线: {name} (127.0.0.1:{port})' -ForegroundColor Green\n",
        name = line.name.replace('\'', ""),
        port = line.local_port,
    );
    fs::write(dir.join("anchor-env.ps1"), ps1)?;

    let sh = format!(
        "# Run `source ./anchor-env.sh` to attach this shell to AnchorIP Studio ({name} :{port})\n\
         export HTTP_PROXY='http://127.0.0.1:{port}'\n\
         export HTTPS_PROXY='http://127.0.0.1:{port}'\n\
         export ALL_PROXY='socks5h://127.0.0.1:{port}'\n\
         export NO_PROXY='127.0.0.1,localhost'\n\
         export ANCHOR_IP_LINE='{name}'\n\
         echo '[AnchorIP Studio] Attached fixed line: {name} (127.0.0.1:{port})'\n",
        name = line.name.replace('\'', ""),
        port = line.local_port,
    );
    fs::write(dir.join("anchor-env.sh"), sh)?;

    Ok(yaml_path.display().to_string())
}
