use anyhow::Result;

const RUN_VALUE_NAME: &str = "AnchorIPStudio";

/// Builds the OS autostart command line for Windows HKCU\Run.
pub fn build_launch_command(exe_path: &str, start_minimized: bool) -> String {
    let trimmed = exe_path.trim().trim_matches('"');
    if start_minimized {
        format!("\"{trimmed}\" --minimized")
    } else {
        format!("\"{trimmed}\"")
    }
}

/// Builds the macOS LaunchAgent plist payload when Launch at Login is enabled.
#[allow(dead_code)]
pub fn build_macos_plist(exe_path: &str, start_minimized: bool) -> String {
    let extra = if start_minimized {
        "    <string>--minimized</string>\n"
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>cc.anchorip.studio</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe_path}</string>
{extra}  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
"#
    )
}

/// Applies or removes OS Launch-at-Login entry ONLY when explicitly toggled by the user.
pub fn apply_launch_at_login(enabled: bool, start_minimized: bool) -> Result<()> {
    #[cfg(windows)]
    {
        use anyhow::Context;
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_SET_VALUE,
            )
            .context("无法打开当前用户的开机启动项注册表键")?;

        if enabled {
            let exe = std::env::current_exe().context("无法获取当前程序路径")?;
            let cmd = build_launch_command(&exe.display().to_string(), start_minimized);
            key.set_value(RUN_VALUE_NAME, &cmd)
                .context("写入开机自启项失败")?;
        } else {
            let _ = key.delete_value(RUN_VALUE_NAME);
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        use anyhow::Context;
        use std::fs;
        use std::path::PathBuf;

        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .context("无法定位用户目录")?;
        let agents_dir = home.join("Library/LaunchAgents");
        let plist_path = agents_dir.join("cc.anchorip.studio.plist");
        if enabled {
            fs::create_dir_all(&agents_dir)?;
            let exe = std::env::current_exe().context("无法获取当前程序路径")?;
            let plist = build_macos_plist(&exe.display().to_string(), start_minimized);
            fs::write(&plist_path, plist)?;
        } else if plist_path.exists() {
            let _ = fs::remove_file(&plist_path);
        }
        return Ok(());
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = (enabled, start_minimized, RUN_VALUE_NAME);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_autostart_command_and_plist_cleanly() {
        assert_eq!(
            build_launch_command(r"C:\Program Files\AnchorIP Studio\anchorip-studio.exe", false),
            r#""C:\Program Files\AnchorIP Studio\anchorip-studio.exe""#
        );
        assert_eq!(
            build_launch_command(r"C:\Program Files\AnchorIP Studio\anchorip-studio.exe", true),
            r#""C:\Program Files\AnchorIP Studio\anchorip-studio.exe" --minimized"#
        );

        let plist = build_macos_plist("/Applications/AnchorIP Studio.app/Contents/MacOS/anchorip-studio", true);
        assert!(plist.contains("cc.anchorip.studio"));
        assert!(plist.contains("<string>--minimized</string>"));
    }
}
