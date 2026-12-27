use crate::model::{
    BrowserKind, FixedLineConfig, InstalledBrowser, ProbeReport, WorkspaceConfig, WorkspaceKind,
    WorkspaceRuntimeInfo,
};
use crate::storage::profiles_dir;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn discover_browsers() -> Vec<InstalledBrowser> {
    let mut found = Vec::new();

    #[cfg(windows)]
    {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
        let pf86 = std::env::var("ProgramFiles(x86)")
            .unwrap_or_else(|_| r"C:\Program Files (x86)".to_owned());
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();

        let specs: &[(BrowserKind, &str, Vec<PathBuf>)] = &[
            (
                BrowserKind::Chrome,
                "Google Chrome",
                vec![
                    Path::new(&pf).join(r"Google\Chrome\Application\chrome.exe"),
                    Path::new(&pf86).join(r"Google\Chrome\Application\chrome.exe"),
                    Path::new(&local).join(r"Google\Chrome\Application\chrome.exe"),
                ],
            ),
            (
                BrowserKind::Edge,
                "Microsoft Edge",
                vec![
                    Path::new(&pf86).join(r"Microsoft\Edge\Application\msedge.exe"),
                    Path::new(&pf).join(r"Microsoft\Edge\Application\msedge.exe"),
                ],
            ),
            (
                BrowserKind::Brave,
                "Brave Browser",
                vec![
                    Path::new(&pf).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
                    Path::new(&local).join(r"BraveSoftware\Brave-Browser\Application\brave.exe"),
                ],
            ),
            (
                BrowserKind::Firefox,
                "Mozilla Firefox",
                vec![
                    Path::new(&pf).join(r"Mozilla Firefox\firefox.exe"),
                    Path::new(&pf86).join(r"Mozilla Firefox\firefox.exe"),
                ],
            ),
            (
                BrowserKind::Camoufox,
                "Camoufox (开源反检测)",
                vec![
                    Path::new(&local).join(r"camoufox\camoufox\Cache\camoufox.exe"),
                    Path::new(&local).join(r"camoufox\camoufox.exe"),
                    Path::new(&std::env::var("USERPROFILE").unwrap_or_default())
                        .join(r".cache\camoufox\camoufox.exe"),
                ],
            ),
            (
                BrowserKind::CloakBrowser,
                "CloakBrowser (Stealth Chromium)",
                {
                    let mut v = vec![
                        Path::new(&local).join(r"CloakBrowser\chrome.exe"),
                        Path::new(&local).join(r"CloakBrowser\cloakbrowser.exe"),
                    ];
                    let cb_root = Path::new(&std::env::var("USERPROFILE").unwrap_or_default())
                        .join(".cloakbrowser");
                    v.push(cb_root.join("chrome.exe"));
                    v.push(cb_root.join(r"chromium\chrome.exe"));
                    if let Ok(rd) = fs::read_dir(&cb_root) {
                        for ent in rd.flatten() {
                            let sub = ent.path();
                            if sub.is_dir() {
                                v.push(sub.join("chrome.exe"));
                                v.push(sub.join(r"chrome-win64\chrome.exe"));
                                v.push(sub.join(r"chrome-win\chrome.exe"));
                            }
                        }
                    }
                    v
                },
            ),
        ];

        for (kind, name, candidates) in specs {
            if let Some(exe) = candidates.iter().find(|p| p.is_file()) {
                found.push(InstalledBrowser {
                    kind: *kind,
                    name: (*name).to_owned(),
                    executable: exe.display().to_string(),
                });
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let specs = [
            (
                BrowserKind::Chrome,
                "Google Chrome",
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            ),
            (
                BrowserKind::Edge,
                "Microsoft Edge",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            ),
            (
                BrowserKind::Brave,
                "Brave Browser",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            ),
            (
                BrowserKind::Firefox,
                "Mozilla Firefox",
                "/Applications/Firefox.app/Contents/MacOS/firefox",
            ),
            (
                BrowserKind::Camoufox,
                "Camoufox (开源反检测)",
                "/Applications/Camoufox.app/Contents/MacOS/camoufox",
            ),
            (
                BrowserKind::CloakBrowser,
                "CloakBrowser (开源隐身 Chromium)",
                "/Applications/CloakBrowser.app/Contents/MacOS/CloakBrowser",
            ),
        ];
        for (kind, name, path) in specs {
            if Path::new(path).is_file() {
                found.push(InstalledBrowser {
                    kind,
                    name: name.to_owned(),
                    executable: path.to_owned(),
                });
            }
        }
    }

    found
}

/// Maps ISO-3166 alpha-2 country codes from exit probes to standard browser Accept-Language / `--lang` tags.
pub fn country_code_to_locale(country_code: Option<&str>) -> Option<&'static str> {
    let code = country_code?.trim();
    if code.is_empty() {
        return None;
    }
    match code.to_ascii_uppercase().as_str() {
        "US" => Some("en-US"),
        "GB" | "UK" => Some("en-GB"),
        "CA" => Some("en-CA"),
        "AU" => Some("en-AU"),
        "NZ" => Some("en-NZ"),
        "SG" => Some("en-SG"),
        "JP" => Some("ja-JP"),
        "KR" => Some("ko-KR"),
        "DE" => Some("de-DE"),
        "FR" => Some("fr-FR"),
        "NL" => Some("nl-NL"),
        "ES" => Some("es-ES"),
        "IT" => Some("it-IT"),
        "PT" => Some("pt-PT"),
        "BR" => Some("pt-BR"),
        "MX" => Some("es-MX"),
        "HK" => Some("zh-HK"),
        "TW" => Some("zh-TW"),
        "MY" => Some("en-MY"),
        "TH" => Some("th-TH"),
        "VN" => Some("vi-VN"),
        "PH" => Some("en-PH"),
        "ID" => Some("id-ID"),
        "IN" => Some("en-IN"),
        _ => Some("en-US"),
    }
}

/// Resolves target timezone & browser language aligned with the fixed exit IP.
pub fn resolve_exit_locale_and_tz(
    ws: &WorkspaceConfig,
    line: Option<&FixedLineConfig>,
    probe: Option<&ProbeReport>,
) -> (Option<String>, Option<String>) {
    if !ws.align_timezone_lang {
        return (None, None);
    }
    let tz = probe.and_then(|p| p.timezone.clone()).filter(|s| !s.trim().is_empty());
    let cc = probe
        .and_then(|p| p.country_code.as_deref())
        .or_else(|| line.and_then(|l| l.locked_country_code.as_deref()));
    let lang = country_code_to_locale(cc).map(str::to_owned);
    (tz, lang)
}

/// Allocates a collision-free loopback CDP port in `19222..=19299` across saved workspaces,
/// in-flight Agent leases, and currently bound local sockets so multiple AI Agents never collide.
pub fn allocate_free_cdp_port(existing: &[WorkspaceConfig], exclude_ws_id: Option<&str>) -> u16 {
    allocate_free_cdp_port_excluding(existing, exclude_ws_id, &[])
}

pub fn allocate_free_cdp_port_excluding(
    existing: &[WorkspaceConfig],
    exclude_ws_id: Option<&str>,
    extra_used: &[u16],
) -> u16 {
    let mut used: std::collections::HashSet<u16> = existing
        .iter()
        .filter(|w| exclude_ws_id.is_none_or(|id| w.id != id))
        .filter_map(|w| w.cdp_port)
        .collect();
    for &p in extra_used {
        if p > 0 {
            used.insert(p);
        }
    }
    for port in 19222..=19299 {
        if used.contains(&port) {
            continue;
        }
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    19222
}

pub fn ephemeral_profiles_root() -> Result<PathBuf> {
    let dir = crate::storage::data_dir()?.join("ephemeral-profiles");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Cleans up leftover burn-after-use sandbox directories from previous crashes/power-offs on cold boot.
pub fn cleanup_stale_ephemeral_profiles() -> usize {
    let Ok(root) = ephemeral_profiles_root() else {
        return 0;
    };
    let Ok(rd) = fs::read_dir(&root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() && !crate::snapshots::has_browser_profile_lock(&p) && fs::remove_dir_all(&p).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Builds isolated Chromium CLI flags with DNS leak prevention, optional QUIC/WebRTC UDP leak block,
/// and exit-aligned locale (`--lang`) + `TZ` env var.
/// SECURITY INVARIANT: NEVER passes `--remote-allow-origins=*` when CDP is enabled.
pub fn build_chromium_args(
    profile_dir: &Path,
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    probe: Option<&ProbeReport>,
) -> (Vec<String>, Option<String>) {
    build_chromium_args_with_overrides(profile_dir, ws, line, probe, None, None)
}

pub fn build_chromium_args_with_overrides(
    profile_dir: &Path,
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    probe: Option<&ProbeReport>,
    proxy_port_override: Option<u16>,
    cdp_port_override: Option<u16>,
) -> (Vec<String>, Option<String>) {
    let eff_proxy_port = proxy_port_override.unwrap_or(line.local_port);
    let proxy_http = format!("http://127.0.0.1:{eff_proxy_port}");
    let mut args = vec![
        format!("--user-data-dir={}", profile_dir.display()),
        format!("--proxy-server={proxy_http}"),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_owned(),
        "--disable-features=AsyncDns,DnsOverHttps".to_owned(),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
    ];
    if ws.disable_quic {
        args.push("--disable-quic".to_owned());
    }

    if ws.block_webrtc_leak {
        args.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_owned());
        args.push("--enforce-webrtc-ip-permission-check".to_owned());
    }

    let (tz, lang) = resolve_exit_locale_and_tz(ws, Some(line), probe);
    if let Some(locale) = lang {
        args.push(format!("--lang={locale}"));
    }

    // Optional loopback-only Chrome DevTools Protocol port for Playwright / Browser-Use / Claude Code / OpenClaw
    let effective_cdp = cdp_port_override.or_else(|| {
        if ws.cdp_enabled {
            Some(ws.cdp_port.filter(|&p| p >= 1024).unwrap_or(19222))
        } else {
            None
        }
    });
    if let Some(port) = effective_cdp {
        args.push(format!("--remote-debugging-port={port}"));
        args.push("--remote-debugging-address=127.0.0.1".to_owned());
    }

    for url in &ws.startup_urls {
        let u = url.trim();
        if !u.is_empty() {
            args.push(u.to_owned());
        }
    }

    (args, tz)
}

/// Builds Firefox isolated profile `user.js` enforcing remote SOCKS5 DNS, optional WebRTC lockdown,
/// and exit-aligned Accept-Language header.
pub fn build_firefox_user_js(
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    probe: Option<&ProbeReport>,
) -> String {
    let mut lines = vec![
        "user_pref(\"network.proxy.type\", 1);".to_owned(),
        "user_pref(\"network.proxy.socks\", \"127.0.0.1\");".to_owned(),
        format!("user_pref(\"network.proxy.socks_port\", {});", line.local_port),
        "user_pref(\"network.proxy.socks_version\", 5);".to_owned(),
        "user_pref(\"network.proxy.socks_remote_dns\", true);".to_owned(),
        "user_pref(\"network.trr.mode\", 5);".to_owned(),
    ];
    if ws.disable_quic {
        lines.push("user_pref(\"network.http.http3.enabled\", false);".to_owned());
    }
    if ws.block_webrtc_leak {
        lines.push("user_pref(\"media.peerconnection.enabled\", false);".to_owned());
        lines.push("user_pref(\"media.peerconnection.ice.proxy_only_if_behind_proxy\", true);".to_owned());
    }
    let (_, lang) = resolve_exit_locale_and_tz(ws, Some(line), probe);
    if let Some(locale) = lang {
        let base = locale.split('-').next().unwrap_or("en");
        lines.push(format!(
            "user_pref(\"intl.accept_languages\", \"{locale}, {base}\");"
        ));
    }
    lines.join("\n") + "\n"
}

fn detect_default_app_command(preset_id: Option<&str>) -> Option<String> {
    if preset_id != Some("cursor") {
        return None;
    }
    #[cfg(windows)]
    {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
        let candidates = [
            Path::new(&local).join(r"Programs\cursor\Cursor.exe"),
            Path::new(&pf).join(r"cursor\Cursor.exe"),
        ];
        candidates
            .into_iter()
            .find(|p| p.is_file())
            .map(|p| p.display().to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let p = Path::new("/Applications/Cursor.app/Contents/MacOS/Cursor");
        if p.is_file() {
            return Some(p.display().to_string());
        }
        None
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        None
    }
}

pub fn workspace_profile_dir(workspace_id: &str) -> Result<PathBuf> {
    safe_workspace_profile_dir(workspace_id)
}

fn safe_workspace_profile_dir(workspace_id: &str) -> Result<PathBuf> {
    let trimmed = workspace_id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        bail!("非法工作空间标识");
    }
    Ok(profiles_dir()?.join(trimmed))
}

pub fn launch_workspace(
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    probe: Option<&ProbeReport>,
) -> Result<(Option<u32>, String)> {
    launch_workspace_with_overrides(ws, line, probe, None, None)
}

pub fn launch_workspace_with_overrides(
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    probe: Option<&ProbeReport>,
    proxy_port_override: Option<u16>,
    cdp_port_override: Option<u16>,
) -> Result<(Option<u32>, String)> {
    let eff_port = proxy_port_override.unwrap_or(line.local_port);
    let proxy_http = format!("http://127.0.0.1:{eff_port}");
    let proxy_socks = format!("socks5h://127.0.0.1:{eff_port}");

    match ws.kind {
        WorkspaceKind::Browser => {
            let preferred = ws.browser.unwrap_or(BrowserKind::Chrome);
            let (browser_kind, browser_name, browser_exe) = if preferred == BrowserKind::Custom {
                let raw_path = ws
                    .custom_browser_path
                    .as_deref()
                    .map(|s| s.trim().trim_matches('"'))
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("请在工作空间配置中填写自定义浏览器可执行文件路径"))?;
                if !Path::new(raw_path).is_file() {
                    bail!("找不到自定义浏览器文件: {raw_path}");
                }
                let low = raw_path.to_ascii_lowercase();
                let kind = if low.contains("camoufox") {
                    BrowserKind::Camoufox
                } else if low.contains("firefox") {
                    BrowserKind::Firefox
                } else {
                    BrowserKind::Custom
                };
                (kind, "自定义浏览器".to_owned(), raw_path.to_owned())
            } else {
                let browsers = discover_browsers();
                let found = browsers
                    .iter()
                    .find(|b| b.kind == preferred)
                    .or_else(|| {
                        if matches!(preferred, BrowserKind::Camoufox | BrowserKind::CloakBrowser) {
                            None
                        } else {
                            browsers.first()
                        }
                    })
                    .ok_or_else(|| {
                        if preferred == BrowserKind::Camoufox {
                            anyhow::anyhow!(
                                "未自动检测到本机 Camoufox 内核，请先安装 Camoufox 或改选「自定义浏览器路径」手动指定 camoufox.exe"
                            )
                        } else if preferred == BrowserKind::CloakBrowser {
                            anyhow::anyhow!(
                                "未自动检测到本机 CloakBrowser 隐身 Chromium 内核，请先从 github.com/CloakHQ/CloakBrowser 安装或改选「自定义浏览器路径」"
                            )
                        } else {
                            anyhow::anyhow!("未在本机找到 Chrome / Edge / Brave 浏览器")
                        }
                    })?;
                (found.kind, found.name.clone(), found.executable.clone())
            };

            let profile_dir = safe_workspace_profile_dir(&ws.id)?;
            fs::create_dir_all(&profile_dir)?;

            let mut cmd = Command::new(&browser_exe);
            let mut tz_note = String::new();
            let is_gecko = matches!(browser_kind, BrowserKind::Firefox | BrowserKind::Camoufox);
            if is_gecko {
                let mut eff_line = line.clone();
                eff_line.local_port = eff_port;
                let user_js = build_firefox_user_js(ws, &eff_line, probe);
                fs::write(profile_dir.join("user.js"), user_js)?;
                cmd.arg("-no-remote").arg("-profile").arg(&profile_dir);
                let (tz, _) = resolve_exit_locale_and_tz(ws, Some(line), probe);
                if let Some(tz_val) = tz {
                    cmd.env("TZ", &tz_val);
                    tz_note = format!("，时区 {tz_val}");
                }
                for url in &ws.startup_urls {
                    let u = url.trim();
                    if !u.is_empty() {
                        cmd.arg(u);
                    }
                }
            } else {
                let (args, tz) = build_chromium_args_with_overrides(
                    &profile_dir,
                    ws,
                    line,
                    probe,
                    proxy_port_override,
                    cdp_port_override,
                );
                cmd.args(args);
                if let Some(tz_val) = tz {
                    cmd.env("TZ", &tz_val);
                    tz_note = format!("，时区 {tz_val}");
                }
            }
            let profile_lock_hint =
                !is_gecko && crate::snapshots::has_browser_profile_lock(&profile_dir);
            let child = cmd
                .spawn()
                .with_context(|| format!("启动浏览器失败: {}", browser_exe))?;
            let spawned_pid = Some(child.id());

            let webrtc_note = if ws.block_webrtc_leak {
                "、已阻断 WebRTC/QUIC/DoH 泄漏"
            } else {
                "、已禁用 QUIC/DoH 绕过"
            };
            let eff_cdp = cdp_port_override.or_else(|| {
                if !is_gecko && ws.cdp_enabled {
                    Some(ws.cdp_port.filter(|&p| p >= 1024).unwrap_or(19222))
                } else {
                    None
                }
            });
            let cdp_note = if let Some(p) = eff_cdp {
                format!("、CDP :{p}")
            } else {
                String::new()
            };
            let reuse_warn = if profile_lock_hint {
                "；检测到该隔离目录可能已有旧窗口在运行，请确认新窗口在监控页产生 :1810x 流量"
            } else {
                ""
            };
            Ok((
                spawned_pid,
                format!(
                    "已启动独立 {} 工作空间（PID {}，固定端口 :{}，已隔离 Cookie/DNS{}{}{}{}）",
                    browser_name,
                    child.id(),
                    eff_port,
                    webrtc_note,
                    tz_note,
                    cdp_note,
                    reuse_warn
                ),
            ))
        }
        WorkspaceKind::Terminal => {
            let cwd = ws
                .project_dir
                .as_deref()
                .map(|s| s.trim().trim_matches('"').trim_matches('\''))
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            if let Some(dir) = &cwd
                && !dir.is_dir()
            {
                bail!("项目目录不存在: {}", dir.display());
            }

            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;

                // Spawn powershell.exe directly in a dedicated console window without cmd.exe `/C start`,
                // eliminating cmd.exe quote stripping, `|` pipe parsing crashes, and shell injection.
                let mut cmd = Command::new("powershell.exe");
                cmd.creation_flags(CREATE_NEW_CONSOLE);
                cmd.args([
                    "-NoLogo",
                    "-NoExit",
                    "-Command",
                    "Write-Host \"[AnchorIP Studio] 专线: $env:ANCHOR_IP_LINE | 端口: 127.0.0.1:$env:ANCHOR_IP_PORT\" -ForegroundColor Green",
                ]);
                if let Some(dir) = &cwd {
                    cmd.current_dir(dir);
                }
                cmd.env("HTTP_PROXY", &proxy_http)
                    .env("HTTPS_PROXY", &proxy_http)
                    .env("ALL_PROXY", &proxy_socks)
                    .env("http_proxy", &proxy_http)
                    .env("https_proxy", &proxy_http)
                    .env("all_proxy", &proxy_socks)
                    .env("NO_PROXY", "127.0.0.1,localhost")
                    .env("ANCHOR_IP_LINE", &line.name)
                    .env("ANCHOR_IP_PORT", line.local_port.to_string());
                let child = cmd.spawn().context("启动独立终端失败")?;
                Ok((
                    Some(child.id()),
                    format!(
                        "已打开专属固定 IP 终端（PID {}，已自动注入 HTTP_PROXY / ALL_PROXY -> :{}）",
                        child.id(),
                        line.local_port
                    ),
                ))
            }

            #[cfg(not(windows))]
            {
                let sh_esc = |s: &str| s.replace('\'', "'\\''");
                let cd_line = cwd
                    .as_ref()
                    .map(|d| format!("cd '{}'\n", sh_esc(&d.display().to_string())))
                    .unwrap_or_default();
                let script = format!(
                    "export HTTP_PROXY='{p_http}' HTTPS_PROXY='{p_http}' ALL_PROXY='{p_socks}' \
                     http_proxy='{p_http}' https_proxy='{p_http}' all_proxy='{p_socks}' \
                     NO_PROXY='127.0.0.1,localhost' no_proxy='127.0.0.1,localhost' \
                     ANCHOR_IP_LINE='{name}' ANCHOR_IP_PORT='{port}'\n\
                     {cd_line}\
                     printf '[AnchorIP Studio] 专线: %s (:%s)\\n' '{name}' '{port}'\n\
                     exec \"$SHELL\"\n",
                    p_http = sh_esc(&proxy_http),
                    p_socks = sh_esc(&proxy_socks),
                    name = sh_esc(&line.name),
                    port = line.local_port,
                    cd_line = cd_line,
                );
                let path = profiles_dir()?.join(format!("{}.command", ws.id));
                fs::write(&path, script)?;
                let _ = Command::new("chmod").arg("+x").arg(&path).status();
                let child = Command::new("open").arg(&path).spawn()?;
                Ok((Some(child.id()), format!("已打开专属终端（:{}）", line.local_port)))
            }
        }
        WorkspaceKind::App => {
            let detected = detect_default_app_command(ws.preset_id.as_deref());
            let exe = ws
                .app_command
                .as_deref()
                .map(|s| s.trim().trim_matches('"').trim_matches('\''))
                .filter(|s| !s.is_empty())
                .or(detected.as_deref())
                .ok_or_else(|| {
                    anyhow::anyhow!("未填写应用可执行路径或命令，请先点击该工作空间的「编辑」填写路径")
                })?;

            let mut cmd = Command::new(exe);
            if let Some(dir) = ws
                .project_dir
                .as_deref()
                .map(|s| s.trim().trim_matches('"').trim_matches('\''))
                .filter(|s| !s.is_empty())
            {
                if !Path::new(dir).is_dir() {
                    bail!("项目目录不存在: {dir}");
                }
                cmd.current_dir(dir);
            }
            cmd.env("HTTP_PROXY", &proxy_http)
                .env("HTTPS_PROXY", &proxy_http)
                .env("ALL_PROXY", &proxy_socks)
                .env("NO_PROXY", "127.0.0.1,localhost")
                .arg(format!("--proxy-server={proxy_http}"));
            let child = cmd
                .spawn()
                .with_context(|| format!("启动应用失败: {exe}"))?;
            Ok((
                Some(child.id()),
                format!(
                    "已通过固定专线 :{} 启动应用（PID {}，所有子进程将自动继承代理环境变量）",
                    line.local_port,
                    child.id()
                ),
            ))
        }
    }
}

/// Computes browser profile footprint (`exists, size_bytes, dir_string`) for background caching.
pub fn compute_profile_footprint(workspace_id: &str) -> (bool, u64, Option<String>) {
    let Ok(dir) = safe_workspace_profile_dir(workspace_id) else {
        return (false, 0, None);
    };
    let exists = dir.is_dir();
    let size = if exists {
        dir_size_bounded(&dir, 12_000)
    } else {
        0
    };
    (exists, size, Some(dir.display().to_string()))
}

/// Builds `WorkspaceRuntimeInfo` using pre-cached disk footprint to avoid main-thread disk scans.
pub fn build_workspace_runtime_info(
    ws: &WorkspaceConfig,
    line: Option<&FixedLineConfig>,
    probe: Option<&ProbeReport>,
    footprint: Option<(bool, u64, Option<String>)>,
) -> WorkspaceRuntimeInfo {
    let (effective_timezone, effective_lang) = resolve_exit_locale_and_tz(ws, line, probe);
    if ws.kind != WorkspaceKind::Browser {
        return WorkspaceRuntimeInfo {
            workspace_id: ws.id.clone(),
            profile_exists: false,
            profile_size_bytes: 0,
            profile_dir: None,
            effective_timezone,
            effective_lang,
            active_pid: None,
            gateway_hits: 0,
            bypass_leaks: 0,
            receipt_state: "not_running".to_owned(),
        };
    }
    let (profile_exists, profile_size_bytes, profile_dir) =
        footprint.unwrap_or_else(|| compute_profile_footprint(&ws.id));
    WorkspaceRuntimeInfo {
        workspace_id: ws.id.clone(),
        profile_exists,
        profile_size_bytes,
        profile_dir,
        effective_timezone,
        effective_lang,
        active_pid: None,
        gateway_hits: 0,
        bypass_leaks: 0,
        receipt_state: "not_running".to_owned(),
    }
}

/// Inspects a workspace's profile disk footprint and effective anti-leak alignment parameters.
#[allow(dead_code)]
pub fn inspect_workspace_runtime(
    ws: &WorkspaceConfig,
    line: Option<&FixedLineConfig>,
    probe: Option<&ProbeReport>,
) -> WorkspaceRuntimeInfo {
    build_workspace_runtime_info(ws, line, probe, None)
}

fn dir_size_bounded(root: &Path, max_entries: usize) -> u64 {
    let mut stack = vec![root.to_path_buf()];
    let mut total = 0u64;
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > max_entries {
                return total;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    total
}

/// Clears ONLY disposable browser caches inside a workspace profile while strictly preserving
/// Cookies, Login Data, Local Storage, IndexedDB, and Extensions.
pub fn clear_workspace_cache_in_dir(profile_dir: &Path) -> Result<u64> {
    if !profile_dir.is_dir() {
        return Ok(0);
    }
    let cache_rel_paths = [
        "Default/Cache",
        "Default/Code Cache",
        "Default/GPUCache",
        "Default/Service Worker/CacheStorage",
        "GrShaderCache",
        "ShaderCache",
        "GraphiteDawnCache",
        "cache2",
    ];
    let mut freed = 0u64;
    for rel in cache_rel_paths {
        let target = profile_dir.join(rel);
        if target.is_dir() {
            freed = freed.saturating_add(dir_size_bounded(&target, 20_000));
            let _ = fs::remove_dir_all(&target);
        }
    }
    Ok(freed)
}

pub fn clear_workspace_cache(workspace_id: &str) -> Result<u64> {
    let dir = safe_workspace_profile_dir(workspace_id)?;
    clear_workspace_cache_in_dir(&dir)
}

pub fn open_workspace_profile_dir(workspace_id: &str) -> Result<String> {
    let dir = safe_workspace_profile_dir(workspace_id)?;
    fs::create_dir_all(&dir)?;

    #[cfg(windows)]
    {
        Command::new("explorer.exe")
            .arg(&dir)
            .spawn()
            .context("打开资源管理器失败")?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(&dir).spawn().context("打开 Finder 失败")?;
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(&dir).spawn()?;
    }

    Ok(dir.display().to_string())
}

/// Launches a burn-after-use ephemeral isolated browser bound to `line.local_port` inside
/// `%APPDATA%\AnchorIPStudio\ephemeral-profiles\<uuid>\`. Automatically deletes the entire
/// temporary directory as soon as the browser exits.
pub fn launch_ephemeral_sandbox(
    line: &FixedLineConfig,
    probe: Option<&ProbeReport>,
    preferred_browser: Option<BrowserKind>,
    startup_url: Option<&str>,
    local_api_port: u16,
) -> Result<(u32, String, String)> {
    let browsers = discover_browsers();
    let pref = preferred_browser.unwrap_or(BrowserKind::Chrome);
    let found = browsers
        .iter()
        .find(|b| b.kind == pref)
        .or_else(|| {
            if matches!(pref, BrowserKind::Camoufox | BrowserKind::CloakBrowser) {
                None
            } else {
                browsers.first()
            }
        })
        .ok_or_else(|| {
            if matches!(pref, BrowserKind::Camoufox | BrowserKind::CloakBrowser) {
                anyhow::anyhow!("未在本机检测到所请求的隐身内核 ({pref:?})，为防指纹暴露已拒绝降级启动普通浏览器")
            } else {
                anyhow::anyhow!("未在本机找到可用浏览器（Chrome / Edge / Brave / Firefox）")
            }
        })?;

    let sandbox_id = format!("tmp_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let profile_dir = ephemeral_profiles_root()?.join(&sandbox_id);
    fs::create_dir_all(&profile_dir)?;

    let api_port = if local_api_port == 0 { 18199 } else { local_api_port };
    let temp_ws = WorkspaceConfig {
        id: sandbox_id.clone(),
        name: format!("临时沙盒 ({})", line.name),
        kind: WorkspaceKind::Browser,
        line_id: line.id.clone(),
        preset_id: None,
        category: Some("ephemeral".to_owned()),
        browser: Some(found.kind),
        startup_urls: startup_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| vec![s.to_owned()])
            .unwrap_or_else(|| vec![format!("http://127.0.0.1:{api_port}/verify?port={}", line.local_port)]),
        project_dir: None,
        app_command: None,
        preflight_check: false,
        block_webrtc_leak: true,
        disable_quic: true,
        align_timezone_lang: true,
        cdp_enabled: false,
        cdp_port: None,
        custom_browser_path: None,
        created_at: chrono::Utc::now(),
    };

    let mut cmd = Command::new(&found.executable);
    let is_gecko = matches!(found.kind, BrowserKind::Firefox | BrowserKind::Camoufox);
    if is_gecko {
        let user_js = build_firefox_user_js(&temp_ws, line, probe);
        fs::write(profile_dir.join("user.js"), user_js)?;
        cmd.arg("-no-remote").arg("-profile").arg(&profile_dir);
        let (tz, _) = resolve_exit_locale_and_tz(&temp_ws, Some(line), probe);
        if let Some(tz_val) = tz {
            cmd.env("TZ", tz_val);
        }
        for u in &temp_ws.startup_urls {
            cmd.arg(u);
        }
    } else {
        let (args, tz) = build_chromium_args(&profile_dir, &temp_ws, line, probe);
        cmd.args(args);
        if let Some(tz_val) = tz {
            cmd.env("TZ", tz_val);
        }
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("启动临时沙盒浏览器失败: {}", found.executable))?;
    let pid = child.id();

    let cleanup_dir = profile_dir.clone();
    std::thread::spawn(move || {
        let _ = child.wait();
        // Give Chromium helper children a brief moment to release locks before wiping temp directory
        for _ in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(600));
            if !crate::snapshots::has_browser_profile_lock(&cleanup_dir)
                && fs::remove_dir_all(&cleanup_dir).is_ok()
            {
                return;
            }
        }
        let _ = fs::remove_dir_all(&cleanup_dir);
    });

    Ok((
        pid,
        sandbox_id,
        format!(
            "已启动阅后即焚临时沙盒（{} · PID {} · 绑定 :{}），关闭窗口后将自动彻底销毁全部 Cookie 与缓存",
            found.name, pid, line.local_port
        ),
    ))
}

#[cfg(windows)]
fn resolve_windows_desktop_dir() -> Result<PathBuf> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders")
        && let Ok(dir) = key.get_value::<String, _>("Desktop")
    {
        let p = PathBuf::from(dir.trim());
        if p.is_dir() {
            return Ok(p);
        }
    }
    std::env::var("USERPROFILE")
        .map(|p| PathBuf::from(p).join("Desktop"))
        .context("无法定位桌面目录")
}

/// Creates a Fail-Closed desktop shortcut for a Workspace:
/// Targets `anchorip-studio.exe --launch-workspace <id>` so double-clicking on Desktop
/// always enforces Fail-Closed pre-flight verification, WebRTC lockdown, and TZ/lang alignment
/// (auto-starting Studio minimized if not already running).
pub fn create_desktop_shortcut(
    ws: &WorkspaceConfig,
    line: &FixedLineConfig,
    probe: Option<&ProbeReport>,
) -> Result<String> {
    let browsers = discover_browsers();
    let preferred = ws.browser.unwrap_or(BrowserKind::Chrome);
    let browser = browsers
        .iter()
        .find(|b| b.kind == preferred)
        .or_else(|| browsers.first());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let desktop = resolve_windows_desktop_dir()?;
        let safe_name: String = ws
            .name
            .chars()
            .map(|c| if "\\/:*?\"<>|".contains(c) { '_' } else { c })
            .collect();
        let lnk_path = desktop.join(format!("AnchorIP - {safe_name}.lnk"));

        let studio_exe = std::env::current_exe().ok();
        let (target_path, args, icon_location) = if let Some(exe) = studio_exe {
            let icon = if ws.kind == WorkspaceKind::Browser {
                browser
                    .map(|b| format!("{},0", b.executable))
                    .unwrap_or_else(|| format!("{},0", exe.display()))
            } else {
                format!("{},0", exe.display())
            };
            (
                exe.display().to_string(),
                format!("--launch-workspace \"{}\"", ws.id),
                icon,
            )
        } else {
            let b = browser.ok_or_else(|| anyhow::anyhow!("未找到目标浏览器可执行文件"))?;
            let profile_dir = safe_workspace_profile_dir(&ws.id)?;
            fs::create_dir_all(&profile_dir)?;
            let (raw_args, _) = build_chromium_args(&profile_dir, ws, line, probe);
            let joined = raw_args
                .into_iter()
                .map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a })
                .collect::<Vec<_>>()
                .join(" ");
            (b.executable.clone(), joined, format!("{},0", b.executable))
        };

        let ps = format!(
            "$ws = New-Object -ComObject WScript.Shell; \
             $sc = $ws.CreateShortcut('{}'); \
             $sc.TargetPath = '{}'; \
             $sc.Arguments = '{}'; \
             $sc.IconLocation = '{}'; \
             $sc.Description = 'AnchorIP Studio Fail-Closed Workspace ({})'; \
             $sc.Save()",
            lnk_path.display().to_string().replace('\'', "''"),
            target_path.replace('\'', "''"),
            args.replace('\'', "''"),
            icon_location.replace('\'', "''"),
            line.name.replace('\'', "''"),
        );

        let status = Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .status()
            .context("调用 PowerShell 创建桌面快捷方式失败")?;
        if !status.success() {
            bail!("创建桌面快捷方式失败");
        }
        Ok(lnk_path.display().to_string())
    }

    #[cfg(not(windows))]
    {
        let _ = (ws, line, probe, browser);
        bail!("当前平台请从工作空间列表直接点击启动")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProtectionMode;
    use anchor_gateway::{ChainMode, ProxyEndpoint, ProxyProtocol};
    use chrono::Utc;

    fn sample_line() -> FixedLineConfig {
        FixedLineConfig {
            id: "line_us".to_owned(),
            name: "US Residential".to_owned(),
            region_tag: "US".to_owned(),
            local_port: 18101,
            enabled: true,
            chain_mode: ChainMode::UpstreamChain,
            jump: None,
            ssh_jump: None,
            exit: ProxyEndpoint {
                protocol: ProxyProtocol::Socks5,
                host: "203.0.113.10".to_owned(),
                port: 12321,
                username: None,
                password: None,
            },
            lan_share: false,
            lan_username: None,
            lan_password: None,
            manual_paused: false,
            quota_paused: false,
            protection_mode: ProtectionMode::ExactIpLock,
            locked_ip: Some("203.0.113.10".to_owned()),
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
        }
    }

    fn sample_ws() -> WorkspaceConfig {
        WorkspaceConfig {
            id: "ws_test".to_owned(),
            name: "Claude Web".to_owned(),
            kind: WorkspaceKind::Browser,
            line_id: "line_us".to_owned(),
            preset_id: Some("claude-web".to_owned()),
            category: Some("ai".to_owned()),
            browser: Some(BrowserKind::Chrome),
            startup_urls: vec!["https://claude.ai".to_owned()],
            project_dir: None,
            app_command: None,
            preflight_check: true,
            block_webrtc_leak: true,
            disable_quic: true,
            align_timezone_lang: true,
            cdp_enabled: true,
            cdp_port: Some(9225),
            custom_browser_path: None,
            created_at: Utc::now(),
        }
    }

    fn sample_probe() -> ProbeReport {
        ProbeReport {
            line_id: "line_us".to_owned(),
            ok: true,
            exit_ip: Some("203.0.113.10".to_owned()),
            secondary_ip: Some("203.0.113.10".to_owned()),
            dual_source_match: true,
            witness_count: 3,
            witness_ips: vec!["203.0.113.10".to_owned()],
            rotation_detected: false,
            sentinel_checked_at: Some(Utc::now()),
            latency_ms: Some(120),
            country: Some("United States".to_owned()),
            country_code: Some("US".to_owned()),
            city: Some("Los Angeles".to_owned()),
            timezone: Some("America/Los_Angeles".to_owned()),
            asn: Some("AS214483".to_owned()),
            asn_type: Some("isp".to_owned()),
            org: None,
            company_type: Some("isp".to_owned()),
            is_dual_isp: Some(true),
            is_datacenter: Some(false),
            is_proxy: Some(false),
            is_vpn: Some(false),
            is_tor: Some(false),
            is_abuser: Some(false),
            degraded_risk_signals: false,
            score: 100,
            grade: "A+".to_owned(),
            verdict: "OK".to_owned(),
            intel_provider: None,
            fraud_score: None,
            secondary_intel_source: None,
            lock_triggered: false,
            lock_message: None,
            probed_at: Utc::now(),
            error: None,
        }
    }

    #[test]
    fn chromium_and_firefox_apply_webrtc_lockdown_and_tz_lang_alignment() {
        let line = sample_line();
        let ws = sample_ws();
        let probe = sample_probe();
        let (args, tz) = build_chromium_args(Path::new("/tmp/ws_test"), &ws, &line, Some(&probe));

        assert!(args.iter().any(|a| a == "--proxy-server=http://127.0.0.1:18101"));
        assert!(args.iter().any(|a| a == "--disable-quic"));
        assert!(args.iter().any(|a| a == "--disable-features=AsyncDns,DnsOverHttps"));
        assert!(args.iter().any(|a| a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(args.iter().any(|a| a == "--lang=en-US"));
        assert!(args.iter().any(|a| a == "--remote-debugging-port=9225"));
        assert!(args.iter().any(|a| a == "--remote-debugging-address=127.0.0.1"));
        assert_eq!(tz.as_deref(), Some("America/Los_Angeles"));

        let ff = build_firefox_user_js(&ws, &line, Some(&probe));
        assert!(ff.contains("network.proxy.socks_remote_dns\", true"));
        assert!(ff.contains("media.peerconnection.enabled\", false"));
        assert!(ff.contains("intl.accept_languages\", \"en-US, en\""));
    }

    #[test]
    fn clear_cache_preserves_cookies_and_removes_disposable_caches() {
        let tmp = std::env::temp_dir().join(format!("anchor_cache_test_{}", uuid::Uuid::new_v4().simple()));
        let cache_dir = tmp.join("Default/Cache");
        let cookie_file = tmp.join("Default/Cookies");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("blob.bin"), vec![1u8; 4096]).unwrap();
        fs::write(&cookie_file, b"keep-my-session").unwrap();

        let freed = clear_workspace_cache_in_dir(&tmp).unwrap();
        assert!(freed >= 4096);
        assert!(!cache_dir.exists());
        assert!(cookie_file.exists());
        let _ = fs::remove_dir_all(&tmp);
    }
}
