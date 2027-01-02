use crate::model::{
    AiClientCategory, AiLaunchStrategy, BrowserKind, CustomAiClientConfig, FixedLineConfig,
    IdeProxyConfigKind, InspectedExecutableInfo, InstalledAiApp, InstalledBrowser, ProbeReport,
    StudioConfig, WorkspaceConfig, WorkspaceKind, WorkspaceRuntimeInfo,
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
        let home = std::env::var("HOME").unwrap_or_default();
        let specs = [
            (
                BrowserKind::Chrome,
                "Google Chrome",
                "Google Chrome.app/Contents/MacOS/Google Chrome",
            ),
            (
                BrowserKind::Edge,
                "Microsoft Edge",
                "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            ),
            (
                BrowserKind::Brave,
                "Brave Browser",
                "Brave Browser.app/Contents/MacOS/Brave Browser",
            ),
            (
                BrowserKind::Firefox,
                "Mozilla Firefox",
                "Firefox.app/Contents/MacOS/firefox",
            ),
            (
                BrowserKind::Camoufox,
                "Camoufox (开源反检测)",
                "Camoufox.app/Contents/MacOS/camoufox",
            ),
            (
                BrowserKind::CloakBrowser,
                "CloakBrowser (开源隐身 Chromium)",
                "CloakBrowser.app/Contents/MacOS/CloakBrowser",
            ),
        ];
        for (kind, name, rel_path) in specs {
            let sys_path = Path::new("/Applications").join(rel_path);
            let user_path = if home.is_empty() {
                None
            } else {
                Some(Path::new(&home).join("Applications").join(rel_path))
            };
            let picked = if sys_path.is_file() {
                Some(sys_path)
            } else {
                user_path.filter(|p| p.is_file())
            };
            if let Some(exe) = picked {
                found.push(InstalledBrowser {
                    kind,
                    name: name.to_owned(),
                    executable: exe.display().to_string(),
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

/// Resolves a user-supplied executable path, transparently unwrapping macOS `.app` bundle
/// directories (`Foo.app` -> `Foo.app/Contents/MacOS/<binary>`).
pub fn resolve_app_executable_path(raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        bail!("应用路径不能为空");
    }
    let path = PathBuf::from(trimmed);
    if path.is_file() {
        return Ok(path);
    }
    let looks_like_app = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
    if path.is_dir() && looks_like_app {
        // Parse `Contents/Info.plist` `CFBundleExecutable` first so JetBrains IDEs pick `idea`/`pycharm`
        // rather than alphabetically-first helper binaries like `fsnotifier` or `printenv`.
        let macos_dir = path.join("Contents").join("MacOS");
        if macos_dir.is_dir() {
            if let Ok(plist) = fs::read_to_string(path.join("Contents").join("Info.plist"))
                && let Some(exe_name) = extract_plist_bundle_executable(&plist)
            {
                let p = macos_dir.join(exe_name);
                if p.is_file() {
                    return Ok(p);
                }
            }
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            let mut preferred = Vec::new();
            if !stem.is_empty() {
                preferred.push(stem.clone());
                if stem.eq_ignore_ascii_case("Visual Studio Code") {
                    preferred.push("Electron".to_owned());
                    preferred.push("Code".to_owned());
                }
            }
            for cand in preferred {
                let p = macos_dir.join(&cand);
                if p.is_file() {
                    return Ok(p);
                }
            }
            if let Ok(rd) = fs::read_dir(&macos_dir) {
                let mut files: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file())
                    .collect();
                files.sort();
                if let Some(first) = files.into_iter().next() {
                    return Ok(first);
                }
            }
        }
        bail!("在应用包内未找到可执行文件: {}", path.display());
    }
    Ok(path)
}

fn extract_plist_bundle_executable(plist_xml: &str) -> Option<String> {
    let key_idx = plist_xml.find("<key>CFBundleExecutable</key>")?;
    let after_key = &plist_xml[key_idx + "<key>CFBundleExecutable</key>".len()..];
    let s_start = after_key.find("<string>")? + "<string>".len();
    let s_end = after_key[s_start..].find("</string>")?;
    let val = after_key[s_start..s_start + s_end].trim();
    if val.is_empty() || val.contains('/') || val.contains('\\') || val.contains("..") {
        None
    } else {
        Some(val.to_owned())
    }
}

#[derive(Debug, Clone)]
pub struct BuiltinAiClientSpec {
    pub app_id: &'static str,
    pub name: &'static str,
    pub category: AiClientCategory,
    pub launch_strategy: AiLaunchStrategy,
    pub match_stems: &'static [&'static str],
    pub associated_domains: &'static [&'static str],
    pub default_extra_args: &'static [&'static str],
    pub ide_proxy_kind: BuiltinIdeProxyKind,
    pub cli_command: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub enum BuiltinIdeProxyKind {
    None,
    VscodeFolder(&'static str),
    Zed,
}

impl BuiltinIdeProxyKind {
    pub fn to_model(self) -> IdeProxyConfigKind {
        match self {
            Self::None => IdeProxyConfigKind::None,
            Self::VscodeFolder(f) => IdeProxyConfigKind::VscodeSettingsJson {
                folder: f.to_owned(),
            },
            Self::Zed => IdeProxyConfigKind::ZedSettingsJson,
        }
    }

    pub fn supports_ide_settings(self) -> bool {
        !matches!(self, Self::None)
    }
}

pub const BUILTIN_AI_CLIENT_SPECS: &[BuiltinAiClientSpec] = &[
    // --- 10 AI Editors & IDEs ---
    BuiltinAiClientSpec {
        app_id: "antigravity",
        name: "Google Antigravity (反重力)",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["antigravity"],
        associated_domains: &[
            "antigravity.google",
            "antigravity-unleash.goog",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.sandbox.googleapis.com",
            "generativelanguage.googleapis.com",
            "alkalimakersuite-pa.clients6.googleapis.com",
            "aistudio.google.com",
            "deepmind.google",
        ],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::VscodeFolder("Antigravity"),
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "cursor",
        name: "Cursor IDE",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["cursor"],
        associated_domains: &["cursor.sh", "cursor.com", "cursor-cdn.com", "cursorapi.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::VscodeFolder("Cursor"),
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "windsurf",
        name: "Windsurf IDE",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["windsurf"],
        associated_domains: &["windsurf.com", "codeium.com", "codeiumdata.com", "exafunction.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::VscodeFolder("Windsurf"),
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "vscode",
        name: "VS Code",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["code", "visual studio code"],
        associated_domains: &[
            "github.com",
            "githubcopilot.com",
            "githubusercontent.com",
            "githubassets.com",
            "github.dev",
        ],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::VscodeFolder("Code"),
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "vscode-insiders",
        name: "VS Code Insiders",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["code - insiders", "visual studio code - insiders"],
        associated_domains: &["github.com", "githubcopilot.com", "githubusercontent.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::VscodeFolder("Code - Insiders"),
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "trae",
        name: "Trae IDE",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["trae"],
        associated_domains: &["trae.ai", "marscode.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::VscodeFolder("Trae"),
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "kiro",
        name: "AWS Kiro IDE",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["kiro"],
        associated_domains: &["kiro.dev", "q.us-east-1.amazonaws.com", "oidc.us-east-1.amazonaws.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::VscodeFolder("Kiro"),
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "zed",
        name: "Zed Editor",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::NativeEnvOnly,
        match_stems: &["zed"],
        associated_domains: &["zed.dev", "anthropic.com", "openai.com", "openrouter.ai"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::Zed,
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "vscodium",
        name: "VSCodium",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["codium", "vscodium"],
        associated_domains: &["open-vsx.org", "github.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::VscodeFolder("VSCodium"),
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "jetbrains",
        name: "JetBrains IDEs (IDEA / PyCharm / WebStorm)",
        category: AiClientCategory::Ide,
        launch_strategy: AiLaunchStrategy::JvmIde,
        match_stems: &["idea64", "pycharm64", "webstorm64", "goland64", "rustrover64", "intellij idea", "pycharm", "webstorm", "goland", "rustrover"],
        associated_domains: &["jetbrains.com", "jetbrains.ai", "githubcopilot.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    // --- 8 Desktop AI Clients + 1 Finance Terminal ---
    BuiltinAiClientSpec {
        app_id: "codex-desktop",
        name: "OpenAI Codex / ChatGPT Desktop",
        category: AiClientCategory::DesktopApp,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["codex", "chatgpt"],
        associated_domains: &["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "oaistatsig.com", "sora.com", "chat.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "claude-desktop",
        name: "Claude Desktop",
        category: AiClientCategory::DesktopApp,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["claude"],
        associated_domains: &["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "160.79.104.0/23", "153.61.224.0/22"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "opencode-desktop",
        name: "OpenCode Desktop",
        category: AiClientCategory::DesktopApp,
        launch_strategy: AiLaunchStrategy::TauriWebview,
        match_stems: &["opencode"],
        associated_domains: &["opencode.ai", "anthropic.com", "openai.com", "openrouter.ai"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "cherry-studio",
        name: "Cherry Studio",
        category: AiClientCategory::DesktopApp,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["cherry studio"],
        associated_domains: &["openai.com", "anthropic.com", "openrouter.ai", "generativelanguage.googleapis.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "chatbox",
        name: "Chatbox AI",
        category: AiClientCategory::DesktopApp,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["chatbox"],
        associated_domains: &["openai.com", "anthropic.com", "openrouter.ai", "chatboxai.app"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "chatwise",
        name: "ChatWise",
        category: AiClientCategory::DesktopApp,
        launch_strategy: AiLaunchStrategy::TauriWebview,
        match_stems: &["chatwise"],
        associated_domains: &["openai.com", "anthropic.com", "openrouter.ai", "chatwise.app"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "lm-studio",
        name: "LM Studio",
        category: AiClientCategory::DesktopApp,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["lm studio"],
        associated_domains: &["lmstudio.ai", "huggingface.co", "hf.co"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "msty",
        name: "Msty / AnythingLLM / Jan",
        category: AiClientCategory::DesktopApp,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["msty", "anythingllm", "jan"],
        associated_domains: &["huggingface.co", "hf.co", "openai.com", "anthropic.com", "openrouter.ai"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    BuiltinAiClientSpec {
        app_id: "tradingview",
        name: "TradingView Desktop",
        category: AiClientCategory::FinanceApp,
        launch_strategy: AiLaunchStrategy::ElectronChromium,
        match_stems: &["tradingview"],
        associated_domains: &["tradingview.com", "tradingview-widget.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: None,
    },
    // --- 9 Terminal Coding Agents / CLIs ---
    BuiltinAiClientSpec {
        app_id: "claude-code",
        name: "Claude Code CLI",
        category: AiClientCategory::CliAgent,
        launch_strategy: AiLaunchStrategy::TerminalCli,
        match_stems: &["claude"],
        associated_domains: &["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "160.79.104.0/23", "153.61.224.0/22"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: Some("claude"),
    },
    BuiltinAiClientSpec {
        app_id: "codex-cli",
        name: "OpenAI Codex CLI",
        category: AiClientCategory::CliAgent,
        launch_strategy: AiLaunchStrategy::TerminalCli,
        match_stems: &["codex"],
        associated_domains: &["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: Some("codex"),
    },
    BuiltinAiClientSpec {
        app_id: "opencode-cli",
        name: "OpenCode CLI",
        category: AiClientCategory::CliAgent,
        launch_strategy: AiLaunchStrategy::TerminalCli,
        match_stems: &["opencode"],
        associated_domains: &["opencode.ai", "anthropic.com", "openai.com", "openrouter.ai"],
        default_extra_args: &["--standalone"],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: Some("opencode"),
    },
    BuiltinAiClientSpec {
        app_id: "pi-cli",
        name: "Pi Coding Agent (pi)",
        category: AiClientCategory::CliAgent,
        launch_strategy: AiLaunchStrategy::TerminalCli,
        match_stems: &["pi"],
        associated_domains: &["pi.ai", "pi.dev", "anthropic.com", "openai.com", "openrouter.ai", "generativelanguage.googleapis.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: Some("pi"),
    },
    BuiltinAiClientSpec {
        app_id: "gemini-cli",
        name: "Gemini CLI",
        category: AiClientCategory::CliAgent,
        launch_strategy: AiLaunchStrategy::TerminalCli,
        match_stems: &["gemini"],
        associated_domains: &["generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com", "aistudio.google.com", "gemini.google.com"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: Some("gemini"),
    },
    BuiltinAiClientSpec {
        app_id: "aider-cli",
        name: "Aider CLI",
        category: AiClientCategory::CliAgent,
        launch_strategy: AiLaunchStrategy::TerminalCli,
        match_stems: &["aider"],
        associated_domains: &["anthropic.com", "openai.com", "openrouter.ai"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: Some("aider"),
    },
    BuiltinAiClientSpec {
        app_id: "goose-cli",
        name: "Goose CLI",
        category: AiClientCategory::CliAgent,
        launch_strategy: AiLaunchStrategy::TerminalCli,
        match_stems: &["goose"],
        associated_domains: &["anthropic.com", "openai.com", "openrouter.ai"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: Some("goose"),
    },
    BuiltinAiClientSpec {
        app_id: "qwen-cli",
        name: "Qwen Code CLI",
        category: AiClientCategory::CliAgent,
        launch_strategy: AiLaunchStrategy::TerminalCli,
        match_stems: &["qwen"],
        associated_domains: &["qwen.ai", "openrouter.ai"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: Some("qwen"),
    },
    BuiltinAiClientSpec {
        app_id: "openclaw-cli",
        name: "OpenClaw CLI",
        category: AiClientCategory::CliAgent,
        launch_strategy: AiLaunchStrategy::TerminalCli,
        match_stems: &["openclaw"],
        associated_domains: &["anthropic.com", "openai.com", "openrouter.ai"],
        default_extra_args: &[],
        ide_proxy_kind: BuiltinIdeProxyKind::None,
        cli_command: Some("openclaw"),
    },
];

pub fn find_builtin_ai_spec(app_id: &str) -> Option<&'static BuiltinAiClientSpec> {
    BUILTIN_AI_CLIENT_SPECS.iter().find(|s| s.app_id == app_id)
}

const ALLOWED_CUSTOM_JSON_KEYS: &[&str] = &[
    "http.proxy",
    "https.proxy",
    "proxy",
    "proxyUrl",
    "proxy_url",
    "http_proxy",
    "https_proxy",
];

fn path_has_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn is_forbidden_ide_settings_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    const FORBIDDEN_SEGMENTS: &[&str] = &[
        "/anchoripstudio/",
        "/anchoripstudio",
        "/.ssh/",
        "/.gnupg/",
        "/.aws/",
        "/.kube/",
    ];
    FORBIDDEN_SEGMENTS.iter().any(|seg| lower.contains(seg))
}

fn allowed_user_config_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for var in ["APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOME", "XDG_CONFIG_HOME"] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            roots.push(PathBuf::from(val));
        }
    }
    roots
}

/// Validates `IdeProxyConfigKind` against path traversal, arbitrary file overwrite,
/// and non-proxy JSON key deletion (e.g. tampering with `AnchorIPStudio/config.json`).
pub fn validate_ide_proxy_kind(kind: &IdeProxyConfigKind) -> Result<()> {
    match kind {
        IdeProxyConfigKind::None | IdeProxyConfigKind::ZedSettingsJson => Ok(()),
        IdeProxyConfigKind::VscodeSettingsJson { folder } => {
            let clean = folder.trim();
            if clean.is_empty()
                || clean.len() > 64
                || clean == "."
                || clean.eq_ignore_ascii_case("AnchorIPStudio")
                || clean.contains('/')
                || clean.contains('\\')
                || clean.contains(':')
                || clean.contains("..")
            {
                bail!("IDE 配置目录名不合法（禁止包含路径分隔符或 ..）");
            }
            Ok(())
        }
        IdeProxyConfigKind::CustomJsonKey {
            settings_path,
            json_key,
        } => {
            let k = json_key.trim();
            if !ALLOWED_CUSTOM_JSON_KEYS.contains(&k) {
                bail!(
                    "不支持写入 JSON 键名「{k}」（仅允许 http.proxy / https.proxy / proxy / proxyUrl / proxy_url / http_proxy / https_proxy）"
                );
            }
            let p_str = settings_path.trim();
            if p_str.is_empty() {
                bail!("IDE 配置文件路径不能为空");
            }
            let p = Path::new(p_str);
            let ext_ok = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json") || e.eq_ignore_ascii_case("jsonc"));
            if !ext_ok {
                bail!("仅允许读写 .json 或 .jsonc 配置文件");
            }
            if path_has_parent_dir(p) || is_forbidden_ide_settings_path(p) {
                bail!("出于安全限制，禁止读写该路径下的配置文件");
            }
            let abs = if p.is_absolute() {
                p.to_path_buf()
            } else {
                bail!("自定义 JSON 配置文件必须使用绝对路径");
            };
            let roots = allowed_user_config_roots();
            let norm_abs = abs.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
            let under_allowed = roots.iter().any(|r| {
                let nr = r
                    .to_string_lossy()
                    .replace('\\', "/")
                    .trim_end_matches('/')
                    .to_ascii_lowercase();
                !nr.is_empty() && norm_abs.starts_with(&format!("{nr}/"))
            });
            if !roots.is_empty() && !under_allowed {
                bail!("出于安全限制，仅允许读写当前用户目录或应用配置目录下的 JSON 设置文件");
            }
            Ok(())
        }
    }
}

fn ide_settings_json_path_for_kind(kind: &IdeProxyConfigKind) -> Option<(PathBuf, String)> {
    if validate_ide_proxy_kind(kind).is_err() {
        return None;
    }
    match kind {
        IdeProxyConfigKind::None => None,
        IdeProxyConfigKind::VscodeSettingsJson { folder } => {
            if folder.trim().is_empty() {
                return None;
            }
            #[cfg(windows)]
            let base = PathBuf::from(std::env::var("APPDATA").ok()?)
                .join(folder.trim())
                .join("User")
                .join("settings.json");
            #[cfg(target_os = "macos")]
            let base = PathBuf::from(std::env::var("HOME").ok()?)
                .join("Library")
                .join("Application Support")
                .join(folder.trim())
                .join("User")
                .join("settings.json");
            #[cfg(all(not(windows), not(target_os = "macos")))]
            let base = PathBuf::from(std::env::var("HOME").ok()?)
                .join(".config")
                .join(folder.trim())
                .join("User")
                .join("settings.json");
            Some((base, "http.proxy".to_owned()))
        }
        IdeProxyConfigKind::ZedSettingsJson => {
            #[cfg(windows)]
            let base = PathBuf::from(std::env::var("APPDATA").ok()?)
                .join("Zed")
                .join("settings.json");
            #[cfg(not(windows))]
            let base = PathBuf::from(std::env::var("HOME").ok()?)
                .join(".config")
                .join("zed")
                .join("settings.json");
            Some((base, "proxy".to_owned()))
        }
        IdeProxyConfigKind::CustomJsonKey {
            settings_path,
            json_key,
        } => {
            let p = settings_path.trim();
            let k = json_key.trim();
            if p.is_empty() || k.is_empty() {
                return None;
            }
            Some((PathBuf::from(p), k.to_owned()))
        }
    }
}

fn ide_settings_json_path(app_id: &str) -> Option<(PathBuf, String)> {
    let spec = find_builtin_ai_spec(app_id)?;
    ide_settings_json_path_for_kind(&spec.ide_proxy_kind.to_model())
}

/// String-aware JSONC comment (`//`, `/* */`) & trailing-comma stripper for reading Zed/VS Code settings.
fn strip_jsonc_comments_and_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push(b'\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        no_comments.push(b);
        i += 1;
    }

    // Strip trailing commas before `}` or `]` outside strings.
    let mut out = Vec::with_capacity(no_comments.len());
    let mut j = 0;
    let mut s_str = false;
    let mut s_esc = false;
    while j < no_comments.len() {
        let b = no_comments[j];
        if s_str {
            out.push(b);
            if s_esc {
                s_esc = false;
            } else if b == b'\\' {
                s_esc = true;
            } else if b == b'"' {
                s_str = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            s_str = true;
            out.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < no_comments.len() && (no_comments[k] == b'}' || no_comments[k] == b']') {
                j += 1;
                continue;
            }
        }
        out.push(b);
        j += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_jsonc_comments(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*') {
            return true;
        }
        i += 1;
    }
    false
}

/// Comment-preserving surgical updater for a top-level string key inside a JSONC object.
fn upsert_or_remove_jsonc_top_level_string(
    raw: &str,
    json_key: &str,
    proxy_url: Option<&str>,
) -> Result<String> {
    let cleaned = strip_jsonc_comments_and_trailing_commas(raw);
    let parsed_map: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&cleaned)
        .map_err(|_| {
            anyhow::anyhow!("配置文件不是合法的 JSON/JSONC 对象，已取消自动写入以防损坏原文件")
        })?;

    let bytes = raw.as_bytes();
    let mut open_brace: Option<usize> = None;
    let mut close_brace: Option<usize> = None;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0usize;
    let mut key_value_span: Option<(usize, usize)> = None;
    let mut key_val_only_span: Option<(usize, usize)> = None;

    let read_json_string = |mut idx: usize| -> Option<(String, usize)> {
        if bytes.get(idx) != Some(&b'"') {
            return None;
        }
        idx += 1;
        let start = idx;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b == b'\\' {
                idx += 2;
                continue;
            }
            if b == b'"' {
                let s = std::str::from_utf8(&bytes[start..idx]).ok()?.to_owned();
                return Some((s, idx + 1));
            }
            idx += 1;
        }
        None
    };

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'{' {
            if depth == 0 && open_brace.is_none() {
                open_brace = Some(i);
            }
            depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                close_brace = Some(i);
                break;
            }
            i += 1;
            continue;
        }
        if b == b'"' && depth == 1 && let Some((k, after_key)) = read_json_string(i) {
            let mut cursor = after_key;
            while cursor < bytes.len() {
                if bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                } else if bytes[cursor] == b'/'
                    && cursor + 1 < bytes.len()
                    && bytes[cursor + 1] == b'/'
                {
                    cursor += 2;
                    while cursor < bytes.len() && bytes[cursor] != b'\n' {
                        cursor += 1;
                    }
                } else {
                    break;
                }
            }
            if bytes.get(cursor) == Some(&b':') && k == json_key {
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                let val_start = cursor;
                let mut val_end = cursor;
                if bytes.get(cursor) == Some(&b'"')
                    && let Some((_, end_s)) = read_json_string(cursor)
                {
                    val_end = end_s;
                } else {
                    while val_end < bytes.len()
                        && !matches!(bytes[val_end], b',' | b'}' | b'\r' | b'\n')
                    {
                        val_end += 1;
                    }
                }
                key_val_only_span = Some((val_start, val_end));
                let mut full_end = val_end;
                while full_end < bytes.len() && bytes[full_end].is_ascii_whitespace() {
                    full_end += 1;
                }
                if bytes.get(full_end) == Some(&b',') {
                    full_end += 1;
                }
                // Trim preceding indentation on same line if removing entire entry.
                let mut full_start = i;
                while full_start > 0 && matches!(bytes[full_start - 1], b' ' | b'\t') {
                    full_start -= 1;
                }
                if full_end < bytes.len() && bytes[full_end] == b'\r' {
                    full_end += 1;
                }
                if full_end < bytes.len() && bytes[full_end] == b'\n' {
                    full_end += 1;
                }
                key_value_span = Some((full_start, full_end));
                i = val_end;
                continue;
            }
            i = after_key;
            continue;
        }
        if b == b'"' {
            in_str = true;
        }
        i += 1;
    }

    let (Some(ob), Some(cb)) = (open_brace, close_brace) else {
        bail!("未找到 JSONC 根对象边界，已取消自动写入");
    };

    let updated = match proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => {
            let encoded_val = serde_json::to_string(url)?;
            if let Some((vs, ve)) = key_val_only_span {
                format!("{}{}{}", &raw[..vs], encoded_val, &raw[ve..])
            } else {
                let encoded_key = serde_json::to_string(json_key)?;
                let sep = if parsed_map.is_empty() { "" } else { "," };
                let insertion = format!("\n  {encoded_key}: {encoded_val}{sep}");
                format!("{}{}{}", &raw[..ob + 1], insertion, &raw[ob + 1..cb + 1])
                    + &raw[cb + 1..]
            }
        }
        None => {
            if let Some((fs, fe)) = key_value_span {
                format!("{}{}", &raw[..fs], &raw[fe..])
            } else {
                raw.to_owned()
            }
        }
    };

    // Sanity-verify the edited JSONC still parses cleanly before returning!
    let verify_clean = strip_jsonc_comments_and_trailing_commas(&updated);
    let _: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&verify_clean)
        .map_err(|_| anyhow::anyhow!("JSONC 代理键编辑后语法校验未通过，已放弃写入以保护原文件"))?;
    Ok(updated)
}

fn read_ide_proxy_key(settings_path: &Path, json_key: &str) -> Option<String> {
    let raw = fs::read_to_string(settings_path).ok()?;
    let map: serde_json::Map<String, serde_json::Value> =
        match serde_json::from_str(&raw) {
            Ok(m) => m,
            Err(_) => {
                let stripped = strip_jsonc_comments_and_trailing_commas(&raw);
                serde_json::from_str(&stripped).ok()?
            }
        };
    map.get(json_key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Safely updates or clears a proxy key (`"http.proxy"` for VS Code forks, `"proxy"` for Zed)
/// inside a JSON or commented JSONC settings file while preserving comments.
pub fn update_ide_json_proxy_key(
    settings_path: &Path,
    json_key: &str,
    proxy_url: Option<&str>,
) -> Result<()> {
    let write_target = if settings_path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
        fs::canonicalize(settings_path).unwrap_or_else(|_| settings_path.to_path_buf())
    } else {
        settings_path.to_path_buf()
    };

    let rendered = if write_target.exists() {
        let raw = fs::read_to_string(&write_target)
            .with_context(|| format!("读取 IDE 配置失败: {}", write_target.display()))?;
        if raw.trim().is_empty() {
            let mut map = serde_json::Map::new();
            if let Some(url) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
                map.insert(json_key.to_owned(), serde_json::Value::String(url.to_owned()));
            }
            serde_json::to_string_pretty(&serde_json::Value::Object(map))? + "\n"
        } else if has_jsonc_comments(&raw) {
            upsert_or_remove_jsonc_top_level_string(&raw, json_key, proxy_url)?
        } else {
            let mut map: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&raw)
                .map_err(|_| {
                    anyhow::anyhow!(
                        "检测到 {} 非标准 JSON 格式，为避免损坏原配置已取消自动写入；请改用「用固定 IP 一键启动」",
                        write_target.display()
                    )
                })?;
            match proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
                Some(url) => {
                    map.insert(json_key.to_owned(), serde_json::Value::String(url.to_owned()));
                }
                None => {
                    map.remove(json_key);
                }
            }
            serde_json::to_string_pretty(&serde_json::Value::Object(map))? + "\n"
        }
    } else {
        let mut map = serde_json::Map::new();
        if let Some(url) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
            map.insert(json_key.to_owned(), serde_json::Value::String(url.to_owned()));
        }
        serde_json::to_string_pretty(&serde_json::Value::Object(map))? + "\n"
    };

    if let Some(parent) = write_target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = write_target.with_extension("json.anchorip.tmp");
    fs::write(&tmp, rendered)
        .with_context(|| format!("写入临时配置失败: {}", tmp.display()))?;
    fs::rename(&tmp, &write_target)
        .with_context(|| format!("原子更新配置失败: {}", write_target.display()))?;
    Ok(())
}

#[allow(dead_code)]
pub fn update_ide_http_proxy(settings_path: &Path, proxy_url: Option<&str>) -> Result<()> {
    update_ide_json_proxy_key(settings_path, "http.proxy", proxy_url)
}

pub fn configure_ide_proxy_for_app(
    app_id: &str,
    custom_clients: &[CustomAiClientConfig],
    proxy_url: Option<&str>,
) -> Result<(PathBuf, String)> {
    let resolved = custom_clients
        .iter()
        .find(|c| c.id == app_id)
        .and_then(|c| ide_settings_json_path_for_kind(&c.ide_proxy_kind))
        .or_else(|| ide_settings_json_path(app_id))
        .ok_or_else(|| anyhow::anyhow!("该客户端不支持自动写入 IDE settings.json 代理"))?;
    update_ide_json_proxy_key(&resolved.0, &resolved.1, proxy_url)?;
    Ok(resolved)
}

#[allow(dead_code)]
pub fn configure_installed_ide_proxy(app_id: &str, proxy_url: Option<&str>) -> Result<PathBuf> {
    let (path, _) = configure_ide_proxy_for_app(app_id, &[], proxy_url)?;
    Ok(path)
}

/// Read-only inspection of `~/.codex/config.toml` to warn users if Codex's own sandbox blocks
/// websites like `qq.com` or restricts allowed network domains.
pub fn read_codex_sandbox_hint() -> Option<String> {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()?;
    let cfg_path = Path::new(&home).join(".codex").join("config.toml");
    let raw = fs::read_to_string(cfg_path).ok()?;
    let lower = raw.to_ascii_lowercase();
    if lower.contains("network_access = false") || lower.contains("network_access=false") {
        return Some(
            "检测到 ~/.codex/config.toml 中关闭了沙盒联网 (network_access = false)，访问外部网页可能被 Codex 自身拦下".to_owned(),
        );
    }
    if lower.contains(".network.domains]") {
        return Some(
            "检测到 ~/.codex/config.toml 配有自定义域名白名单，若打开 qq.com 等站点被拒请同时在 Codex 内放行".to_owned(),
        );
    }
    None
}

fn find_cli_on_path(cmd_name: &str) -> Option<(PathBuf, String)> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            dirs.push(Path::new(&appdata).join("npm"));
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            dirs.push(Path::new(&local).join(r"Programs\OpenAI\Codex\bin"));
        }
        if let Ok(home) = std::env::var("USERPROFILE") {
            dirs.push(Path::new(&home).join(".local").join("bin"));
            dirs.push(Path::new(&home).join(".cargo").join("bin"));
        }
        let has_known_ext = [".exe", ".cmd", ".bat", ".ps1"]
            .iter()
            .any(|ext| cmd_name.to_ascii_lowercase().ends_with(ext));
        let exts = [".exe", ".cmd", ".bat"];
        for d in dirs {
            if has_known_ext {
                let p = d.join(cmd_name);
                if p.is_file() {
                    let display = p.display().to_string();
                    return Some((p, display));
                }
            }
            for ext in exts {
                let p = d.join(format!("{cmd_name}{ext}"));
                if p.is_file() {
                    let display = p.display().to_string();
                    return Some((p, display));
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(Path::new(&home).join(".local").join("bin"));
            dirs.push(Path::new(&home).join(".cargo").join("bin"));
            dirs.push(Path::new(&home).join(".npm-global").join("bin"));
        }
        for d in dirs {
            let p = d.join(cmd_name);
            if p.is_file() {
                let display = p.display().to_string();
                return Some((p, display));
            }
        }
        None
    }
}

fn find_ai_app_executable(app_id: &str) -> Option<(PathBuf, String)> {
    if let Some(spec) = find_builtin_ai_spec(app_id)
        && let Some(cli) = spec.cli_command
    {
        return find_cli_on_path(cli);
    }
    #[cfg(windows)]
    {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
        let candidates: Vec<PathBuf> = match app_id {
            "antigravity" => vec![
                Path::new(&local).join(r"Programs\Antigravity\Antigravity.exe"),
                Path::new(&pf).join(r"Antigravity\Antigravity.exe"),
            ],
            "cursor" => vec![
                Path::new(&local).join(r"Programs\cursor\Cursor.exe"),
                Path::new(&pf).join(r"cursor\Cursor.exe"),
            ],
            "claude-desktop" => vec![
                Path::new(&local).join(r"AnthropicClaude\Claude.exe"),
                Path::new(&local).join(r"Programs\Claude\Claude.exe"),
                Path::new(&pf).join(r"Claude\Claude.exe"),
            ],
            "windsurf" => vec![
                Path::new(&local).join(r"Programs\Windsurf\Windsurf.exe"),
                Path::new(&pf).join(r"Windsurf\Windsurf.exe"),
            ],
            "vscode" => vec![
                Path::new(&local).join(r"Programs\Microsoft VS Code\Code.exe"),
                Path::new(&pf).join(r"Microsoft VS Code\Code.exe"),
            ],
            "vscode-insiders" => vec![
                Path::new(&local).join(r"Programs\Microsoft VS Code Insiders\Code - Insiders.exe"),
                Path::new(&pf).join(r"Microsoft VS Code Insiders\Code - Insiders.exe"),
            ],
            "trae" => vec![
                Path::new(&local).join(r"Programs\Trae\Trae.exe"),
                Path::new(&pf).join(r"Trae\Trae.exe"),
            ],
            "kiro" => vec![
                Path::new(&local).join(r"Programs\Kiro\Kiro.exe"),
                Path::new(&pf).join(r"Kiro\Kiro.exe"),
            ],
            "zed" => vec![
                Path::new(&local).join(r"Programs\Zed\Zed.exe"),
                Path::new(&pf).join(r"Zed\Zed.exe"),
            ],
            "vscodium" => vec![
                Path::new(&local).join(r"Programs\VSCodium\VSCodium.exe"),
                Path::new(&pf).join(r"VSCodium\VSCodium.exe"),
            ],
            "codex-desktop" => vec![
                Path::new(&local).join(r"Programs\Codex\Codex.exe"),
                Path::new(&local).join(r"Programs\OpenAI\Codex\Codex.exe"),
                Path::new(&local).join(r"Programs\ChatGPT\ChatGPT.exe"),
                Path::new(&pf).join(r"ChatGPT\ChatGPT.exe"),
            ],
            "opencode-desktop" => vec![
                Path::new(&local).join(r"Programs\opencode\OpenCode.exe"),
                Path::new(&local).join(r"Programs\OpenCode\OpenCode.exe"),
                Path::new(&pf).join(r"OpenCode\OpenCode.exe"),
            ],
            "cherry-studio" => vec![
                Path::new(&local).join(r"Programs\Cherry Studio\Cherry Studio.exe"),
                Path::new(&pf).join(r"Cherry Studio\Cherry Studio.exe"),
            ],
            "chatbox" => vec![
                Path::new(&local).join(r"Programs\Chatbox\Chatbox.exe"),
                Path::new(&pf).join(r"Chatbox\Chatbox.exe"),
            ],
            "chatwise" => vec![
                Path::new(&local).join(r"Programs\ChatWise\ChatWise.exe"),
                Path::new(&pf).join(r"ChatWise\ChatWise.exe"),
            ],
            "lm-studio" => vec![
                Path::new(&local).join(r"Programs\LM Studio\LM Studio.exe"),
                Path::new(&local).join(r"LM-Studio\LM Studio.exe"),
                Path::new(&pf).join(r"LM Studio\LM Studio.exe"),
            ],
            "msty" => vec![
                Path::new(&local).join(r"Programs\Msty\Msty.exe"),
                Path::new(&local).join(r"Programs\AnythingLLM\AnythingLLM.exe"),
                Path::new(&local).join(r"Programs\jan\Jan.exe"),
            ],
            "tradingview" => vec![
                Path::new(&local).join(r"Programs\TradingView\TradingView.exe"),
                Path::new(&pf).join(r"TradingView\TradingView.exe"),
            ],
            "jetbrains" => {
                let mut list = Vec::new();
                let jb_dir = Path::new(&pf).join("JetBrains");
                if let Ok(rd) = fs::read_dir(jb_dir) {
                    for entry in rd.flatten() {
                        let bin = entry.path().join("bin");
                        for exe in ["idea64.exe", "pycharm64.exe", "webstorm64.exe", "goland64.exe", "rustrover64.exe"] {
                            list.push(bin.join(exe));
                        }
                    }
                }
                let tb_dir = Path::new(&local).join(r"JetBrains\Toolbox\apps");
                if let Ok(rd) = fs::read_dir(tb_dir) {
                    for entry in rd.flatten() {
                        let bin = entry.path().join("bin");
                        for exe in ["idea64.exe", "pycharm64.exe", "webstorm64.exe", "goland64.exe", "rustrover64.exe"] {
                            list.push(bin.join(exe));
                        }
                    }
                }
                // JetBrains Toolbox 2.x installs directly under %LOCALAPPDATA%\Programs\<IDE>\bin
                let prog_dir = Path::new(&local).join("Programs");
                for folder in ["IntelliJ IDEA", "PyCharm", "WebStorm", "GoLand", "RustRover", "CLion"] {
                    let bin = prog_dir.join(folder).join("bin");
                    for exe in ["idea64.exe", "pycharm64.exe", "webstorm64.exe", "goland64.exe", "rustrover64.exe", "clion64.exe"] {
                        list.push(bin.join(exe));
                    }
                }
                list
            }
            _ => Vec::new(),
        };
        let found = candidates.into_iter().find(|p| p.is_file())?;
        let display = found.display().to_string();
        Some((found, display))
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_default();
        let bundles: &[&str] = match app_id {
            "antigravity" => &["Antigravity.app"],
            "cursor" => &["Cursor.app"],
            "claude-desktop" => &["Claude.app"],
            "windsurf" => &["Windsurf.app"],
            "vscode" => &["Visual Studio Code.app"],
            "vscode-insiders" => &["Visual Studio Code - Insiders.app"],
            "trae" => &["Trae.app"],
            "kiro" => &["Kiro.app"],
            "zed" => &["Zed.app"],
            "vscodium" => &["VSCodium.app"],
            "jetbrains" => &[
                "IntelliJ IDEA.app",
                "PyCharm.app",
                "WebStorm.app",
                "GoLand.app",
                "RustRover.app",
            ],
            "codex-desktop" => &["Codex.app", "ChatGPT.app"],
            "opencode-desktop" => &["OpenCode.app"],
            "cherry-studio" => &["Cherry Studio.app"],
            "chatbox" => &["Chatbox.app"],
            "chatwise" => &["ChatWise.app"],
            "lm-studio" => &["LM Studio.app"],
            "msty" => &["Msty.app", "AnythingLLM.app", "Jan.app"],
            "tradingview" => &["TradingView.app"],
            _ => return None,
        };
        let mut dirs = vec![PathBuf::from("/Applications")];
        if !home.is_empty() {
            dirs.push(Path::new(&home).join("Applications"));
        }
        for bundle in bundles {
            for d in &dirs {
                let app_dir = d.join(bundle);
                if app_dir.is_dir()
                    && let Ok(exe) = resolve_app_executable_path(&app_dir.display().to_string())
                    && exe.is_file()
                {
                    return Some((exe, app_dir.display().to_string()));
                }
            }
        }
        None
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = app_id;
        None
    }
}

/// Inspects a user-picked executable / `.app` bundle on disk and auto-detects its safest launch
/// strategy so non-Chromium binaries NEVER crash with unknown `--proxy-server` flags.
pub fn inspect_executable_path(raw_path: &str) -> Result<InspectedExecutableInfo> {
    let trimmed = raw_path.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        bail!("路径不能为空 / Executable path cannot be empty");
    }
    let has_sep = trimmed.contains('/') || trimmed.contains('\\');
    let mut resolved = resolve_app_executable_path(trimmed)?;
    let mut exists = resolved.is_file();
    if !exists && !has_sep && let Some((cli_exe, _)) = find_cli_on_path(trimmed) {
        resolved = cli_exe;
        exists = true;
    }
    let input_p = Path::new(trimmed);
    let display_name = input_p
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Custom Client")
        .to_owned();

    let mut process_names = Vec::new();
    if let Some(stem) = input_p.file_stem().and_then(|s| s.to_str())
        && !stem.trim().is_empty()
    {
        process_names.push(stem.trim().to_ascii_lowercase());
    }
    if let Some(stem) = resolved.file_stem().and_then(|s| s.to_str())
        && !stem.trim().is_empty()
    {
        let low = stem.trim().to_ascii_lowercase();
        if !process_names.contains(&low) {
            process_names.push(low);
        }
    }

    let ext_low = resolved
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let detected_strategy = if matches!(ext_low.as_str(), "cmd" | "bat" | "sh")
        || (!has_sep && exists && resolved.parent().is_some())
    {
        AiLaunchStrategy::TerminalCli
    } else if let Some(parent) = resolved.parent() {
        let is_mac_electron = input_p
            .join("Contents")
            .join("Frameworks")
            .join("Electron Framework.framework")
            .is_dir()
            || parent
                .join("..")
                .join("Frameworks")
                .join("Electron Framework.framework")
                .is_dir();
        let is_win_electron = parent.join("chrome_100_percent.pak").is_file()
            || parent.join("resources").join("app.asar").is_file()
            || parent.join("resources").join("electron.asar").is_file();
        let is_webview2 = parent.join("WebView2Loader.dll").is_file() && !is_win_electron;
        let is_jvm = parent.join("..").join("jbr").is_dir() || parent.join("jbr").is_dir();

        if is_mac_electron || is_win_electron {
            AiLaunchStrategy::ElectronChromium
        } else if is_webview2 {
            AiLaunchStrategy::TauriWebview
        } else if is_jvm {
            AiLaunchStrategy::JvmIde
        } else {
            AiLaunchStrategy::NativeEnvOnly
        }
    } else {
        AiLaunchStrategy::NativeEnvOnly
    };

    Ok(InspectedExecutableInfo {
        input_path: trimmed.to_owned(),
        resolved_executable: resolved.display().to_string(),
        display_name,
        process_names,
        detected_strategy,
        exists,
    })
}

/// Zero-dependency OS native file picker returning selected executable / `.app` bundle info.
pub fn pick_ai_client_executable() -> Result<Option<InspectedExecutableInfo>> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Sta",
                "-WindowStyle",
                "Hidden",
                "-Command",
                "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = 'Select AI Client Executable'; $d.Filter = 'Applications (*.exe;*.cmd;*.bat)|*.exe;*.cmd;*.bat|All Files (*.*)|*.*'; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.FileName) }",
            ])
            .output()
            .context("无法打开系统文件选择框")?;
        let picked = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if picked.is_empty() {
            return Ok(None);
        }
        inspect_executable_path(&picked).map(Some)
    }

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("osascript")
            .args([
                "-e",
                "POSIX path of (choose file with prompt \"Select AI Client (.app or executable)\" default location (path to applications folder))",
            ])
            .output()
            .context("无法打开 macOS 文件选择框")?;
        if !out.status.success() {
            return Ok(None);
        }
        let picked = String::from_utf8_lossy(&out.stdout)
            .trim()
            .trim_end_matches('/')
            .to_owned();
        if picked.is_empty() {
            return Ok(None);
        }
        inspect_executable_path(&picked).map(Some)
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let out = Command::new("zenity")
            .args(["--file-selection", "--title=Select AI Client Executable"])
            .output();
        let Ok(out) = out else {
            bail!("当前环境未安装 zenity，请直接手动粘贴可执行文件路径");
        };
        if !out.status.success() {
            return Ok(None);
        }
        let picked = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if picked.is_empty() {
            return Ok(None);
        }
        inspect_executable_path(&picked).map(Some)
    }
}

pub fn discover_installed_ai_apps_with_config(cfg: &StudioConfig) -> Vec<InstalledAiApp> {
    let codex_hint = read_codex_sandbox_hint();
    let mut out = Vec::with_capacity(BUILTIN_AI_CLIENT_SPECS.len() + cfg.custom_ai_clients.len());

    for spec in BUILTIN_AI_CLIENT_SPECS {
        let override_path = cfg
            .ai_client_paths
            .get(spec.app_id)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let (detected, executable, display_path, is_path_overridden) =
            if let Some(ov) = override_path {
                match resolve_app_executable_path(ov) {
                    Ok(exe) => (exe.is_file(), exe.display().to_string(), ov.to_owned(), true),
                    Err(_) => (false, String::new(), ov.to_owned(), true),
                }
            } else if let Some((exe, disp)) = find_ai_app_executable(spec.app_id) {
                (true, exe.display().to_string(), disp, false)
            } else {
                (false, String::new(), String::new(), false)
            };

        let ide_info = ide_settings_json_path_for_kind(&spec.ide_proxy_kind.to_model());
        let ide_proxy_value = ide_info
            .as_ref()
            .and_then(|(p, key)| read_ide_proxy_key(p, key));
        let sandbox_hint = if matches!(spec.app_id, "codex-desktop" | "codex-cli") {
            codex_hint.clone()
        } else {
            None
        };

        out.push(InstalledAiApp {
            app_id: spec.app_id.to_owned(),
            name: spec.name.to_owned(),
            executable,
            display_path,
            supports_ide_settings: spec.ide_proxy_kind.supports_ide_settings(),
            ide_proxy_configured: ide_proxy_value.is_some(),
            ide_proxy_value,
            category: spec.category,
            launch_strategy: spec.launch_strategy,
            detected,
            is_custom: false,
            is_path_overridden,
            process_names: spec.match_stems.iter().map(|s| (*s).to_owned()).collect(),
            associated_domains: spec
                .associated_domains
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            extra_args: spec
                .default_extra_args
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            working_dir: None,
            sandbox_hint,
        });
    }

    for custom in cfg.custom_ai_clients.iter().filter(|c| c.enabled) {
        let (detected, executable) = if custom.launch_strategy == AiLaunchStrategy::TerminalCli {
            if let Some((exe, _)) = find_cli_on_path(&custom.executable_path) {
                (true, exe.display().to_string())
            } else {
                let p = Path::new(custom.executable_path.trim());
                (p.is_file(), custom.executable_path.trim().to_owned())
            }
        } else {
            match resolve_app_executable_path(&custom.executable_path) {
                Ok(exe) => (exe.is_file(), exe.display().to_string()),
                Err(_) => (false, custom.executable_path.trim().to_owned()),
            }
        };
        let ide_info = ide_settings_json_path_for_kind(&custom.ide_proxy_kind);
        let ide_proxy_value = ide_info
            .as_ref()
            .and_then(|(p, key)| read_ide_proxy_key(p, key));
        out.push(InstalledAiApp {
            app_id: custom.id.clone(),
            name: custom.name.clone(),
            executable,
            display_path: custom.executable_path.clone(),
            supports_ide_settings: ide_info.is_some(),
            ide_proxy_configured: ide_proxy_value.is_some(),
            ide_proxy_value,
            category: custom.category,
            launch_strategy: custom.launch_strategy,
            detected,
            is_custom: true,
            is_path_overridden: false,
            process_names: custom.process_names.clone(),
            associated_domains: custom.associated_domains.clone(),
            extra_args: custom.extra_args.clone(),
            working_dir: custom.working_dir.clone(),
            sandbox_hint: None,
        });
    }

    out
}

#[allow(dead_code)]
pub fn discover_installed_ai_apps() -> Vec<InstalledAiApp> {
    discover_installed_ai_apps_with_config(&StudioConfig::default())
}

fn apply_common_proxy_env(
    cmd: &mut Command,
    proxy_http: &str,
    proxy_socks: &str,
    app_id: &str,
    strategy: AiLaunchStrategy,
    eff_port: u16,
) {
    cmd.env("HTTP_PROXY", proxy_http)
        .env("HTTPS_PROXY", proxy_http)
        .env("ALL_PROXY", proxy_socks)
        .env("http_proxy", proxy_http)
        .env("https_proxy", proxy_http)
        .env("all_proxy", proxy_socks)
        .env("NODE_USE_ENV_PROXY", "1")
        .env("NO_PROXY", "127.0.0.1,localhost,::1,[::1]")
        .env("no_proxy", "127.0.0.1,localhost,::1,[::1]")
        .env("PI_PROXY_URL", proxy_http);
    let _ = app_id;
    match strategy {
        AiLaunchStrategy::TauriWebview => {
            cmd.env(
                "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
                format!("--proxy-server={proxy_http}"),
            );
        }
        AiLaunchStrategy::JvmIde => {
            let jvm_flags = format!(
                "-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort={eff_port} -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort={eff_port} -Dhttp.nonProxyHosts=localhost|127.0.0.1"
            );
            let next = match std::env::var("JAVA_TOOL_OPTIONS") {
                Ok(existing) if !existing.trim().is_empty() => format!("{existing} {jvm_flags}"),
                _ => jvm_flags,
            };
            cmd.env("JAVA_TOOL_OPTIONS", next);
        }
        _ => {}
    }
}

/// Launches an AI desktop app, IDE, finance terminal, or interactive CLI coding agent using its
/// runtime-safe `AiLaunchStrategy` (NEVER passing `--proxy-server` to non-Chromium binaries!).
pub fn launch_ai_client_with_strategy(
    app: &InstalledAiApp,
    line_name: &str,
    eff_port: u16,
) -> Result<(Option<u32>, String)> {
    let proxy_http = format!("http://127.0.0.1:{eff_port}");
    let proxy_socks = format!("socks5h://127.0.0.1:{eff_port}");

    if app.launch_strategy == AiLaunchStrategy::TerminalCli {
        let cli_bin = if !app.executable.trim().is_empty() {
            app.executable.trim()
        } else if let Some(spec) = find_builtin_ai_spec(&app.app_id) {
            spec.cli_command.unwrap_or(app.app_id.as_str())
        } else {
            app.display_path.trim()
        };
        let cwd = app
            .working_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        if let Some(dir) = &cwd
            && !dir.is_dir()
        {
            bail!("工作目录不存在: {}", dir.display());
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
            // Static PowerShell script reading strictly from env vars so smart quotes (‘/’) or
            // arbitrary characters in app names, paths, or extra args can never break syntax.
            const PS_SCRIPT: &str = r#"$extra = @(); $cnt = [int]$env:ANCHOR_IP_ARG_COUNT; for ($i = 0; $i -lt $cnt; $i++) { $extra += [Environment]::GetEnvironmentVariable("ANCHOR_IP_ARG_$i") }; Write-Host "[AnchorIP Studio] Line: $env:ANCHOR_IP_LINE | Port: 127.0.0.1:$env:ANCHOR_IP_PORT | Start: $env:ANCHOR_IP_CLIENT_NAME" -ForegroundColor Green; & $env:ANCHOR_IP_CLI_BIN @extra"#;
            let mut cmd = Command::new("powershell.exe");
            cmd.creation_flags(CREATE_NEW_CONSOLE);
            cmd.args(["-NoLogo", "-NoExit", "-Command", PS_SCRIPT]);
            if let Some(dir) = &cwd {
                cmd.current_dir(dir);
            }
            apply_common_proxy_env(
                &mut cmd,
                &proxy_http,
                &proxy_socks,
                &app.app_id,
                AiLaunchStrategy::TerminalCli,
                eff_port,
            );
            cmd.env("ANCHOR_IP_LINE", line_name)
                .env("ANCHOR_IP_PORT", eff_port.to_string())
                .env("ANCHOR_IP_CLIENT_NAME", &app.name)
                .env("ANCHOR_IP_CLI_BIN", cli_bin)
                .env("ANCHOR_IP_ARG_COUNT", app.extra_args.len().to_string());
            for (idx, arg) in app.extra_args.iter().enumerate() {
                cmd.env(format!("ANCHOR_IP_ARG_{idx}"), arg);
            }
            let child = cmd.spawn().context("启动固定 IP CLI 终端失败")?;
            return Ok((
                Some(child.id()),
                format!(
                    "已在专属固定 IP 终端启动 {}（PID {} -> :{}，含 NODE_USE_ENV_PROXY=1）",
                    app.name,
                    child.id(),
                    eff_port
                ),
            ));
        }

        #[cfg(not(windows))]
        {
            let sh_esc = |s: &str| s.replace('\'', "'\\''");
            let cd_line = cwd
                .as_ref()
                .map(|d| format!("cd '{}'\n", sh_esc(&d.display().to_string())))
                .unwrap_or_default();
            let args_sh = app
                .extra_args
                .iter()
                .map(|a| format!("'{}'", sh_esc(a)))
                .collect::<Vec<_>>()
                .join(" ");
            let pi_line = format!("export PI_PROXY_URL='{}'\n", sh_esc(&proxy_http));
            let run_cmd = if args_sh.is_empty() {
                format!("'{}'", sh_esc(cli_bin))
            } else {
                format!("'{}' {args_sh}", sh_esc(cli_bin))
            };
            let script = format!(
                "#!/bin/sh\n\
                 export HTTP_PROXY='{p_http}' HTTPS_PROXY='{p_http}' ALL_PROXY='{p_socks}' \
                 http_proxy='{p_http}' https_proxy='{p_http}' all_proxy='{p_socks}' \
                 NODE_USE_ENV_PROXY='1' \
                 NO_PROXY='127.0.0.1,localhost,::1,[::1]' no_proxy='127.0.0.1,localhost,::1,[::1]' \
                 ANCHOR_IP_LINE='{line}' ANCHOR_IP_PORT='{port}'\n\
                 {pi_line}{cd_line}\
                 printf '[AnchorIP Studio] 专线: %s (:%s) | %s\\n' '{line}' '{port}' '{name}'\n\
                 {run_cmd}\nexec \"${{SHELL:-/bin/sh}}\"\n",
                p_http = sh_esc(&proxy_http),
                p_socks = sh_esc(&proxy_socks),
                line = sh_esc(line_name),
                port = eff_port,
                name = sh_esc(&app.name),
            );
            let safe_id: String = app
                .app_id
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
                .collect();
            let path = profiles_dir()?.join(format!("cli_{safe_id}.command"));
            fs::write(&path, script)?;
            let _ = Command::new("chmod").arg("+x").arg(&path).status();
            #[cfg(target_os = "macos")]
            let child = Command::new("open").arg(&path).spawn()?;
            #[cfg(not(target_os = "macos"))]
            let child = {
                let mut launched = None;
                for (term, flag) in [
                    ("x-terminal-emulator", "-e"),
                    ("gnome-terminal", "--"),
                    ("konsole", "-e"),
                    ("xfce4-terminal", "-x"),
                ] {
                    if let Ok(c) = Command::new(term).arg(flag).arg(&path).spawn() {
                        launched = Some(c);
                        break;
                    }
                }
                launched.ok_or_else(|| anyhow::anyhow!("未找到系统终端模拟器，请直接运行 {}", path.display()))?
            };
            return Ok((
                Some(child.id()),
                format!("已在专属固定 IP 终端启动 {}（:{}）", app.name, eff_port),
            ));
        }
    }

    let raw_exe = if !app.executable.trim().is_empty() {
        app.executable.trim()
    } else {
        app.display_path.trim()
    };
    let resolved_exe = resolve_app_executable_path(raw_exe)?;
    let mut cmd = Command::new(&resolved_exe);
    if let Some(dir) = app
        .working_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !Path::new(dir).is_dir() {
            bail!("工作目录不存在: {dir}");
        }
        cmd.current_dir(dir);
    }
    apply_common_proxy_env(
        &mut cmd,
        &proxy_http,
        &proxy_socks,
        &app.app_id,
        app.launch_strategy,
        eff_port,
    );
    if app.launch_strategy == AiLaunchStrategy::ElectronChromium {
        cmd.arg(format!("--proxy-server={proxy_http}"));
    }
    for arg in &app.extra_args {
        if !arg.trim().is_empty() {
            cmd.arg(arg.trim());
        }
    }
    let child = cmd
        .spawn()
        .with_context(|| format!("启动 {} 失败: {}", app.name, resolved_exe.display()))?;
    let strat_note = match app.launch_strategy {
        AiLaunchStrategy::ElectronChromium => "环境变量 + --proxy-server",
        AiLaunchStrategy::TauriWebview => "环境变量 + WebView2 代理",
        AiLaunchStrategy::JvmIde => "环境变量 + JVM 代理",
        AiLaunchStrategy::NativeEnvOnly => "纯净环境变量（未传 Chromium 参数）",
        AiLaunchStrategy::TerminalCli => "交互式终端",
    };
    Ok((
        Some(child.id()),
        format!(
            "已通过固定通道 :{} 启动 {}（PID {} · {}）",
            eff_port,
            app.name,
            child.id(),
            strat_note
        ),
    ))
}

fn detect_default_app_command(preset_id: Option<&str>) -> Option<String> {
    let app_id = preset_id?;
    find_ai_app_executable(app_id).map(|(exe, _)| exe.display().to_string())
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

            let preset_spec = ws.preset_id.as_deref().and_then(find_builtin_ai_spec);
            let explicit_cmd = ws
                .app_command
                .as_deref()
                .map(|s| s.trim().trim_matches('"').trim_matches('\''))
                .filter(|s| !s.is_empty());
            let cli_cmd_str = explicit_cmd.or_else(|| preset_spec.and_then(|s| s.cli_command));
            let cli_extra_args: Vec<String> = preset_spec
                .map(|s| {
                    s.default_extra_args
                        .iter()
                        .map(|a| (*a).to_owned())
                        .collect()
                })
                .unwrap_or_default();
            let resolved_cli_bin = cli_cmd_str.and_then(|name| {
                if let Some((exe, _)) = find_cli_on_path(name) {
                    Some(exe.display().to_string())
                } else if Path::new(name).is_file() {
                    Some(name.to_owned())
                } else {
                    None
                }
            });

            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;

                // Spawn powershell.exe directly in a dedicated console window without cmd.exe `/C start`,
                // reading CLI binary & extra args strictly from env vars to eliminate shell injection.
                const PS_TERM_SCRIPT: &str = r#"Write-Host "[AnchorIP Studio] 专线: $env:ANCHOR_IP_LINE | 端口: 127.0.0.1:$env:ANCHOR_IP_PORT" -ForegroundColor Green; if ($env:ANCHOR_IP_CLI_BIN) { $extra = @(); $cnt = [int]$env:ANCHOR_IP_ARG_COUNT; for ($i = 0; $i -lt $cnt; $i++) { $extra += [Environment]::GetEnvironmentVariable("ANCHOR_IP_ARG_$i") }; Write-Host "[AnchorIP Studio] 启动: $env:ANCHOR_IP_CLI_BIN $($extra -join ' ')" -ForegroundColor Cyan; & $env:ANCHOR_IP_CLI_BIN @extra } elseif ($env:ANCHOR_IP_CLI_HINT) { Write-Host "[AnchorIP Studio] 环境变量已就绪（含 NODE_USE_ENV_PROXY=1 / PI_PROXY_URL），未检测到命令: $env:ANCHOR_IP_CLI_HINT" -ForegroundColor Yellow }"#;
                let mut cmd = Command::new("powershell.exe");
                cmd.creation_flags(CREATE_NEW_CONSOLE);
                cmd.args(["-NoLogo", "-NoExit", "-Command", PS_TERM_SCRIPT]);
                if let Some(dir) = &cwd {
                    cmd.current_dir(dir);
                }
                apply_common_proxy_env(
                    &mut cmd,
                    &proxy_http,
                    &proxy_socks,
                    ws.preset_id.as_deref().unwrap_or(""),
                    AiLaunchStrategy::TerminalCli,
                    eff_port,
                );
                cmd.env("ANCHOR_IP_LINE", &line.name)
                    .env("ANCHOR_IP_PORT", eff_port.to_string())
                    .env("ANCHOR_IP_ARG_COUNT", cli_extra_args.len().to_string());
                if let Some(ref bin) = resolved_cli_bin {
                    cmd.env("ANCHOR_IP_CLI_BIN", bin);
                    for (idx, arg) in cli_extra_args.iter().enumerate() {
                        cmd.env(format!("ANCHOR_IP_ARG_{idx}"), arg);
                    }
                } else if let Some(hint) = cli_cmd_str {
                    cmd.env("ANCHOR_IP_CLI_HINT", hint);
                }
                let child = cmd.spawn().context("启动独立终端失败")?;
                let launched_note = if let Some(hint) = resolved_cli_bin.as_deref().or(cli_cmd_str) {
                    if resolved_cli_bin.is_some() {
                        format!("并拉起 {hint}")
                    } else {
                        format!("（未检测到 {hint}，已注入环境变量待手动运行）")
                    }
                } else {
                    String::new()
                };
                Ok((
                    Some(child.id()),
                    format!(
                        "已打开专属固定 IP 终端（PID {}，已自动注入 HTTP_PROXY / ALL_PROXY / PI_PROXY_URL -> :{}{}）",
                        child.id(),
                        eff_port,
                        launched_note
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
                let launch_line = if let Some(ref bin) = resolved_cli_bin {
                    let args_sh = cli_extra_args
                        .iter()
                        .map(|a| format!("'{}'", sh_esc(a)))
                        .collect::<Vec<_>>()
                        .join(" ");
                    if args_sh.is_empty() {
                        format!("'{}'\n", sh_esc(bin))
                    } else {
                        format!("'{}' {args_sh}\n", sh_esc(bin))
                    }
                } else if let Some(hint) = cli_cmd_str {
                    format!(
                        "printf '[AnchorIP Studio] 未检测到命令: %s（环境变量已就绪）\\n' '{}'\n",
                        sh_esc(hint)
                    )
                } else {
                    String::new()
                };
                let script = format!(
                    "#!/bin/sh\n\
                     export HTTP_PROXY='{p_http}' HTTPS_PROXY='{p_http}' ALL_PROXY='{p_socks}' \
                     http_proxy='{p_http}' https_proxy='{p_http}' all_proxy='{p_socks}' \
                     NODE_USE_ENV_PROXY='1' PI_PROXY_URL='{p_http}' \
                     NO_PROXY='127.0.0.1,localhost,::1,[::1]' no_proxy='127.0.0.1,localhost,::1,[::1]' \
                     ANCHOR_IP_LINE='{name}' ANCHOR_IP_PORT='{port}'\n\
                     {cd_line}\
                     printf '[AnchorIP Studio] 专线: %s (:%s)\\n' '{name}' '{port}'\n\
                     {launch_line}exec \"${{SHELL:-/bin/sh}}\"\n",
                    p_http = sh_esc(&proxy_http),
                    p_socks = sh_esc(&proxy_socks),
                    name = sh_esc(&line.name),
                    port = eff_port,
                    cd_line = cd_line,
                    launch_line = launch_line,
                );
                let path = profiles_dir()?.join(format!("{}.command", ws.id));
                fs::write(&path, script)?;
                let _ = Command::new("chmod").arg("+x").arg(&path).status();
                let child = Command::new("open").arg(&path).spawn()?;
                Ok((Some(child.id()), format!("已打开专属终端（:{}）", eff_port)))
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

            let resolved_exe = resolve_app_executable_path(exe)?;
            let strategy = inspect_executable_path(exe)
                .map(|i| i.detected_strategy)
                .unwrap_or(AiLaunchStrategy::NativeEnvOnly);
            let mut cmd = Command::new(&resolved_exe);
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
            apply_common_proxy_env(
                &mut cmd,
                &proxy_http,
                &proxy_socks,
                ws.preset_id.as_deref().unwrap_or(""),
                strategy,
                eff_port,
            );
            // SAFETY INVARIANT: Only pass `--proxy-server` to verified Electron/Chromium apps!
            if strategy == AiLaunchStrategy::ElectronChromium {
                cmd.arg(format!("--proxy-server={proxy_http}"));
            }
            let child = cmd
                .spawn()
                .with_context(|| format!("启动应用失败: {}", resolved_exe.display()))?;
            Ok((
                Some(child.id()),
                format!(
                    "已通过固定专线 :{} 启动应用（PID {}，所有子进程将自动继承代理环境变量）",
                    eff_port,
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

        const PS_SHORTCUT: &str = r#"$ws = New-Object -ComObject WScript.Shell; $sc = $ws.CreateShortcut($env:ANCHOR_IP_LNK_PATH); $sc.TargetPath = $env:ANCHOR_IP_TARGET_EXE; $sc.Arguments = $env:ANCHOR_IP_TARGET_ARGS; $sc.IconLocation = $env:ANCHOR_IP_ICON_LOC; $sc.Description = "AnchorIP Studio Fail-Closed Workspace ($env:ANCHOR_IP_LINE_NAME)"; $sc.Save()"#;

        let status = Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", PS_SHORTCUT])
            .env("ANCHOR_IP_LNK_PATH", lnk_path.display().to_string())
            .env("ANCHOR_IP_TARGET_EXE", &target_path)
            .env("ANCHOR_IP_TARGET_ARGS", &args)
            .env("ANCHOR_IP_ICON_LOC", &icon_location)
            .env("ANCHOR_IP_LINE_NAME", &line.name)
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

    #[test]
    fn resolves_macos_app_bundle_to_inner_binary() {
        let tmp = std::env::temp_dir().join(format!("anchor_app_bundle_{}", uuid::Uuid::new_v4().simple()));
        let bundle = tmp.join("Antigravity.app");
        let macos_bin = bundle.join("Contents/MacOS/Antigravity");
        fs::create_dir_all(macos_bin.parent().unwrap()).unwrap();
        fs::write(&macos_bin, b"binary").unwrap();

        let resolved = resolve_app_executable_path(&bundle.display().to_string()).unwrap();
        assert_eq!(resolved, macos_bin);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ide_http_proxy_round_trips_and_refuses_jsonc_corruption() {
        let tmp = std::env::temp_dir().join(format!("anchor_ide_cfg_{}", uuid::Uuid::new_v4().simple()));
        let settings = tmp.join("User/settings.json");

        // Create -> set -> clear
        update_ide_http_proxy(&settings, Some("http://127.0.0.1:18100")).unwrap();
        assert_eq!(
            read_ide_proxy_key(&settings, "http.proxy").as_deref(),
            Some("http://127.0.0.1:18100")
        );
        update_ide_http_proxy(&settings, None).unwrap();
        assert_eq!(read_ide_proxy_key(&settings, "http.proxy"), None);

        // Preserve unrelated keys
        fs::write(&settings, r#"{"editor.fontSize":14,"workbench.colorTheme":"Dark"}"#).unwrap();
        update_ide_http_proxy(&settings, Some("http://127.0.0.1:18101")).unwrap();
        let saved: serde_json::Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(saved["editor.fontSize"], 14);
        assert_eq!(saved["http.proxy"], "http://127.0.0.1:18101");

        // Comment-preserving JSONC edit works cleanly on Zed/VS Code settings with `//` comments
        let jsonc = "{\n  // user comment\n  \"editor.fontSize\": 15,\n}\n";
        fs::write(&settings, jsonc).unwrap();
        update_ide_http_proxy(&settings, Some("http://127.0.0.1:18100")).unwrap();
        let after_add = fs::read_to_string(&settings).unwrap();
        assert!(after_add.contains("// user comment"), "comment must be preserved");
        assert_eq!(
            read_ide_proxy_key(&settings, "http.proxy").as_deref(),
            Some("http://127.0.0.1:18100")
        );
        update_ide_http_proxy(&settings, None).unwrap();
        let after_rm = fs::read_to_string(&settings).unwrap();
        assert!(after_rm.contains("// user comment"), "comment must remain after removal");
        assert_eq!(read_ide_proxy_key(&settings, "http.proxy"), None);

        // Info.plist CFBundleExecutable extraction picks main IDE binary over helper binaries
        let plist = "<plist><dict><key>CFBundleExecutable</key><string>idea</string></dict></plist>";
        assert_eq!(extract_plist_bundle_executable(plist).as_deref(), Some("idea"));

        // validate_ide_proxy_kind rejects traversal, AnchorIPStudio config, and arbitrary keys
        assert!(validate_ide_proxy_kind(&IdeProxyConfigKind::VscodeSettingsJson {
            folder: "../AnchorIPStudio".to_owned(),
        }).is_err());
        assert!(validate_ide_proxy_kind(&IdeProxyConfigKind::CustomJsonKey {
            settings_path: tmp.join("AnchorIPStudio/config.json").display().to_string(),
            json_key: "http.proxy".to_owned(),
        }).is_err());
        assert!(validate_ide_proxy_kind(&IdeProxyConfigKind::CustomJsonKey {
            settings_path: tmp.join("app/settings.json").display().to_string(),
            json_key: "apiToken".to_owned(),
        }).is_err());

        // Zed uses top-level "proxy" key
        let zed_settings = tmp.join("zed/settings.json");
        update_ide_json_proxy_key(&zed_settings, "proxy", Some("http://127.0.0.1:18100")).unwrap();
        assert_eq!(
            read_ide_proxy_key(&zed_settings, "proxy").as_deref(),
            Some("http://127.0.0.1:18100")
        );
        update_ide_json_proxy_key(&zed_settings, "proxy", None).unwrap();
        assert_eq!(read_ide_proxy_key(&zed_settings, "proxy"), None);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inspect_executable_detects_strategy_without_crashing_non_chromium() {
        let tmp = std::env::temp_dir().join(format!(
            "anchor_inspect_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let electron_dir = tmp.join("my-electron");
        fs::create_dir_all(electron_dir.join("resources")).unwrap();
        let electron_exe = electron_dir.join("MyElectron.exe");
        fs::write(&electron_exe, b"mz").unwrap();
        fs::write(electron_dir.join("resources/app.asar"), b"asar").unwrap();
        let e_info = inspect_executable_path(&electron_exe.display().to_string()).unwrap();
        assert!(e_info.exists);
        assert_eq!(e_info.detected_strategy, AiLaunchStrategy::ElectronChromium);

        let native_dir = tmp.join("my-native");
        fs::create_dir_all(&native_dir).unwrap();
        let native_exe = native_dir.join("mytool.exe");
        fs::write(&native_exe, b"mz").unwrap();
        let n_info = inspect_executable_path(&native_exe.display().to_string()).unwrap();
        assert!(n_info.exists);
        assert_eq!(n_info.detected_strategy, AiLaunchStrategy::NativeEnvOnly);

        let _ = fs::remove_dir_all(&tmp);
    }
}
