<div align="center">

# ⚓ AnchorIP Studio — Fixed Residential IP Workbench & AI Agent Proxy Sandbox

**One Machine. Locked Static Residential IPs for Claude, ChatGPT, Cursor, Autonomous AI Agents (MCP / Playwright / OpenClaw), TikTok Shop, Amazon & Antidetect Matrices.**

100% Clean-Room Rust · Zero VPN Core · Windows installer with WebView2 bootstrapper · **`:18100`** Single-Port Smart Router · **Fail-Closed** `<1ms` Kill-Switch · **Community ASN Radar** · **Per-Lease AI Sandbox**

[![Release](https://img.shields.io/github/v/release/caseyjie-create/anchorip-studio?label=Download&color=2563eb)](https://anchor-ip.cc/en/download/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20macOS%20(ARM64%20%2F%20x64)-0f172a)](#quick-start-60-seconds)
[![Windows installer](https://img.shields.io/badge/Windows%20x64-WebView2%20bootstrapper-059669)](#10-dimension-architecture-comparison)
[![AI Agent Ready](https://img.shields.io/badge/AI%20Agent-MCP%20%2B%20CDP%20%2B%20CLI-7c3aed)](#4-ai-agent-local-identity-foundation)
[![Zero VPN Core](https://img.shields.io/badge/Architecture-Zero%20VPN%20Core%20%7C%20Zero%20SysProxy%20Hijack-0ea5e9)](#security-privacy--license)
[![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0-64748b)](./LICENSE)

⬇️ **[⚡ Windows x64 (v1.3.6)](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_x64-setup.exe)** · **[🍎 macOS Apple Silicon (v1.3.6)](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_aarch64.dmg)** · **[💻 macOS Intel (v1.3.6)](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_x64.dmg)** · **[Extensions, release notes and SHA-256](https://github.com/caseyjie-create/anchorip-studio/releases/tag/v1.3.6)**

🍺 **macOS 1-Line Install (Homebrew)**: `brew install --cask caseyjie-create/tap/anchorip-studio`

[中文文档](./README.md) · [English](./README_EN.md) · [Website anchor-ip.cc](https://anchor-ip.cc/en/) · [40+ Feature Atlas](https://anchor-ip.cc/en/features/) · [Free Online IP Check](https://anchor-ip.cc/en/check/)

</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/dashboard-en-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/dashboard-en-light.png">
    <img src="./docs/assets/dashboard-en-light.png" alt="AnchorIP Studio v1.3.0 UI 3.5 Global Route Radar, Dual-ISP Purity Scorecard, :18100 Smart Router and AI Agent Lease Workbench">
  </picture>
</p>

> [!TIP]
> **New in v1.3.6** · Expanded to **97 curated site presets** and **28 AI desktop & CLI coding agents** (Codex, OpenCode `--standalone`, Pi Agent `PI_PROXY_URL`, and more); added `+ Add Custom Client` & `+ Custom Site Group` modals, `:18100` Domestic Direct & **Physical NIC TUN/Fake-IP bypass**, 1-click official browser extension store install bar, and **16 anti-leak & routing audit fixes**. [Read the release notes](./CHANGELOG.md) · [Explore all features](https://anchor-ip.cc/en/features/)

---

## 🎯 What Problem Does AnchorIP Studio Solve?

Developers running **Claude / Claude Code / ChatGPT / Cursor**, engineers automating browsers with **Playwright / OpenClaw / browser-use**, and cross-border teams operating **Amazon, TikTok Shop, Stripe, PayPal, and AdsPower / BitBrowser / MoreLogin** matrices face four recurring failures:

1. **Dirty or silently rotating IPs** trigger repeated verifications, CAPTCHA loops, and account bans;
2. **Hand-written Clash/Mihomo YAML proxy chains** break on reloads and **never cut connections when a provider silently swaps your exit IP**;
3. **Sharing your primary residential port with autonomous AI Agents** risks runaway loops burning metered GBs or hitting out-of-scope domains;
4. **Heavy multi-protocol proxy clients** hijack OS system proxies, DNS, or TUN adapters and clash with your existing network tools.

**AnchorIP Studio** is a **100% clean-room Rust + Tauri 2 desktop workbench** for Windows and macOS with **zero VPN/circumvention core and zero OS proxy hijacking**. It inspects existing local proxy ports strictly read-only (or connects directly on overseas networks) and turns any static residential proxy into a verified, Fail-Closed, multi-account & AI-Agent-ready workbench.

---

## 🏗️ End-to-End Architecture

```mermaid
flowchart LR
  subgraph Clients["Apps, Browsers & AI Agents"]
    B["Chrome / Edge / Firefox Extensions"]
    W["Isolated Browsers (Chrome / Camoufox / CloakBrowser)"]
    IDE["Cursor / Safari / CLI / WSL2 / Docker"]
    AI["Claude Code / Playwright / OpenClaw (MCP + CDP)"]
    AD["AdsPower / BitBrowser / MoreLogin / Mobile Wi-Fi"]
  end

  subgraph Studio["AnchorIP Studio (Pure Rust Clean-Room Gateway · Zero OS Proxy Hijack)"]
    SR["Smart Router :18100 (SNI/Host Auto-Dispatch)"]
    PP["Fixed Port Pool :18101+ (Fail-Closed <1ms Cut)"]
    SB["AI Agent Lease Sandbox :18501+ (Allowlist + 16 KiB Cap)"]
    GD["7x24 Exact IP Lock / Bypass Audit / Standby / ASN Radar"]
  end

  subgraph Hops["Standard RFC 1928 SOCKS5 & RFC 9110 HTTP Forwarding"]
    UP["Optional Hop 1: Read-Only Local Gateway (Primary/Backup) or Built-in russh Jump"]
    EX["Locked Static Residential Exit (Dual-ISP A+ · 203.0.113.x)"]
  end

  B --> PP
  W --> PP
  AD --> PP
  IDE --> SR
  AI --> SB
  SR --> PP
  SB --> PP
  GD -. "Drift / Cap Breach <1ms In-Memory Cut" .-> PP
  PP --> UP --> EX
```

---

## 🗺️ Six Core Capability Pillars (40+ Production Features)

| Pillar | Key Capabilities | Core Value |
| --- | --- | --- |
| **1. Single-Port Smart Routing (`:18100`)** | Unified `:18100` HTTP/SOCKS5 Smart Router + WSL2/Docker Bridge · 38 Sites + 16 Apps (incl. Anthropic IPv4 CIDRs) · Rule Recorder · 15m/1h Temp Route · Read-Only Primary/Backup Failover · Pure-Rust `russh` Agentless 3-Hop SSH | Zero-PAC per-site routing for Cursor, Safari, CLI, WSL2 & Docker without touching OS proxies or Clash YAML |
| **2. Fail-Closed Anti-Leak Engine** | Exact IP Lock & Region Lock (`<1ms` in-memory socket cut) · Wake-from-Sleep Re-Probe · 30d SLA Timeline · Global Panic Hotkey · OS Process Bypass Audit · Deep Doctor · Zero-Port Standby Pool In-Place Swaps · Dual-Stack IPv4/IPv6 Guard | Zero silent direct fallback on IP drift, process bypasses, or expired line swaps |
| **3. Purity Inspection & Community ASN Radar** | **50-Proxy Concurrent Batch Pre-Verify** · 5-Point Dual-ISP Score + Dual-Socket Anti-Rotation · **Opt-In Anonymous ASN & Provider Radar** (`k >= 3`) · Per-Hop Latency Waterfall + **SSE Keepalive Benchmark** · Sticky Session Auto-Roller · Streaming Unlock · Redacted PNG Refund Evidence | Spot disguised datacenters and flaky streams before risking real accounts; instant vendor refund proof |
| **4. AI Agent Local Identity Foundation** | Dual-Gate Local MCP (Read-Only Default + Opt-In Allowlisted Orchestration) · Per-Lease `:18501+` Isolated Sandbox · Domain Allowlist · **`<=16 KiB` Hard MB Traffic Cutoff** · Human 2FA/CAPTCHA Handoff · Loopback CDP `:19222+` · Zero-Dep `anchor` CLI | Safely lease locked residential identities to Claude Code, Playwright & OpenClaw with zero leaked credentials |
| **5. Isolated Workspaces & Antidetect Hub** | Chrome / Edge / Brave / Firefox / CloakBrowser / Camoufox · WebRTC Lockdown + Timezone Align · **24h Same-IP/`/24` Cooldown Guard** · **Clean Snapshots & Ephemeral Sandboxes** · **Chrome 127+ Offline Cookie Bridge** · AdsPower / BitBrowser / MoreLogin Sync & Audit | Native free isolation for 3–8 stores; zero-credential sequential port pool (`:18101+`) for 50+ matrices |
| **6. Ops, ROI Cost Control & Mobile Remote** | Heavy-Domain OS Update Bypass · Top-5 Traffic Hogs · Daily MB Kill-Switch (80% / 100%) · Daily/Monthly Ledger · **Expiry & Idle Zombie ROI Ledger** · **1-Click Staggered Scene Routines** · Zero-Knowledge Folder Sync · **Mobile LAN Panel (`:18198`) & Wi-Fi QR Share** | Stop metered residential waste, catch idle subscriptions, and manage lines across PC, Mac & phone |

---

## ✨ Deep Dive Into Every Pillar (UI 3.5 Live Captures)

<details open>
<summary><strong>1. Single-Port <code>:18100</code> Smart Router &amp; Zero-Conflict Read-Only Coexistence</strong></summary>

- **Unified Smart Router (`127.0.0.1:18100`)**: Single mixed HTTP + SOCKS5 port inspects TLS SNI / Host and routes matched domains to their assigned static residential lines while sending everyday traffic through your normal path—strictly enforcing **Fail-Closed refusal** if a matched line is paused or drifted;
- **WSL2 & Docker Bridge**: Automatically detects local WSL2 virtual subnets and generates 1-click Bash / PowerShell / `host.docker.internal:18100` snippets scoped strictly to loopback and virtual bridge subnets;
- **97 Curated Sites + 25 Desktop Apps**: Full **Claude / Anthropic** coverage including official inbound IPv4 CIDRs (`160.79.104.0/23`, `153.61.224.0/22`), Domain Rule Recorder, 15m/1h Temporary Domain Overrides, Custom Site Groups, and cloud + local JSON hot-reload;
- **Read-Only Coexistence + Built-in `russh` Agentless 3-Hop**: Auto-detects **Clash Verge Rev, Mihomo, ClashX, FlClash, v2rayN, Surge, or Sing-box** strictly read-only with Primary/Backup 40ms failover, or run 3-hop IP-whitelist routing via built-in pure-Rust `russh` direct-tcpip tunneling without installing anything on your VPS.

<p align="center">
  <img src="./docs/assets/routing-light.png" alt="AnchorIP Studio UI 3.5 :18100 Smart Router and 38 curated site checklist">
</p>

</details>

<details open>
<summary><strong>2. 50-Proxy Batch Pre-Verify, Community ASN Radar &amp; Sticky Session Auto-Roller</strong></summary>

- **50-Proxy Concurrent Pre-Verify**: Paste `socks5://`, `http://`, or `ip:port:user:pass` lists to verify Dual-ISP authenticity, risk flags, and dual-socket anti-rotation before saving—keep top A/A+ exits on active ports and store clean backups in your zero-port **Standby Pool**;
- **Community ASN & Provider Reputation Radar**: View anonymized real-world A/A+ rates and Claude / ChatGPT / Amazon / TikTok / Stripe pass rates right inside the inspector and directory (`k >= 3` privacy threshold; zero public IPs or credentials ever uploaded);
- **Per-Hop Latency Waterfall + SSE Streaming Benchmark**: Pinpoint hop bottlenecks and validate 10/10 SSE streaming frames for long Claude Code / Cursor generations, plus Core-6 + Netflix/Disney+/YouTube reachability;
- **Sticky Auto-Roller & Redacted PNG Refund Evidence**: Auto-detect `-session-xxx` templates and roll sticky residential proxies until landing a non-colliding A/A+ exit, or export timestamped redacted PNG evidence sheets for fast vendor replacements.

<p align="center">
  <img src="./docs/assets/pool-light.png" alt="AnchorIP Studio UI 3.5 Fixed IP Pool with Community ASN Radar and 5-point Dual-ISP purity inspector">
</p>

</details>

<details>
<summary><strong>3. AI Agent Local Identity Foundation (MCP + Playwright / OpenClaw Sandbox)</strong></summary>

- **Dual-Gate Local MCP Server**: 1-click setup for **Claude Code & Cursor**. Strictly Read-Only by default; Workspace Orchestration requires explicit user opt-in plus per-workspace allowlist checkboxes—and **never exposes raw proxy passwords, API tokens, or webhooks to any LLM**;
- **Per-Lease Isolated Proxy Sandbox (`:18501+`)**: Each Agent lease spawns its own ephemeral loopback proxy enforcing a per-lease domain allowlist, TTL expiry, and **`<=16 KiB` hard MB traffic cutoff**—terminating runaway Agents without disturbing your primary `:18101` ports;
- **Human-in-the-Loop 2FA Handoff**: When an Agent hits SMS/2FA or a security check, UI 3.5 highlights a Human Handoff action; solve it directly in the isolated browser window and click Resume to continue seamlessly;
- **Loopback CDP (`:19222+`) & `anchor` CLI**: Native integration with Playwright, OpenClaw, browser-use, Puppeteer, and project-level `anchor run -- claude` Fail-Closed preflight checks.

<p align="center">
  <img src="./docs/assets/workspaces-light.png" alt="AnchorIP Studio UI 3.5 Isolated Workspaces with Live AI Agent Lease Banner and Scene Routines">
</p>

</details>

<details>
<summary><strong>4. Fail-Closed Physical Anti-Leak, OS Process Bypass Audit &amp; Metered Traffic Guard</strong></summary>

- **Sub-Millisecond Kill-Switch & Panic Hotkey**: Exact IP Lock / Region Lock + instant wake-from-sleep re-probe severs active TCP sockets in `<1ms` on exit drift; Global Panic Hotkey cuts every line and Agent lease instantly;
- **OS Process Bypass Audit & Deep Doctor**: Cross-checks live OS TCP socket tables to confirm bound apps (`chrome.exe`, `Cursor.exe`, `claude`, `AdsPower.exe`) aren't bypassing fixed ports, and scans shell env var conflicts in 1 click;
- **Metered Residential Bandwidth Guard**: Automatic heavy-domain OS/browser update bypass, Top-5 Traffic Hogs catch, per-line daily MB caps (80% warning / 100% auto-pause), and Daily/Monthly Traffic Ledger.

<p align="center">
  <img src="./docs/assets/monitor-light.png" alt="AnchorIP Studio UI 3.5 Live Bandwidth Monitor, OS Process Bypass Audit and 7-column Connection Trace">
</p>

</details>

<details>
<summary><strong>5. Isolated Workspaces, Chrome 127+ Cookie Bridge &amp; Antidetect Port-Pool Hub</strong></summary>

- **6 Browser Engines Isolated**: Launch **Chrome, Edge, Brave, Firefox, CloakBrowser, or Camoufox** with separate profiles, WebRTC non-proxied UDP lockdown, QUIC disabled, auto exit timezone/language alignment, and **24h same-IP / `/24` cooldown protection**;
- **Clean Snapshots & Ephemeral Sandboxes**: Save encrypted AES-256-GCM snapshots once logged in for instant rollback, or launch Ephemeral Sandboxes that wipe all cookies and traces on window close;
- **Chrome 127+ Offline Cookie Bridge & Cross-OS Migration**: Bypass Chrome 127+ App-Bound encryption cleanly over loopback CDP to export/import `Playwright storageState.json`, JSON, or Netscape cookies, plus AES-256-GCM Win ↔ macOS workspace migration bundles;
- **AdsPower / BitBrowser / MoreLogin Hub**: Sequential `:18101+` ports with duplicate & `/24` alerts, 1-click zero-credential push to **AdsPower (`:50325`) & BitBrowser (`:54345`)**, **MoreLogin (`:40000`)** read-only reverse conflict audit, and in-place port-preserving IP swaps.

</details>

<details>
<summary><strong>6. Unified Expiry &amp; ROI Ledger, Scene Routines, Encrypted Sync &amp; Mobile Remote</strong></summary>

- **Compliant Directory & ROI Zombie Guard**: Vendor-neutral catalog with community & local SLA badges separated from partner tags, unified monthly cost & 7-day renewal ledger, and automatic idle zombie line detection;
- **Scene Routines**: Group workspaces into 1-click staggered Morning Startup / Evening Tidy routines with preflight checks on every bound line;
- **Zero-Knowledge Encrypted Folder Sync & LAN Mobile Remote (`:18198`)**: Sync configs across Windows & macOS via OneDrive / iCloud / Dropbox with passphrase AES-256-GCM encryption, control lines from your phone on LAN (`:18198`), or share any fixed IP over Wi-Fi via authenticated offline SOCKS5 QR code.

<p align="center">
  <img src="./docs/assets/providers-light.png" alt="AnchorIP Studio UI 3.5 Compliant Static Residential IP Catalog and Unified Expiry ROI Ledger">
</p>

</details>

---

## 🚀 Quick Start (60 Seconds)

1. **Install**:
   - **Windows x64**: **[⚡ Direct Download v1.3.6 (WebView2 bootstrapper included)](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_x64-setup.exe)** or visit [anchor-ip.cc/en/download/](https://anchor-ip.cc/en/download/) / [GitHub Releases](https://github.com/caseyjie-create/anchorip-studio/releases/latest) (no admin required).
   - **macOS (Apple Silicon M1–M4 / Intel)**: Install cleanly via Homebrew (auto-strips quarantine for a zero-prompt first launch): `brew install --cask caseyjie-create/tap/anchorip-studio`, or download **[Apple Silicon DMG](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_aarch64.dmg)** / **[Intel DMG](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_x64.dmg)** directly (if macOS Sequoia flags an ad-hoc build as damaged, run once: `xattr -cr "/Applications/AnchorIP Studio.app"`).
2. **Add a Static Residential IP**: Paste any proxy string (`socks5://...`, `http://...`, `ip:port:user:pass`) → pick **2-Hop via Local Proxy** (no VPS needed) or **Direct Mode** → automatic 5-point verification & Exact IP Lock.
3. **Pick Your Workflow**:
   - **Track A (IDE / Safari / CLI / WSL2 / Docker)**: Enable the **`:18100` Smart Router**, tick Claude / ChatGPT / Stripe, and point your tools to `http://127.0.0.1:18100` (or run `anchor run -- claude`);
   - **Track B (Daily Browsers)**: Install in one click from the **[Chrome Web Store](https://chromewebstore.google.com/detail/kdpogkpgcchbcicaajdnbofbdhndmjph)**, **[Microsoft Edge Add-ons Store](https://microsoftedge.microsoft.com/addons/detail/lhnegbihpbapcfdmopedepihpfmchapl)**, or **[Mozilla Firefox Add-ons (AMO)](https://addons.mozilla.org/firefox/addon/anchorip-container-router/)** (offline ZIPs also available on [Releases](https://github.com/caseyjie-create/anchorip-studio/releases/latest); source in [Chrome/Edge MV3](./packages/browser-extension) & [Firefox Multi-Account Containers](./packages/firefox-extension)) and pair once via local token;
   - **Track C (Multi-Store & AI Agents)**: Launch isolated browser workspaces, register the local MCP server for Claude Code / Playwright, or push sequential `:18101+` ports to AdsPower / BitBrowser.

---

## 📊 10-Dimension Architecture Comparison

| Dimension | Generic Proxy Clients / YAML | Antidetect Browser Only | AnchorIP Studio v1.3 |
| --- | --- | --- | --- |
| **Core Engine & Size** | Heavy VPN/TUN cores (80–140 MiB) | Custom Chromium + cloud sync (200+ MiB) | **Pure Rust standard forwarder (WebView2 bootstrapper, zero VPN core)** |
| **OS Network Impact** | Hijacks OS proxy, DNS, or TUN drivers | Isolated per profile only; no CLI/IDE | **Strictly read-only detection; zero OS proxy hijack** |
| **Single-Port Routing** | Fragile YAML overwritten on reload | Not supported outside browser | **`:18100` Smart Router for Cursor, Safari, WSL2 & Docker** |
| **Exit Drift Protection** | No exact-IP lock; silent IP leaks | Startup geo check only; no live cut | **`<1ms` Fail-Closed Kill-Switch + Panic Hotkey + Standby Swap** |
| **Purity & Community Radar** | None (manual IP lookups) | Basic IP geolocation only | **50× Batch Pre-Verify + Community ASN Radar + SSE Test + PNG Proof** |
| **AI Agent Sandbox & Budget** | None (manual env exports) | Paid RPA; no per-lease network cap | **Dual-Gate MCP + `:18501+` Sandbox + 16 KiB Hard Cut + 2FA Handoff** |
| **Workspaces & Cookies** | Shared daily browser cookies | Full profiles (monthly per-seat fee) | **Free 6-Engine Isolation + Snapshots + Chrome 127+ Cookie Bridge** |
| **Antidetect Matrix Safety** | Manual copy-paste of raw credentials | Raw proxy secrets stored in cloud | **Zero-credential `:18101+` push + `/24` guard + MoreLogin audit** |
| **Metered Data & ROI** | OS/Chrome updates burn paid GBs | No host bypass audit or MB cap | **Update Bypass + Top-5 Hogs + Daily Cap + OS Bypass Audit + ROI Ledger** |
| **Sync & Mobile Companion** | Plaintext YAML files | Desktop only | **Zero-Knowledge Folder Sync + Phone Panel (`:18198`) + Wi-Fi QR** |

---

## 🌐 Compatible Static Residential IP & Ecosystem Directory

AnchorIP Studio is 100% vendor-neutral—bring any static HTTP/SOCKS5 residential proxy you already own. If you are shopping, these verified partners integrate cleanly (some links earn an affiliate commission; partner badges stay strictly separated from objective probe scores and community radar metrics):

| Category | Provider | Highlights & Starting Price | Link |
| --- | --- | --- | --- |
| **Static Residential IP (Top Pick)** | **IPDeep** ⭐ | From `$3.20/mo` · Native Dual-ISP HTTP/SOCKS5 · Alipay/WeChat | [Visit IPDeep ↗](https://api.anchor-ip.cc/go/ipdeep?src=gh_studio&pos=readme_en) |
| **Static Residential IP** | **Cliproxy** | From `$1.80/IP` · Long-term static ISP with carrier choice | [Visit Cliproxy ↗](https://api.anchor-ip.cc/go/cliproxy?src=gh_studio&pos=readme_en) |
| **Static Residential IP** | **MarsProxies** | `$2.99/IP` · Buy a single static IP to verify first | [Visit MarsProxies ↗](https://api.anchor-ip.cc/go/marsproxies?src=gh_studio&pos=readme_en) |
| **Static Residential IP** | **IPRoyal** | `$15 / 5 IPs (30d)` · Unlimited bandwidth SOCKS5 | [Visit IPRoyal ↗](https://api.anchor-ip.cc/go/iproyal?src=gh_studio&pos=readme_en) |
| **Antidetect Browser** | **AdsPower** | Free tier · Native 1-click AnchorIP port-pool API push | [Visit AdsPower ↗](https://api.anchor-ip.cc/go/adspower?src=gh_studio&pos=readme_en) |
| **Jump VPS (Optional)** | **RackNerd** | From `$21.99/yr` · Pairs with built-in agentless `russh` 3-hop | [Visit RackNerd ↗](https://api.anchor-ip.cc/go/racknerd?src=gh_studio&pos=readme_en) |
| **Jump VPS (Optional)** | **BandwagonHost** | `$99.99/yr` · Multi-DC dedicated IPv4 KVM | [Visit BandwagonHost ↗](https://api.anchor-ip.cc/go/bandwagonhost?src=gh_studio&pos=readme_en) |

> 💡 Want to verify a fresh proxy before binding any account? Try our zero-logging **[anchor-ip.cc/en/check/](https://anchor-ip.cc/en/check/)** or read our [6 Step-by-Step Playbooks →](https://anchor-ip.cc/en/guide/)

---

## 🛠️ Monorepo Layout & Local Build

| Package | Description |
| --- | --- |
| [`crates/anchor-gateway`](./crates/anchor-gateway) | Pure Rust mixed SOCKS5/HTTP forwarder, `:18100` TLS SNI Smart Router, `:18501+` Per-Lease Budget Sandbox & Fail-Closed engine |
| [`src-tauri/`](./src-tauri) & [`src/`](./src) | Tauri 2 + React 19 UI 3.5 desktop workbench (built-in `russh` 3-hop SSH, CDP Cookie Bridge, Sticky Roller, ASN Radar & `:18198` LAN Panel) |
| [`packages/browser-extension`](./packages/browser-extension) | Chrome / Edge MV3 auto-sync extension (38 site presets, 15m temporary trial routes & live country badges) |
| [`packages/firefox-extension`](./packages/firefox-extension) | Firefox Multi-Account Containers per-container static residential IP extension |
| [`packages/anchorip-cli`](./packages/anchorip-cli) | Zero-dependency `anchor` CLI (`anchor run / check / status / doctor --deep / pair`) |
| [`packages/anchorip-studio-mcp`](./packages/anchorip-studio-mcp) | Dual-gate local MCP server for Claude Code & Cursor (Read-Only default + allowlisted AI Agent workspace leasing) |

```powershell
pnpm install
pnpm build
cargo test --workspace
node --test packages/anchorip-studio-mcp/test/mcp.test.mjs
```

---

## 🛡️ Security, Privacy & License

- **Zero VPN / Circumvention Core**: Strictly standard RFC 1928 SOCKS5 & RFC 9110 HTTP CONNECT local forwarding—zero circumvention protocols or TUN virtual adapters.
- **Zero OS Proxy Hijacking**: Read-only Windows Registry / macOS `scutil` inspection—never edits OS proxy, DNS, or routing tables.
- **Zero Secret Uploads**: Credentials, API tokens, webhooks, browsing logs, and full public IPs stay encrypted locally (Windows DPAPI / AES-256-GCM). Opt-in ASN Radar uses strictly anonymized aggregate stats (`k >= 3`). Read [PRIVACY.md](./PRIVACY.md).
- **License**: Released under [PolyForm Noncommercial License 1.0.0](./LICENSE) + [TRADEMARK.md](./TRADEMARK.md). Free for personal, research, and non-commercial use.

<div align="center">

If AnchorIP Studio keeps your accounts and AI Agents anchored cleanly, consider giving us a ⭐ **Star**!

</div>
