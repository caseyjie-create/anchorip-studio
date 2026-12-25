<div align="center">

# ⚓ AnchorIP Studio — Static Residential Proxy & Fixed IP Manager

**One Machine. Locked Fixed Residential IPs for Claude, ChatGPT, TikTok, Amazon & AdsPower.**

100% Clean-Room Rust · Zero VPN Core · **~3.5 MiB** Installer · Read-Only Coexistence with **Clash Verge Rev / Mihomo / v2rayN / Surge**

[![Release](https://img.shields.io/github/v/release/caseyjie-create/anchorip-studio?label=Download&color=2563eb)](https://github.com/caseyjie-create/anchorip-studio/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20macOS-0f172a)](#quick-start-60-seconds)
[![Size](https://img.shields.io/badge/Installer-~3.5%20MiB%20Rust-059669)](#why-anchorip-studio)
[![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0-64748b)](./LICENSE)
[![Check IP](https://img.shields.io/badge/Free%20Online-IP%20%26%20WebRTC%20Check-0ea5e9)](https://anchor-ip.cc/en/check/)

[中文文档](./README.md) · [English](./README_EN.md) · [Website anchor-ip.cc](https://anchor-ip.cc/en/) · [Free Online IP Purity Check](https://anchor-ip.cc/en/check/)

</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/dashboard-en-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/dashboard-en-light.png">
    <img src="./docs/assets/dashboard-en-light.png" alt="AnchorIP Studio UI 3.0 Global Route Radar, Purity Scorecard and Isolated Workspaces">
  </picture>
</p>

---

## 🎯 What Is AnchorIP Studio?

AnchorIP Studio is a **100% clean-room, zero-VPN desktop workbench** built in pure Rust + Tauri 2 (`~3.5 MiB`) for developers, AI power users, and cross-border teams running **Claude / Claude Code / ChatGPT / Cursor, Amazon, TikTok Shop, Stripe / PayPal, and AdsPower / BitBrowser antidetect matrices**.

- **Zero-Conflict Read-Only Coexistence**: Auto-detects existing local proxy ports from **Clash Verge Rev, Clash Meta (Mihomo), Clash for Windows, ClashX, FlClash, v2rayN, Surge, or Sing-box** (`7890 / 7897 / 10808 / 10809`) without touching your system proxy, DNS, or routing tables—or connects directly in overseas networks.
- **All Proxy String Formats Supported**: Paste or batch-import `socks5://user:pass@ip:port`, `http://...`, `ip:port:user:pass`, or `user:pass@ip:port` to auto-assign sequential loopback mixed ports (`:18101+`).
- **Sub-Millisecond Fail-Closed Drift Kill-Switch**: If your provider silently rotates your IP or shifts regions, active TCP tunnels are severed immediately in memory with **0 bytes leaked** to your real IP.
- **5-Point Dual-ISP Purity & PNG Refund Evidence**: Dual-source verification, live Core-6 platform reachability, Scamalytics/Ping0/Spur/IPinfo cross-checks, optional DPAPI-encrypted ProxyCheck/IPQS fraud scores, and 1-click timestamped PNG refund evidence sheets.
- **38 Curated Sites + 16 Desktop Apps (Hot-Reloadable)**: Includes complete **Claude / Anthropic** domains + official inbound IPv4 CIDRs (`160.79.104.0/23`, `153.61.224.0/22`), synced automatically to our Chrome/Edge MV3 extension and hot-reloadable via cloud or local JSON.
- **Anti-Association Workspaces & Antidetect Hub**: Isolated Chrome, Edge, Firefox, or **Camoufox** profiles with WebRTC lockdown, auto timezone/lang alignment, **24h same-IP / `/24` cooldown guard**, AES-256-GCM Cookie migration bundles, loopback **CDP `:9222`** for Playwright/AI Agents, and 1-click push to **AdsPower & BitBrowser** Local APIs.
- **Live Route Trace & Metered Data Saver**: Real-time 7-column per-process route monitor, daily MB Kill-Switch, Top-5 Traffic Hogs catch, OS-update heavy-domain bypass, plus `anchor` CLI & Read-Only MCP Server.

---

## 🚀 Quick Start (60 Seconds)

1. Download the `~3.5 MiB` installer from [GitHub Releases](https://github.com/caseyjie-create/anchorip-studio/releases/latest) or [anchor-ip.cc/en/download/](https://anchor-ip.cc/en/download/).
2. Paste any static residential proxy string (`socks5://...` or `ip:port:user:pass`) → choose **2-Hop via Local Proxy** (no Jump VPS needed) or **Direct Mode** → automatic 5-point verification & Exact IP Lock.
3. Tick sites like Claude / ChatGPT / TikTok in **Routing & Scenarios**, launch isolated browser profiles, push ports to AdsPower/BitBrowser, or run `anchor run -- claude`.

---

## 🌐 Compatible Static Residential IP & Ecosystem Directory

AnchorIP Studio is 100% vendor-neutral—bring any static HTTP/SOCKS5 residential proxy you already own. If you are shopping, these verified partners integrate smoothly (some links earn an affiliate commission; partner tags stay strictly separated from objective probe scores):

| Category | Provider | Highlights & Starting Price | Link |
| --- | --- | --- | --- |
| **Static Residential IP (Top Pick)** | **IPDeep** ⭐ | From `$3.20/mo` · Native Dual-ISP HTTP/SOCKS5 · Alipay/WeChat | [Visit IPDeep ↗](https://api.anchor-ip.cc/go/ipdeep?src=gh_studio&pos=readme_en) |
| **Static Residential IP** | **Cliproxy** | From `$1.80/IP` · Long-term static ISP with carrier choice | [Visit Cliproxy ↗](https://api.anchor-ip.cc/go/cliproxy?src=gh_studio&pos=readme_en) |
| **Static Residential IP** | **MarsProxies** | `$2.99/IP` · Buy a single static IP to verify first | [Visit MarsProxies ↗](https://api.anchor-ip.cc/go/marsproxies?src=gh_studio&pos=readme_en) |
| **Static Residential IP** | **IPRoyal** | `$15 / 5 IPs (30d)` · Unlimited bandwidth SOCKS5 | [Visit IPRoyal ↗](https://api.anchor-ip.cc/go/iproyal?src=gh_studio&pos=readme_en) |
| **Antidetect Browser** | **AdsPower** | Free tier · Native 1-click AnchorIP port-pool API push | [Visit AdsPower ↗](https://api.anchor-ip.cc/go/adspower?src=gh_studio&pos=readme_en) |
| **Jump VPS (Optional)** | **RackNerd** | From `$21.99/yr` · Only for IP-whitelist 3-hop mode | [Visit RackNerd ↗](https://api.anchor-ip.cc/go/racknerd?src=gh_studio&pos=readme_en) |
| **Jump VPS (Optional)** | **BandwagonHost** | `$99.99/yr` · Multi-DC dedicated IPv4 KVM | [Visit BandwagonHost ↗](https://api.anchor-ip.cc/go/bandwagonhost?src=gh_studio&pos=readme_en) |

---

## 🛡️ Privacy & License

- **Zero Secret Uploads**: Credentials, API tokens, webhooks, browsing history, and full public IPs stay encrypted locally (Windows DPAPI / AES-256-GCM). Read [PRIVACY.md](./PRIVACY.md).
- **License**: Released under [PolyForm Noncommercial License 1.0.0](./LICENSE) + [TRADEMARK.md](./TRADEMARK.md). Free for personal, research, and non-commercial use.
