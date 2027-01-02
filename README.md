<div align="center">

# ⚓ AnchorIP Studio — 固定 IP 智能分流 · 静态住宅防关联 · AI Agent 本地身份工作台

**与 Clash Verge Rev / Mihomo / v2rayN / Surge 零冲突只读共存，为 Claude / ChatGPT / Cursor、AI Agent（MCP / Playwright / OpenClaw）与跨境电商多店矩阵，锁死纯净静态住宅 IP。**

100% 净室 Rust 自研 · 零加密隧道内核 · Windows 安装包内置 WebView2 引导程序 · 单端口 **`:18100`** 智能分流 · **Fail-Closed** 毫秒物理断网 · **全网 ASN 口碑雷达** · **AI Agent 隔离沙盒**

[![Release](https://img.shields.io/github/v/release/caseyjie-create/anchorip-studio?label=Download&color=2563eb)](https://anchor-ip.cc/download/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20macOS%20(ARM64%20%2F%20x64)-0f172a)](#快速上手60-秒按场景跑通)
[![Windows installer](https://img.shields.io/badge/Windows%20x64-WebView2%20bootstrapper-059669)](#10-维度架构对比)
[![MCP & CLI](https://img.shields.io/badge/AI%20Agent-MCP%20%2B%20CDP%20%2B%20CLI-7c3aed)](#支柱四ai-agent-本地身份底座mcp--playwright--openclaw)
[![Zero VPN Core](https://img.shields.io/badge/Architecture-Zero%20VPN%20Core%20%7C%20Zero%20SysProxy%20Hijack-0ea5e9)](#核心安全与合规红线)
[![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0-64748b)](./LICENSE)

⬇️ **[⚡ Windows x64 (v1.3.6)](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_x64-setup.exe)** · **[🍎 macOS Apple Silicon (v1.3.6)](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_aarch64.dmg)** · **[💻 macOS Intel (v1.3.6)](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_x64.dmg)** · **[扩展、更新说明与 SHA-256](https://github.com/caseyjie-create/anchorip-studio/releases/tag/v1.3.6)**

🍺 **macOS 一行无弹窗安装（Homebrew）**：`brew install --cask caseyjie-create/tap/anchorip-studio`

[中文文档](./README.md) · [English](./README_EN.md) · [官方网站 anchor-ip.cc](https://anchor-ip.cc) · [40+ 功能全景图谱](https://anchor-ip.cc/features/) · [免费在线验 IP](https://anchor-ip.cc/check/)

</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/dashboard-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/dashboard-light.png">
    <img src="./docs/assets/dashboard-light.png" alt="AnchorIP Studio v1.3.0 UI 3.5 全球固定 IP 航线图、A+ 双 ISP 纯净度体检、:18100 智能总口与 AI Agent 租借工作台">
  </picture>
</p>

> [!TIP]
> **v1.3.6 更新** · 常用网站预置扩容至 **97 组**、AI 桌面客户端与 CLI 智能体接管扩容至 **28 款**（新增 Codex、OpenCode `--standalone`、Pi Agent `PI_PROXY_URL` 等）；新增 `+ 添加自定义客户端` 与 `+ 自定义网站/组` 弹窗、`:18100` 原生国内直连与 **穿透 Clash TUN / Fake-IP 物理真直连**、三大官方扩展商店一键直达条，以及 **16 组防漏与分流安全审计加固**。[查看完整更新说明](./CHANGELOG.md) · [查看全部功能](https://anchor-ip.cc/features/)

---

## 🎯 一句话定位：为什么需要专门的固定 IP 工作台？

很多人已经在电脑上运行着 **Clash Verge Rev / Clash Meta (Mihomo) / v2rayN / FlClash / Surge** 处理日常网络，但只要涉及 **Claude / Claude Code / ChatGPT / Cursor 防封、AI Agent 自动操控浏览器、跨境电商多店（Amazon / TikTok Shop / Shopify / Etsy）、Stripe / PayPal 或 AdsPower / 比特浏览器 / MoreLogin 矩阵**，就会遇到四个致命痛点：

1. **共享机房节点又脏又飘** → 登录 Claude / ChatGPT / 跨境电商店铺反复弹验证、限流甚至直接封号；
2. **手写链式代理与多端口规则既脆弱又不防漏** → 配置一更新就被覆盖，更致命的是**商家悄悄换 IP 时根本不会自动断网**；
3. **AI Agent 接管主浏览器与主代理极易失控** → 一次死循环或提示词越界就能烧光昂贵的按量住宅 GB，甚至连带主账号风控；
4. **装第二个重型代理客户端极易抢占系统代理 / TUN 驱动** → 把原本正常的日常网络彻底搞崩。

**AnchorIP Studio** 采用 **100% 净室 Rust + Tauri 2 架构**（Windows 安装包内置微软 WebView2 引导程序，零加密隧道内核、零虚拟网卡、绝不修改系统代理与 DNS），以**严格只读方式**识别你现有的本地代理端口，把任意静态住宅 IP 升级为「**可批量验货、可智能分流、漂移毫秒断网、可安全借给 AI Agent、一账号一隔离空间**」的专业工作台。

---

## 🏗️ 端到端工作原理（零隧道、只读共存、物理防漏）

```mermaid
flowchart LR
  subgraph Clients["客户端与多端入口"]
    B["Chrome / Edge / Firefox 扩展"]
    W["独立隔离浏览器 (Chrome / Camoufox / CloakBrowser)"]
    IDE["Cursor / Safari / CLI / WSL2 / Docker"]
    AI["Claude Code / Playwright / OpenClaw (MCP + CDP)"]
    AD["AdsPower / 比特浏览器 / MoreLogin / 手机 Wi-Fi"]
  end

  subgraph Studio["AnchorIP Studio (纯 Rust 净室本地网关 · 零系统代理劫持)"]
    SR["单端口智能总口 :18100 (SNI/Host 自动派发)"]
    PP["固定专线端口池 :18101+ (Fail-Closed 毫秒熔断)"]
    SB["AI Agent 租借沙盒 :18501+ (白名单 + 16 KiB 硬预算)"]
    GD["7x24 精确 IP 锁 / 旁路审计 / 备用池 / ASN 雷达"]
  end

  subgraph Hops["灵活链路 (纯标准 RFC 1928 SOCKS5 / RFC 9110 HTTP)"]
    UP["可选 Hop 1: 只读本地上游 (主/备自动热切) 或内置 russh 零部署跳板"]
    EX["锁定静态住宅出口 (双 ISP A+ · 203.0.113.x)"]
  end

  B --> PP
  W --> PP
  AD --> PP
  IDE --> SR
  AI --> SB
  SR --> PP
  SB --> PP
  GD -. "漂移/超额 <1ms 内存切断" .-> PP
  PP --> UP --> EX
```

---

## 🗺️ 六大能力支柱总览（40+ 项已落地功能）

| 能力支柱 | 核心能力清单 | 解决的核心痛点 |
| --- | --- | --- |
| **① 单端口智能分流与零冲突共存** | 单端口 `:18100` 智能分流总口（HTTP/SOCKS5 + WSL2/Docker 桥接）· 38 站 + 16 软件一键勾选（含 Claude 官方 CIDR）· 规则录制器 · 15m/1h 临时改道 · 只读共存主备 40ms 热切 · 纯 Rust `russh` 零部署 SSH 三跳 | 零 PAC 搞定 Cursor / Safari / CLI / WSL2 / Docker，绝不改写 Clash 配置与系统代理 |
| **② Fail-Closed 物理防漏与守护** | 精确 IP 锁 & 跨区断网（`<1ms` 内存切断）· 休眠唤醒瞬间复检 · 30 天 SLA 历史 · 全局急停热键 · OS 进程旁路审计 · Deep Doctor · 零端口备用池秒级保端口顶替 · 双栈 IPv4/IPv6 防绕行 | 杜绝商家悄悄换 IP 裸奔、进程旁路逃逸与到期换 IP 改断手 |
| **③ 五项验货、ASN 雷达与粘性淘金** | 最多 **50 条批量免入库预检** · 双 ISP 5 项评分 + 双建连防轮换 · **全网 ASN & 服务商真实口碑雷达**（匿名 `k>=3`）· 分段延迟瀑布 + **SSE 长流保活压测** · 粘性会话自动淘金 · 流媒体解锁 · 脱敏售后举证 PNG | 上号前识破伪住宅/机房段/易断流线路，翻车一键拿证据退换 |
| **④ AI Agent 本地身份底座** | 双门禁本地 MCP（默认只读 + 显式白名单编排）· Per-Lease 独立 `:18501+` 沙盒 · 独立域名白名单 · **16 KiB 粒度流量硬预算** · 2FA / 登录验证人工接管续跑 · 回环 CDP `:19222+` · 零依赖 `anchor` CLI | 给 Claude Code / Playwright / OpenClaw 独立固定住宅身份，防越界、防烧流量、零凭据泄露 |
| **⑤ 隔离浏览器空间与指纹端口池** | Chrome / Edge / Brave / Firefox / CloakBrowser / Camoufox 独立空间 · WebRTC 防漏与时区对齐 · **24h 防串号冷却锁** · **纯净快照回滚 & 阅后即焚沙盒** · **Chrome 127+ 离线 Cookie 桥** · AdsPower / 比特 / MoreLogin 推送与反向审计 | 轻量多号免费原生隔离；矩阵多店零密码推送、零同 `/24` 碰撞 |
| **⑥ 省流控本、场景开工与手机遥控** | 大文件更新自动直连 · 耗流 Top 5 揪出器 · 每日 MB 限额自动熔断 · 日/月流量账本 · **统一到期 & ROI 僵尸线账本** · **多环境场景一键开工/收工** · 跨机加密目录同步 · **手机遥控 `:18198` & 离线 Wi-Fi 扫码共享** | 杜绝按量住宅偷跑与闲置月租浪费，早晚一键启停与手机随时运维 |

---

## ✨ 六大核心模块详解与 UI 3.5 实机预览

<details open>
<summary><strong>1. 单端口 <code>:18100</code> 智能分流总口 · 38 站预置 · 零冲突只读共存</strong></summary>

- **单端口智能分流总口（`127.0.0.1:18100`）**：单口同时支持 HTTP 与 SOCKS5，基于 TLS SNI / Host 按你的勾选规则自动将流量派发到对应静态住宅专线，未命中流量回落原网络不消耗按量住宅 GB；若命中的固定专线处于漂移暂停态，严格执行 **Fail-Closed 拒绝降级**；
- **WSL2 / Docker 一键桥接**：自动探测宿主机 WSL2 虚拟子网，一键复制 Bash / PowerShell / `host.docker.internal:18100` 片段，仅放行虚拟桥接子网绝不公网裸奔；
- **97 常用网站 + 25 桌面软件一键勾选（含官方 CIDR）**：Claude / Anthropic 已内置全部域名与官方入站 IPv4 网段（`160.79.104.0/23`、`153.61.224.0/22`）；支持 **规则录制器** 抓漏、**15 分钟 / 1 小时临时域名改道**、**自定义网站/组** 与云端/本地 JSON 热更新；
- **只读共存 + 零部署 SSH 三跳**：自动只读嗅探 **Clash Verge Rev / Mihomo / v2rayN / FlClash / Surge / Sing-box** 端口并支持主/备 40ms 自动热切；白名单三跳场景支持内置纯 Rust **`russh` 零部署 SSH 跳板**（无需在 VPS 安装任何代理服务端）。

<p align="center">
  <img src="./docs/assets/routing-light.png" alt="AnchorIP Studio UI 3.5 单端口 :18100 智能分流总口与 38 常用网站热更新勾选">
</p>

</details>

<details open>
<summary><strong>2. 五项纯净度验货 · 全网 ASN 实测口碑雷达 · 50 条批量预检 · 粘性淘金</strong></summary>

- **50 条并发批量免入库预检**：批量粘贴 `socks5://` / `http://` / `ip:port:user:pass` 后，免入库并发执行五项双 ISP 体检 + 双建连防轮换，只挑 A/A+ 入主池，其余好 IP 留进零端口 **备用池** 待命顶替；
- **全网 ASN & 服务商真实口碑雷达**：在右侧体检卡与服务商目录直出匿名社区实测 A/A+ 率与 Claude / ChatGPT / Amazon / TikTok / Stripe 通过率（严格遵循 `k >= 3` 匿名门槛，绝不上传公网 IP 或代理账密）；
- **分段延迟瀑布 + SSE 长连接保活压测**：把耗时拆到上游 / 跳板 / 住宅出口 / 目标 TTFB，并专为 Claude Code / Cursor 测试 SSE 长流（10/10 帧零断流）；同步支持 Netflix / Disney+ / YouTube 解锁检测；
- **粘性住宅自动淘金 & 脱敏售后举证 PNG**：自动识别 `-session-xxx` 模板轮换抽签直到命中 A/A+ 且无 `/24` 碰撞出口并原子落锁；遇到机房伪住宅一键生成带 7×24 记录的脱敏 PNG 举证图找商家退换。

<p align="center">
  <img src="./docs/assets/pool-light.png" alt="AnchorIP Studio UI 3.5 固定 IP 池、全网 ASN 实测口碑雷达与五项纯净度体检">
</p>

</details>

<details>
<summary><strong>3. AI Agent 本地身份底座（双门禁 MCP · Per-Lease 沙盒 · 2FA 人工接管）</strong></summary>

- **双门禁本地 MCP 服务**：在设置中一键安装至 **Claude Code / Cursor**。默认运行在严格只读诊断模式；仅当你显式开启工作空间编排并勾选允许白名单后，AI Agent 方可租借指定隔离浏览器，且全程**零明文代理账密、API 令牌或 Webhook 暴露给模型**；
- **Per-Lease 独立代理沙盒（`:18501+`）**：每次租借动态生成独立临时回环端口，强制校验独立域名白名单、TTL 有效期与按 **`<=16 KiB`** 数据块实时核算的 MB 流量硬预算——越界或超额毫秒掐断并自动释放，绝不波及主端口 `:18101`；
- **2FA / 人机验证人工接管续跑**：Agent 卡在登录验证码或 2FA 时触发高亮人工接管提醒，你在隔离窗口手动过完验证点「恢复」即可无缝继续，顶栏胶囊与工作空间横幅全程实时可视；
- **回环 CDP（`:19222+`）与零依赖 `anchor` CLI**：原生适配 Playwright / OpenClaw / browser-use / Puppeteer，终端支持项目级 `.anchor-ip.yaml` 与 `anchor run -- claude` 防漂移预检。

<p align="center">
  <img src="./docs/assets/workspaces-light.png" alt="AnchorIP Studio UI 3.5 独立隔离工作空间、AI Agent 实时租借沙盒与场景一键开工">
</p>

</details>

<details>
<summary><strong>4. Fail-Closed 物理防漂移 · 实时 7 列走流 · OS 进程旁路审计 · 防偷跑</strong></summary>

- **毫秒级物理防漏**：精确 IP 锁 / 跨区锁 + 休眠唤醒瞬间复检，发现出口变动 `<1ms` 在内存级同步销毁全部活跃 TCP 隧道并拒绝新连接，零降级直连；同步支持 **全局急停热键（Global Panic Hotkey）** 一键切断全部专线与 AI 租约；
- **OS 进程旁路审计 & Deep Doctor**：实时对照操作系统 TCP 连接表审计 Chrome / Cursor / Claude / Telegram 是否绕过固定端口发生直连逃逸，一键排查终端环境变量冲突；
- **按量住宅防偷跑三道护栏**：内置大文件更新直连排除 + 监控页 **耗流元凶 Top 5 揪出器** + 单线每日流量限额（80% 预警、100% 自动暂停熔断）与日/月流量账本。

<p align="center">
  <img src="./docs/assets/monitor-light.png" alt="AnchorIP Studio UI 3.5 实时流量监控、走流核验、OS 进程旁路审计与日/月账本">
</p>

</details>

<details>
<summary><strong>5. 隔离浏览器快照 · Chrome 127+ 离线 Cookie 桥 · 三大指纹浏览器端口池</strong></summary>

- **6 大浏览器内核隔离**：一键拉起独立 **Chrome / Edge / Brave / Firefox / CloakBrowser / Camoufox**，强锁 WebRTC 非代理 UDP、禁用 QUIC、自动对齐出口城市时区语言，并配备 **24 小时同 IP / 同 `/24` 防串号冷却锁**；
- **纯净快照回滚 & 阅后即焚临时沙盒**：账号稳登录后随手打 AES-256-GCM 纯净快照秒级回滚；临时打开陌生后台点一下「阅后即焚沙盒」，关窗自动销毁全部 Cookie；
- **Chrome 127+ 离线 Cookie 桥 & 跨机加密迁机**：绕过 Chrome 127+ App-Bound 磁盘加密，通过本地回环 CDP 导出/导入 `Playwright storageState` / `JSON` / `Netscape` Cookie；支持 Windows ↔ macOS 加密工作空间迁机包；
- **指纹浏览器端口池中心**：连续 `:18101+` 混合端口自动标红重复出口与标黄同 `/24` 碰撞，一键推送无密码回环端口至 **AdsPower (`:50325`) / 比特浏览器 (`:54345`)** 并支持 **MoreLogin (`:40000`)** 只读反向冲突审计与「保端口平滑换 IP」。

</details>

<details>
<summary><strong>6. 统一到期 & ROI 僵尸线账本 · 场景一键开工 · 跨机加密同步 · 手机遥控</strong></summary>

- **合规服务商目录 + 全网/本机口碑双轨呈现**：内置合规静态住宅 IP（静态住宅置顶、推广标识与客观体检严格分离），统一记录月费、提前 7 天到期提醒并自动标红「长期零流量仍在扣费」的 **僵尸线 ROI 浪费**；
- **场景一键开工 / 收工**：将常用多个隔离窗口与终端编组为「早间 AI 编程开工」「跨境店铺巡检」，一键全线预检错峰拉起，收工一键静音停线；
- **零知识跨机加密目录同步**：选定本地 OneDrive / iCloud / Dropbox 文件夹 + 口令，落盘前 AES-256-GCM 加密，Windows 与 macOS 双机无缝同步无需云账号；
- **手机局域网遥控（`:18198`）& Wi-Fi 扫码共享**：同 Wi-Fi 扫码即可在手机远程暂停/复检专线（随时一键轮换踢出设备），或通过离线认证 SOCKS5 二维码让手机安全复用电脑固定住宅出口。

<p align="center">
  <img src="./docs/assets/providers-light.png" alt="AnchorIP Studio UI 3.5 合规静态住宅服务商目录、全网实测口碑与统一到期 ROI 账本">
</p>

</details>

---

## 🚀 快速上手（60 秒按场景跑通）

1. **下载安装**：
   - **Windows x64**：点此 **[⚡ 下载 v1.3.6（内置 WebView2 引导程序）](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_x64-setup.exe)**，或前往 [官网下载页](https://anchor-ip.cc/download/) / [GitHub Releases](https://github.com/caseyjie-create/anchorip-studio/releases/latest)（无需管理员权限）。
   - **macOS（Apple Silicon M1–M4 / Intel）**：推荐用 Homebrew 一行丝滑安装（自动清理隔离属性、免 Gatekeeper 报错）：`brew install --cask caseyjie-create/tap/anchorip-studio`；也可直接下载 **[M1–M4 DMG](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_aarch64.dmg)** / **[Intel DMG](https://github.com/caseyjie-create/anchorip-studio/releases/download/v1.3.6/AnchorIP-Studio_1.3.6_x64.dmg)**，如 macOS 15 Sequoia 提示「已损坏」，拖入「应用程序」后执行一次 `xattr -cr "/Applications/AnchorIP Studio.app"` 即可正常打开。
2. **接入第一条静态住宅 IP**：点击「添加专线」，粘贴任意代理格式（`socks5://...`、`http://...`、`ip:port:user:pass`）；已有 Clash / Mihomo / v2rayN 选 **常规两跳（免买跳板 VPS）**，海外网络直接选 **直连模式**，自动完成 5 项纯净度验货并开启精确 IP 锁。
3. **按你的高频场景任选一条路线**：
   - **路线 A（Cursor / Safari / CLI / WSL2 / Docker 全机零 PAC 分流）**：在「分流与场景」顶部开启 **`:18100` 智能分流总口**，勾选 Claude / ChatGPT 等站点，指向 `http://127.0.0.1:18100` 或终端执行 `anchor run -- claude`；
   - **路线 B（日常浏览器按站分流）**：可直接前往 **[Google Chrome 官方扩展商店](https://chromewebstore.google.com/detail/kdpogkpgcchbcicaajdnbofbdhndmjph)**、**[Microsoft Edge 官方扩展商店](https://microsoftedge.microsoft.com/addons/detail/lhnegbihpbapcfdmopedepihpfmchapl)** 或 **[Mozilla Firefox 官方扩展商店 (AMO)](https://addons.mozilla.org/firefox/addon/anchorip-container-router/)** 一键安装（亦可在 [Releases](https://github.com/caseyjie-create/anchorip-studio/releases/latest) 下载离线包；[Chrome / Edge MV3 源码](./packages/browser-extension) / [Firefox 多容器源码](./packages/firefox-extension)），免码一键配对即自动同步全部 97 组官方站规则与自定义网站组；
   - **路线 C（跨境多店 / AI Agent 自动化 / 矩阵）**：创建独立隔离浏览器（含快照与 Cookie 桥）、在设置中一键注册本地 MCP 给 Claude Code / Playwright 租借，或一键推送 `:18101+` 端口池至 AdsPower / 比特浏览器。

---

## 📊 10 维度架构对比

| 对比维度 | 传统通用代理客户端 / 手写 YAML | 单纯指纹浏览器 | AnchorIP Studio v1.3（净室固定 IP 工作台） |
| --- | --- | --- | --- |
| **核心引擎与体积** | 重型隧道内核 + 虚拟网卡（80–140 MiB） | 定制 Chromium 内核 + 云同步（200+ MiB） | **纯 Rust 标准转发引擎（含 WebView2 引导程序，零隧道内核）** |
| **系统网络影响** | 篡改系统代理 / DNS / TUN，易互抢冲突 | 仅管指纹浏览器内，不管 IDE / 终端 | **严格只读识别本机上游，0 系统代理劫持** |
| **单端口智能分流** | 手写复杂 YAML，更新配置即覆盖 | 不支持浏览器以外的软件/容器 | **`:18100` 单端口总口覆盖 Cursor / Safari / WSL2 / Docker** |
| **IP 漂移物理防漏** | 无精确 IP 锁，商家换 IP 后静默裸奔 | 仅启动前看一次归属，运行中不断流 | **`<1ms` 内存 Fail-Closed 熔断 + 全局急停 + 备用池顶替** |
| **真伪验货与口碑雷达** | 靠人工逐个开查 IP 网站 | 仅基础归属地，无双 ISP / SSE 体检 | **50 条批量预检 + 全网 ASN 雷达 + SSE 压测 + 举证 PNG** |
| **AI Agent 身份与预算** | 无（手敲 export，无法防越界烧流量） | 收费 RPA，无按租约网络硬预算 | **双门禁 MCP + `:18501+` 独立沙盒 + 16 KiB 硬断 + 2FA 接管** |
| **多账号隔离与 Cookie** | 共用日常浏览器 Cookie，极易串号 | 完整指纹环境（按月按席位收费） | **免费 6 内核隔离空间 + 快照回滚 + Chrome 127+ Cookie 桥** |
| **指纹矩阵与账密安全** | 手工逐个复制粘贴明文账密 | 原始代理账密同步到第三方云端 | **零密码 `:18101+` 推送 + `/24` 防撞 + MoreLogin 反向审计** |
| **按量防偷跑与 ROI** | 系统/Chrome 更新悄悄烧光住宅流量 | 无宿主机进程级旁路审计 | **更新直连 + 耗流 Top 5 + 每日熔断 + OS 旁路审计 + ROI 账本** |
| **跨机同步与手机伴侣** | 明文 YAML 易误发泄密 | 仅桌面端 | **零知识加密目录同步 + 手机遥控 `:18198` + 离线 Wi-Fi 扫码** |

---

## 🌐 合规静态住宅 IP 与配套生态参考

AnchorIP Studio 免费开源、100% 服务商中立，你已有任意 HTTP / SOCKS5 静态住宅代理均可直接粘贴使用；如果正在选型，以下为通过实测适配的合规生态资源（部分链接含推广返佣，推广标识与软件内客观五项检测及全网口碑结果严格分离）：

| 类目 | 服务商 | 特点与参考价 | 适配场景 | 直达链接 |
| --- | --- | --- | --- | --- |
| **静态住宅 IP（重点推荐）** | **IPDeep** ⭐ | `$3.20 / 月起` · 多地区独享原生静态 ISP · 支付宝/微信 | Claude / ChatGPT / TikTok / 常规两跳主力 | [前往 IPDeep ↗](https://api.anchor-ip.cc/go/ipdeep?src=gh_studio&pos=readme_zh) |
| **静态住宅 IP** | **Cliproxy** | `$1.80 / IP 起` · 长效静态 ISP · 可选运营商与租期 | 高性价比多地区静态住宅池 | [前往 Cliproxy ↗](https://api.anchor-ip.cc/go/cliproxy?src=gh_studio&pos=readme_zh) |
| **静态住宅 IP** | **MarsProxies** | `$2.99 / 单 IP` · 单 IP 起购试水 · 支付宝/PayPal | 新手买 1 个先验货测试 | [前往 MarsProxies ↗](https://api.anchor-ip.cc/go/marsproxies?src=gh_studio&pos=readme_zh) |
| **静态住宅 IP** | **IPRoyal** | `$15 / 5 IP · 30 天` · 不限流量 SOCKS5 | 多工作空间不限流量矩阵 | [前往 IPRoyal ↗](https://api.anchor-ip.cc/go/iproyal?src=gh_studio&pos=readme_zh) |
| **指纹浏览器** | **AdsPower** | 含免费环境 · 原生适配 AnchorIP 端口池 API 一键推送 | 跨境多店铺 / 10+ 账号防关联矩阵 | [前往 AdsPower ↗](https://api.anchor-ip.cc/go/adspower?src=gh_studio&pos=readme_zh) |
| **跳板 VPS（可选）** | **RackNerd** | `$21.99 / 年起` · 搭配内置 `russh` 零部署 SSH 三跳 | IP 白名单型住宅代理专属固定跳板 | [前往 RackNerd ↗](https://api.anchor-ip.cc/go/racknerd?src=gh_studio&pos=readme_zh) |
| **跳板 VPS（可选）** | **搬瓦工 BandwagonHost** | `$99.99 / 年` · 多机房独立 IPv4 | 高稳定性三跳白名单中转 | [前往搬瓦工 ↗](https://api.anchor-ip.cc/go/bandwagonhost?src=gh_studio&pos=readme_zh) |

> 💡 买完新 IP 不确定是不是真双 ISP 住宅？直接使用免费在线检测页 **[anchor-ip.cc/check/](https://anchor-ip.cc/check/)** 或软件内置「50 条批量免入库预检」先验再留！更多深度实操请阅读官网 [6 篇固定 IP 与 AI Agent 实战指南 →](https://anchor-ip.cc/guide/)

---

## ❓ 常见问题

<details>
<summary><strong>1. 我电脑上已经装了 Clash Verge / Mihomo / v2rayN，装 AnchorIP Studio 会冲突吗？</strong></summary>

完全不会冲突。AnchorIP Studio 严格**只读检测**你电脑当前的本地代理端口（如 `7890 / 7897 / 10808`），**绝不修改系统代理、DNS、路由表或原有 Clash YAML 配置**。日常上网继续走原来的工具，只有勾选的网站、`:18100` 智能总口命中的站点、独立隔离浏览器或指纹浏览器端口（`:18101+`）才会通过 AnchorIP Studio 走你锁死的静态住宅 IP。

</details>

<details>
<summary><strong>2. 单端口 <code>:18100</code> 智能分流总口怎么让 Cursor / Safari / WSL2 / Docker 省心分流？</strong></summary>

开启「分流与场景」顶部的 `:18100` 智能总口并把 Cursor、Safari、终端、WSL2 或 Docker 指向 `http://127.0.0.1:18100`（Docker 用 `host.docker.internal:18100`）。命中已勾选规则（如 Claude / ChatGPT / TikTok）的流量自动派发到对应静态住宅专线，普通下载与日常域名回落默认通道；若目标专线熔断暂停则严格 **Fail-Closed 拒绝降级**。详见 [`:18100` 智能总口实战指南](https://anchor-ip.cc/guide/smart-router-wsl-docker/)。

</details>

<details>
<summary><strong>3. 把隔离浏览器通过 MCP 借给 AI Agent（Claude Code / Playwright / OpenClaw）安全吗？</strong></summary>

安全可控。本地 MCP 默认纯只读，仅对你显式勾选白名单的特定隔离空间开放编排；每次租借动态分配独立 `:18501+` 沙盒端口、独立域名白名单与按 `<=16 KiB` 实时核算的 MB 流量硬预算（到点秒断且绝不干扰主端口 `:18101`），且**永不向模型返回任何代理账密或 API 令牌**。详见 [AI Agent 固定 IP 沙盒指南](https://anchor-ip.cc/guide/ai-agent-mcp-fixed-ip/)。

</details>

<details>
<summary><strong>4. 「全网 ASN 实测口碑雷达」会上传我的公网 IP、代理密码或访问记录吗？</strong></summary>

绝对不会。匿名口碑雷达仅在用户允许下上报脱敏聚合后的 ASN 编号、客观 A 级率与平台通过率，并实施严格的 **`k >= 3` k-匿名门槛**，绝不上传完整公网 IP、用户名、密码、Webhook 或访问历史，且可在设置中随时关闭。

</details>

<details>
<summary><strong>5. Chrome 127+ 启用了 App-Bound 加密后，怎么安全导出 Cookie 给 Playwright 脚本？</strong></summary>

AnchorIP Studio v1.3 内置「离线 Cookie 桥接」：通过纯本机回环 CDP 安全读取/写入独立隔离浏览器的登录态，直接导出标准 `Playwright storageState.json`、通用 JSON 或 Netscape 格式，全程离线零云端中转。

</details>

<details>
<summary><strong>6. 商家悄悄轮换出口 IP 或按量流量被系统更新偷跑怎么办？</strong></summary>

开启精确 IP 锁后，后台定时核验叠加休眠唤醒复检，漂移 `<1ms` 内存切断并支持从零端口备用池保端口一键顶替；同时内置大文件更新直连排除、耗流 Top 5 揪出器、每日流量限额熔断与 OS 进程旁路审计，彻底杜绝裸奔与账单暴涨。

</details>

---

## 🛠️ Monorepo 架构与源码构建

本仓库包含纯 Rust 核心网关、Tauri 2 桌面工作台及 4 套官方零依赖伴侣套件：

| 目录 | 说明 |
| --- | --- |
| [`crates/anchor-gateway`](./crates/anchor-gateway) | 纯 Rust 单端口双协议链式代理、`:18100` TLS SNI 智能总口、Per-Lease `:18501+` 流量硬断沙盒与 Fail-Closed 引擎 |
| [`src-tauri/`](./src-tauri) & [`src/`](./src) | Tauri 2 + React 19 UI 3.5 工作台（内置 `russh` 零部署 SSH 三跳、离线 CDP Cookie 桥、粘性淘金、ASN 雷达与 `:18198` 手机遥控台） |
| [`packages/browser-extension`](./packages/browser-extension) | Chrome / Edge MV3 自动同步扩展（38 站预设 + 15 分钟临时改道 + 子域名规则归因） |
| [`packages/firefox-extension`](./packages/firefox-extension) | Firefox Multi-Account Containers 容器级固定住宅 IP 分流扩展 |
| [`packages/anchorip-cli`](./packages/anchorip-cli) | 零依赖 `anchor` CLI（`anchor run / check / status / doctor --deep / pair`） |
| [`packages/anchorip-studio-mcp`](./packages/anchorip-studio-mcp) | Claude Code / Cursor 双门禁本地 MCP 服务（默认只读 + 白名单 AI Agent 工作空间租借编排） |

```powershell
# 本地开发校验与构建
pnpm install
pnpm build
cargo test --workspace
node --test packages/anchorip-studio-mcp/test/mcp.test.mjs
```

---

## 🛡️ 核心安全与合规红线

- **零加密隧道内核**：仅实现标准 RFC 1928 SOCKS5 与 RFC 9110 HTTP CONNECT 本地链式转发，严禁引入任何加密隧道协议或 TUN 虚拟网卡驱动。
- **零系统代理劫持**：对 Windows 注册表与 macOS `scutil` 严格只读，绝不篡改系统代理、DNS 或路由表。
- **零敏感凭据上传**：代理账密、API 令牌、Webhook、访问记录与完整公网 IP 100% 本机加密落盘（Windows DPAPI / AES-256-GCM），详见 [PRIVACY.md](./PRIVACY.md)。
- **开源许可**：基于 [PolyForm Noncommercial License 1.0.0](./LICENSE) 开源（个人学习、自用与非商业研究完全免费）；商标与商业分发规范见 [TRADEMARK.md](./TRADEMARK.md)。

<div align="center">

如果 AnchorIP Studio 帮你省下了排查 IP 漂移、调配 AI Agent 沙盒和防多店关联的麻烦，欢迎右上角点一颗 ⭐ **Star** 支持持续迭代！

</div>
