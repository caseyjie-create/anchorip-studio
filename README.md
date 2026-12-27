<div align="center">

# ⚓ AnchorIP Studio — 固定IP 分流与静态住宅IP 防关联工作台

**与 Clash Verge Rev / Mihomo / v2rayN 零冲突共存，给 Claude / ChatGPT / TikTok / 跨境电商 Amazon / AdsPower 锁死一把纯净静态住宅IP。**

100% 净室 Rust 自研 · 零加密隧道内核 · 仅 **~4 MiB** · 静态住宅IP 双源验货 · 固定IP 漂移毫秒级物理断网 · 独立隔离浏览器与端口池

[![Release](https://img.shields.io/github/v/release/caseyjie-create/anchorip-studio?label=Download&color=2563eb)](https://github.com/caseyjie-create/anchorip-studio/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20macOS-0f172a)](#快速上手60-秒跑通第一条固定住宅-ip)
[![Size](https://img.shields.io/badge/Installer-~3.5%20MiB%20Rust-059669)](#为什么彻底净室重构为-anchorip-studio)
[![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0-64748b)](./LICENSE)
[![Check IP](https://img.shields.io/badge/Free%20Online-IP%20%26%20WebRTC%20Check-0ea5e9)](https://anchor-ip.cc/check/)

[中文文档](./README.md) · [English](./README_EN.md) · [官方网站 anchor-ip.cc](https://anchor-ip.cc) · [免费在线检测 IP 纯净度](https://anchor-ip.cc/check/)

</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/dashboard-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/dashboard-light.png">
    <img src="./docs/assets/dashboard-light.png" alt="AnchorIP Studio UI 3.0 全球固定 IP 航线图、A+ 双 ISP 纯净度体检与独立隔离工作空间">
  </picture>
</p>

---

## 🎯 一句话定位：它解决什么问题？

很多人已经在电脑上装了 **Clash Verge Rev / Clash Meta (Mihomo) / v2rayN / FlClash / Surge** 处理日常网络，但只要做 **Claude / Claude Code / ChatGPT / Cursor 固定IP 防封、跨境电商（Amazon / Shopify / Etsy）、TikTok Shop、Stripe / PayPal 或 AdsPower 多账号防关联矩阵**，就会遇到三个致命痛点：

1. **普通节点 IP 脏且天天变** → 登录 Claude / ChatGPT / 跨境电商店铺反复弹验证甚至封号；
2. **在 Clash 里手写链式代理、固定IP 分流与多端口规则极其麻烦** → 稍微配错就漏流、且商家悄悄换 IP 时根本不会自动断网；
3. **重装或切换客户端容易抢占系统代理 / TUN 驱动** → 搞崩你原本正常的网络环境。

**AnchorIP Studio** 采用 **100% 净室 Rust + Tauri 2 架构**（安装包仅 **~3.5 MiB**，零加密隧道内核、零虚拟网卡、绝不修改系统代理与 DNS），直接**只读自动识别你现有的 Clash / Mihomo / v2rayN 本地代理端口**，把静态住宅IP 变成「可验货、可锁死、漂移瞬间物理断网、一账号一隔离环境」的专业固定IP 分流工作台。

---

## 🔌 多软件只读共存 & 全格式自动识别

无需卸载、无需迁移、无需修改你原有代理软件的任何配置：

| 兼容维度 | 自动识别与支持清单 | 说明 |
| --- | --- | --- |
| **已有本地代理软件（自动只读识别）** | **Clash Verge Rev / Clash Meta (Mihomo) / Clash for Windows / ClashX / FlClash / v2rayN / Surge / Sing-box** 等 | 严格**只读**嗅探系统当前本地代理端口（如 `7890` / `7897` / `10808` / `10809`），支持主/备双上游无缝故障切换；海外直连网络也可直接选「直连模式」。 |
| **静态住宅代理导入格式（整串快粘 & 批量导入）** | `socks5://user:pass@ip:port#备注` · `http://user:pass@ip:port` · `ip:port:user:pass` · `user:pass@ip:port` · `ip:port` | 自动解析协议、主机、端口、账密与备注，一键分配连续本地混合端口 `:18101 ~ :18199+`（单端口同时支持 HTTP & SOCKS5）。 |
| **指纹浏览器一键联动** | **AdsPower**（自动探测 `:50325` API）· **比特浏览器 BitBrowser**（自动探测 `:54345` API）· **MoreLogin**（`:40000` 只读巡检）· **HubStudio** | 一键批量推送本地固定端口或反向无损改绑已有环境（自动留备份、不丢 Cookie）；支持「保端口平滑换 IP」。 |
| **独立隔离浏览器内核** | **Chrome · Edge · Brave · Firefox · CloakBrowser（开源隐身 Chromium）· Camoufox（开源反检测）· 自定义路径** | 独立 Cookie 目录、锁定 WebRTC & 禁用 QUIC、自动对齐出口时区语言、AES-256-GCM 纯净快照、离线回环 CDP Cookie 桥接（兼容 Chrome 127+）。 |
| **AI Agent 身份底座与开发者** | **`:18100` 单端口智能分流总口** · **Claude Code / Cursor MCP 双门禁编排** · **Chrome MV3 & Firefox 容器双扩展** · **`anchor` CLI** | 单端口 TLS SNI 自动分线（免 PAC 接管 IDE / CLI / WSL2 / Docker / 手机）；支持 Per-Lease 流量硬断沙盒租借与人工接管 2FA。 |

---

## ✨ 核心特色与硬核优势

<details open>
<summary><strong>1. Fail-Closed 精确 IP 锁定 · 毫秒级内存物理防漏</strong></summary>

- 开启「精确 IP 锁」或「跨区自动断网」后，后台定时核验 + 电脑休眠唤醒瞬间即刻复检；
- 一旦商家悄悄轮换出口 IP 或跨区漂移，纯 Rust 引擎在**内存级立即切断全部活跃连接并拒绝新请求**，绝不降级直连暴露真实 IP；
- 支持飞书 / 钉钉 / 企业微信 / 通用 Webhook 远程秒级推送告警。

</details>

<details open>
<summary><strong>2. 双源五项纯净度验货 + 售后退货举证图（PNG）</strong></summary>

- **新购 IP 免入库即可五项验货**：并发双源实测出口 + 双 ISP 真住宅识别 + Proxy/VPN/黑名单检测 + 核心 6 站直通拨测（Claude / ChatGPT / Gemini / Amazon / TikTok Shop / Stripe）；
- 一键外链交叉复核 **Scamalytics / Ping0.cc / Spur.us / IPinfo**，并支持本机 DPAPI 加密配置 **ProxyCheck.io / IPQS** 实时欺诈分；
- 测出机房段、高欺诈分或频繁掉线？一键生成带时间戳、7×24 稳定性记录与目标站拦截证据的 **脱敏售后举证图（PNG）**，直接发给商家换 IP 或退款。

<p align="center">
  <img src="./docs/assets/pool-light.png" alt="AnchorIP Studio 固定 IP 池左右分栏与五项纯净度体检单">
</p>

</details>

<details open>
<summary><strong>3. 38 常用网站 + 16 桌面软件一键勾选 · 云端/本地实时热更新</strong></summary>

- 覆盖 AI 大模型、跨境电商、海外社媒、金融收款、云办公全部 38 组常用网站套件，**Claude / Anthropic 已全量补齐伴生域名与官方入站 IPv4 CIDR**（`claude.ai`、`claude.com`、`anthropic.com`、`claudeusercontent.com`、`160.79.104.0/23`、`153.61.224.0/22`）；
- 支持自定义域名、单 IP、IPv4 CIDR 网段（PAC `isInNet` 原生匹配）以及零凭据 `.anchor-rules.json` 规则包分享；
- **云端 + 本地双层热更新**：随时在 `%APPDATA%\AnchorIPStudio\routing_presets.local.json` 或软件内置编辑器实时增补规则，无需等待软件发版；已勾选套件出现新增目标时自动提示「一键补全」。

<p align="center">
  <img src="./docs/assets/routing-light.png" alt="AnchorIP Studio 38 常用网站与 16 桌面软件勾选分流及热更规则库">
</p>

</details>

<details open>
<summary><strong>4. 实时逐条走流监控 + 按量防偷跑套件 + 24h 防串号冷却锁</strong></summary>

- **「我有没有走对 IP？」真机走流核验**：任意输入网站即刻确认 PAC 是否命中、远端看到的真实出口 IP 是否一致；全宽 7 列实时逐条流量追踪（显示来源进程 `chrome.exe` / `Cursor.exe` / `AdsPower.exe`、经过链路与实走固定出口）；
- **防按量住宅流量偷跑**：单条专线支持设定每日流量上限（80% 预警、100% 自动暂停熔断），配合「耗流元凶 Top 5 揪出器」与「大文件省流排除（系统/浏览器更新直连）」；
- **多账号 24h 防串号冷却锁 & 加密迁机**：两家店铺误触同 IP 或同 `/24` C 段时启动前自动拦截提醒并推荐空闲专线；支持 AES-256-GCM 单工作空间含 Cookie 加密导出迁移。

<p align="center">
  <img src="./docs/assets/monitor-light.png" alt="AnchorIP Studio 实时流量与逐条走流监控工作台">
</p>

</details>

---

## 📊 为什么彻底净室重构为 AnchorIP Studio？

| 对比维度 | 传统代理客户端 / 手动配 Clash 规则 | AnchorIP Studio（净室固定 IP 工作台） |
| --- | --- | --- |
| **核心引擎与体积** | 集成重型内核与虚拟网卡（80–140 MiB） | **纯 Rust 标准转发引擎（~3.5 MiB，零加密隧道内核）** |
| **与 Clash / v2rayN 共存** | 抢占系统代理 / TUN，配置互相覆盖 | **严格只读自动识别已有本地端口，零冲突共存** |
| **出口 IP 漂移防护** | 靠人工查 IP，商家换 IP 后账号直接裸奔 | **内存级毫秒 Fail-Closed 物理切断，0 字节泄漏** |
| **住宅验货与退货举证** | 手动逐个开查 IP 站，维权缺凭证 | **双源五项体检 + 核心 6 站拨测 + 一键售后举证 PNG** |
| **多账号防串号隔离** | 共用日常浏览器 Cookie 或手写启动参数 | **独立 Chrome / Camoufox + WebRTC 锁 + 24h 防串号冷却** |
| **按量住宅防偷跑** | 系统/Chrome 更新悄悄烧光昂贵流量 | **每日限额熔断 + 耗流 Top 5 + 更新域自动省流直连** |
| **AI 开发者与自动化** | 每次开终端手动 export 代理变量 | **回环 CDP `:9222` + `anchor` CLI 预检 + 只读 MCP** |

---

## 🚀 快速上手（60 秒跑通第一条固定住宅 IP）

1. **下载安装**：前往 [GitHub Releases](https://github.com/caseyjie-create/anchorip-studio/releases/latest) 或 [官方网站 anchor-ip.cc/download/](https://anchor-ip.cc/download/) 下载 Windows x64（`~3.5 MiB`）或 macOS 版本。
2. **添加一条静态住宅 IP**：点击「添加专线」，粘贴任意格式代理字符串（如 `socks5://user:pass@ip:port` 或 `ip:port:user:pass`）；已有本地代理软件（如 Clash / v2rayN）选 **常规两跳（免买跳板 VPS）**，海外网络直接选 **直连模式**，系统自动完成五项体检并落锁防漂移。
3. **按你的习惯二选一使用**：
   - **最轻量（日常浏览器）**：在「分流与场景」直接勾选 Claude / ChatGPT / TikTok 等常用网站，配对 [Chrome/Edge 扩展](./packages/browser-extension) 即刻生效；
   - **强隔离（多账号 / 店铺 / AI 终端）**：一键启动独立隔离浏览器（Chrome / Camoufox）或在项目目录运行 `anchor run -- claude`；多账号矩阵可直接一键推送到 AdsPower / 比特浏览器。

---

## 🌐 合规静态住宅 IP 与配套生态参考

AnchorIP Studio 免费开源、不绑定任何服务商，你已有任意 HTTP / SOCKS5 静态住宅代理均可直接粘贴使用；如果正在选型，以下为通过实测适配的合规生态资源（部分链接含推广返佣，与软件内客观五项检测结果严格分离）：

| 类目 | 服务商 | 特点与参考价 | 适配场景 | 直达链接 |
| --- | --- | --- | --- | --- |
| **静态住宅 IP（首选）** | **IPDeep** ⭐ | `$3.20 / 月起` · 多地区独享原生静态 ISP · 支付宝/微信 | Claude / ChatGPT / TikTok / 常规两跳主力 | [前往 IPDeep ↗](https://api.anchor-ip.cc/go/ipdeep?src=gh_studio&pos=readme_zh) |
| **静态住宅 IP** | **Cliproxy** | `$1.80 / IP 起` · 长效静态 ISP · 可选运营商与租期 | 高性价比多地区静态住宅池 | [前往 Cliproxy ↗](https://api.anchor-ip.cc/go/cliproxy?src=gh_studio&pos=readme_zh) |
| **静态住宅 IP** | **MarsProxies** | `$2.99 / 单 IP` · 单 IP 起购试水 · 支付宝/PayPal | 新手买 1 个先验货测试 | [前往 MarsProxies ↗](https://api.anchor-ip.cc/go/marsproxies?src=gh_studio&pos=readme_zh) |
| **静态住宅 IP** | **IPRoyal** | `$15 / 5 IP · 30 天` · 不限流量 SOCKS5 | 多工作空间不限流量矩阵 | [前往 IPRoyal ↗](https://api.anchor-ip.cc/go/iproyal?src=gh_studio&pos=readme_zh) |
| **指纹浏览器** | **AdsPower** | 含免费环境 · 原生适配 AnchorIP 端口池 API 一键推送 | 跨境多店铺 / 10+ 账号防关联矩阵 | [前往 AdsPower ↗](https://api.anchor-ip.cc/go/adspower?src=gh_studio&pos=readme_zh) |
| **跳板 VPS（可选）** | **RackNerd** | `$21.99 / 年起` · 仅白名单三跳场景按需选购 | IP 白名单型住宅代理专属固定跳板 | [前往 RackNerd ↗](https://api.anchor-ip.cc/go/racknerd?src=gh_studio&pos=readme_zh) |
| **跳板 VPS（可选）** | **搬瓦工 BandwagonHost** | `$99.99 / 年` · 多机房独立 IPv4 | 高稳定性三跳白名单中转 | [前往搬瓦工 ↗](https://api.anchor-ip.cc/go/bandwagonhost?src=gh_studio&pos=readme_zh) |

> 💡 买完新 IP 不确定是不是真住宅？直接使用免费在线检测页 **[anchor-ip.cc/check/](https://anchor-ip.cc/check/)** 或软件内置「新购 IP 验货」先测再留用！

---

## ❓ 常见问题（中文搜索高频解答）

<details>
<summary><strong>1. 我电脑上已经装了 Clash Verge / Mihomo / v2rayN，装 AnchorIP Studio 会冲突吗？</strong></summary>

完全不会冲突。AnchorIP Studio 严格**只读检测**你电脑当前的本地代理端口（如 `7890 / 7897 / 10808`），**绝不修改系统代理、DNS、路由表或原有 Clash YAML 配置**。你日常上网继续走原来的工具，只有你勾选的网站（如 Claude、ChatGPT、TikTok）、独立隔离浏览器或指纹浏览器端口（`:18101+`）才会通过 AnchorIP Studio 叠加走到你锁死的静态住宅 IP。

</details>

<details>
<summary><strong>2. 用 Claude / Claude Code / ChatGPT / Cursor 怎么搭配静态住宅IP 与固定IP 分流防封号？</strong></summary>

在软件中粘贴任意支持账号密码的 SOCKS5 / HTTP 静态住宅IP 代理，选择「**常规两跳（免买跳板 VPS）**」即可一键验货并开启精确固定IP 锁；接着在「分流与场景」勾选 **Claude / Anthropic**（已内置 `claude.ai`、`claude.com`、`anthropic.com`、`claudeusercontent.com` 及官方入站 IPv4 网段）与 **ChatGPT / OpenAI** 并配对 Chrome 扩展，或在终端项目目录使用 `anchor run -- claude` 自动做防漂移预检。

</details>

<details>
<summary><strong>3. 怎么验证刚买的静态住宅IP 是不是真「双 ISP 原生住宅」，翻车了怎么找商家换？</strong></summary>

在「固定IP 池 → 新购 IP 验货」里免入库即可一键跑**双源出口交叉比对 + 五项纯净度评分（双 ISP / 机房 / Proxy / VPN / 黑名单）+ 核心 6 站直通实测**，并支持一键生成带时间戳与 7×24 断连记录的**脱敏售后举证图（PNG）**直接发给商家换 IP 或退款。

</details>

<details>
<summary><strong>4. 商家悄悄轮换出口 IP 时，账号会不会直接暴露本机真实 IP？</strong></summary>

不会。开启「精确 IP 锁定」或「跨区自动断网」后，后台定时核验加上休眠唤醒瞬间复检，一旦发现出口 IP 变动，纯 Rust 网关会在**内存级毫秒切断所有活跃隧道并拒绝新连接（Fail-Closed）**，绝不降级直连裸奔，同时可推送飞书 / 钉钉 / 企微告警。

</details>

<details>
<summary><strong>5. 做跨境电商 Amazon / TikTok 多店铺或 AdsPower / 比特浏览器矩阵怎么防止串号？</strong></summary>

批量粘贴整批静态住宅IP 代理自动生成 `:18101 ~ :18150` 连续本地固定IP 端口池，软件会自动**标红重复出口、标黄同 `/24` C 段碰撞**，并支持一键推送到 **AdsPower (`:50325`) / 比特浏览器 (`:54345`)**；单机轻度多号也可直接用内置独立隔离浏览器（Chrome / Camoufox）+ **24 小时同 IP / 同 `/24` 防串号冷却锁**。

</details>

<details>
<summary><strong>6. 按量计费的静态住宅IP 流量很贵，怎么防止系统或浏览器后台更新偷跑流量？</strong></summary>

AnchorIP Studio 内置三道省流护栏：① 默认开启**大文件省流排除**（自动将 Windows / Chrome / Steam 等静默更新域直连不走住宅 IP）；② 监控页提供**耗流元凶 Top 5 揪出器**一键排除；③ 单条专线支持设置**每日流量上限（80% 预警、100% 自动暂停熔断）**。

</details>

---

## 🛠️ 开发者源码构建与生态套件

本仓库包含完整桌面端源码及 3 个零依赖配套套件：

- `crates/anchor-gateway` — 纯 Rust 单端口双协议本地链式代理、`:18100` TLS SNI 智能总口、Per-Lease 流量预算沙盒与 Fail-Closed 引擎
- `src-tauri/` & `src/` — Tauri 2 + React 19 UI 3.5 桌面工作台（含内置 `russh` 零装软件 SSH 三跳、离线 CDP Cookie 桥接、粘性淘金、ASN 口碑雷达与 `:18198` 手机遥控台）
- `packages/browser-extension` — Chrome / Edge MV3 自动同步扩展（支持 15 分钟临时试走、子域名防漏嗅探与规则归因）
- `packages/firefox-extension` — Firefox Multi-Account Containers 容器级固定 IP 分流扩展
- `packages/anchorip-cli` — `anchor run / check / status / doctor --deep / pair` 零依赖开发者 CLI
- `packages/anchorip-studio-mcp` — Claude Code / Cursor 本地 MCP 服务（默认只读 + 显式双门禁 AI Agent 浏览器租借编排）

```powershell
# 本地安装与构建
pnpm install
pnpm build
cargo test --workspace
```

---

## 🛡️ 隐私与许可承诺

- **零敏感凭据上传**：代理账密、API 令牌、Webhook 地址、访问记录与完整公网 IP 全部留在本地（Windows DPAPI / AES-256-GCM 加密落盘），详见 [PRIVACY.md](./PRIVACY.md)。
- **开源许可**：本项目基于 [PolyForm Noncommercial License 1.0.0](./LICENSE) 开源（个人学习、自用与非商业研究完全免费）；商标与商业分发规范见 [TRADEMARK.md](./TRADEMARK.md)。

<div align="center">

如果 AnchorIP Studio 帮你省下了排查 IP 漂移和配环境的麻烦，欢迎右上角点一颗 ⭐ **Star** 支持持续迭代！

</div>
