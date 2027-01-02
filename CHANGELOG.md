# Changelog / 更新日志

All notable changes to **AnchorIP Studio** are documented in this file.
From `v1.3.3` onward, every GitHub Release automatically embeds the matching bilingual changelog section and SHA-256 checksums table from this file.

自 `v1.3.3` 起，每次 GitHub Release 发布均会自动从本文件提取完整的中英双语更新日志与 SHA-256 校验表。

---

## [1.3.6] - 2027-01-03

### 中文更新说明

本次更新推出 **全品类预置库大扩容 + 一等公民自定义客户端/网站组 + 智能总口原生国内直连引擎**，大幅拓展 AI 客户端、CLI 编程智能体、跨境金融与云开发覆盖面，并彻底解决 Codex 等客户端打开 `qq.com` / `.cn` 等国内网站异常的问题。

- **全品类预置库一次性扩容 & 三端强同步**：
  - 官方常用网站预置由 `39` 组扩容至 **`97` 组**（覆盖 AI 编程与大模型 `27` 组、金融/券商/加密 `22` 组、跨境电商 `15` 组、社媒与广告 `15` 组、开发者/应用商店/云平台 `18` 组）；新增 `scripts/sync-routing-presets.mjs` 自动将 `routing-presets.ts` 同步到浏览器扩展 `preset-bundles.js` 与桌面后端 `local_api.rs` 白名单，实现三端零漂移。
  - AI 桌面客户端与 CLI 智能体接管库扩容至 **`28` 款**（新增 Codex Desktop、Trae、Kiro、Zed、Cherry Studio、Chatbox、ChatWise、LM Studio、Msty、JetBrains 系列、TradingView、Codex CLI、OpenCode `--standalone`、Pi Agent `PI_PROXY_URL`、Gemini CLI、Aider、Goose、Qwen Code、OpenClaw 等）。
  - 独立隔离工作空间预置由 `19` 款扩容至 **`36` 款**；桌面 `.exe` 进程预置由 `17` 款扩容至 **`25` 款**。
- **一等公民自定义体验与渐进式分层 UI**：
  - AI 客户端页新增醒目「+ 添加自定义客户端」入口与虚线卡片，支持原生文件选择器（`.exe`/`.app`）、运行中进程列表一键拾取、自动内核识别（避免给非 Chromium 程序乱传 `--proxy-server` 导致闪退）及未检测内置项手动指定路径。
  - 网站分流页新增「+ 自定义网站/组」可视化弹窗，保存至 `routing_presets.local.json` 并通过本地 API 自动同步给浏览器扩展；新增「已启用」筛选、`已勾选置顶`、默认折叠长列表、空搜索一键加域名与响应式底部快捷添加栏。
  - CLI 智能体启动栏支持点选任意智能体并一键生成 `anchor run --smart -- <cmd>` 或 `NODE_USE_ENV_PROXY=1` 环境变量片段，已检测 CLI 支持直接拉起固定 IP 终端；CLI 新增 `--smart` 参数并补齐 `NO_PROXY=127.0.0.1,localhost,::1`。
- **智能总口 `:18100` 原生「国内直连 + 穿透 TUN/Fake-IP 物理真直连」引擎（修复 Codex 打开国内站异常 & 115网盘绕过虚拟网卡）**：
  - 新增 `DirectDomestic` 路由决策（内置 `.cn`、`qq.com` 及 `115.com` / `115cdn.net` / `baidupcs.com` / `alipan.com` / `xunlei.com` 等常见国内域名、网盘 CDN 与 CN IPv4 网段），支持客户自由填写任意域名 / `*.domain` / IP / CIDR 强制直连。
  - **穿透 Clash TUN / Fake-IP (`198.18.0.0/15`)**：`direct-domestic` 路径改为通过物理网卡直连国内公共 DNS（`223.5.5.5` / `119.29.29.29`，过滤 Fake-IP），并用 `IP_UNICAST_IF`（Windows）/ 源 IP 绑定（macOS）把 TCP Socket 直接绑到真实物理网卡出站；浏览器 PAC 开启「穿透 TUN/Fake-IP」时自动把自定义直连域送回 `:18100`。
  - 「日常浏览器分流」底部新增 **`⚡ 物理真直连 (绕过 TUN)`** 专属页签（含 6 组一键国内网盘/CDN 胶囊与自由自定义输入）；浏览器扩展新增 `⚡ 物理真直连` 按钮与子域名嗅探行 `[直连]` 快捷按钮。
  - 新增只读检测 `~/.codex/config.toml` 沙盒网络限制提示，帮助排查 Codex 内置沙盒导致的国内站访问失败。
- **底层修复与 16 组安全/分流审计加固**：
  - 统一五端（Smart Router / PAC / `/api/v1/observe` / `verify_target_route` / 浏览器扩展）Tier 2 规则优先级，避免父域名直连/省流规则覆盖更具体的固定专线子域名；显式绑定固定专线时自动清理精确直连冲突并提示子域冲突。
  - 规则热更新（`sync_smart_router` / `update_smart_router_rules_in_place`）立即切断受影响的既有旧隧道，并在拨号后、发送首字节前二次校验策略。
  - 严格限制进程零旁路检测仅对浏览器（且扩展在线）启用国内直连豁免，AI 客户端与隔离工作空间不再漏报公网直连。
  - 新增 `preset_id` 规则来源归属保护，自定义网站组（`site-custom-*`）不会抢占或误删手工规则；折叠态「一键全选」严格限定于当前可见项，并修复共享域名（如 Gemini / Antigravity）取消勾选残留。
  - 浏览器扩展（Chrome / Edge / Firefox）如实区分 `firefox_containers` / `ok` / `warn` / `sync_err`，规则同步失败不再误报防漏生效；修复 Firefox 切换容器后勾选状态内存同步问题。
  - 跨端统一 IPv4 CIDR 主机位掩码规范化（如 `203.0.113.42/24` → `203.0.113.0/24`）；修复 AWS 控制台匹配到零售组、单实例 AI 客户端重启动端口检查、AI 启动补种跳过已禁用规则、总口离线时物理直连状态真实性及配置保存失败原子回滚。
  - 接通 CLI 隔离工作空间 `appCommand` 与预置参数；CLI `--smart` 在规则与有效临时路由均为空时 Fail-Closed 阻断并统一注入 `PI_PROXY_URL`、`NODE_USE_ENV_PROXY=1` 与 `::1`；IDE 代理地址接入隐私打码；自定义客户端启动参数改用引号感知解析器。
  - 修复 `:18100` 智能总口启动客户端被误报旁路泄漏，补齐 macOS Surge `6152`/`6153` 与 `1087` 代理端口旁路识别及 `.app/Contents/MacOS/` 原生包名解析。

### English Release Notes

This release delivers a **massive preset catalog expansion, first-class custom client/site-group workflows, and a native Domestic Direct engine on Smart Router `:18100`** — expanding AI IDEs, CLI coding agents, finance/brokerage, and cloud coverage while fixing domestic site anomalies (such as `qq.com` and `.cn`) inside Codex and other AI clients.

- **Full-Category Preset Expansion & 3-Way Parity Sync**:
  - Expanded official site presets from `39` to **`97`** (AI & LLMs `27`, Finance/Brokerages/Crypto `22`, E-Commerce `15`, Social & Ads `15`, Dev/App Stores/Cloud `18`), synced deterministically from `src/data/routing-presets.ts` into `packages/browser-extension/preset-bundles.js` and `src-tauri/src/local_api.rs` via `scripts/sync-routing-presets.mjs`.
  - Expanded AI desktop client & CLI coding agent discovery to **`28`** built-in specs (including Codex Desktop, Trae, Kiro, Zed, Cherry Studio, Chatbox, LM Studio, JetBrains IDEs, TradingView, Codex CLI, OpenCode with `--standalone`, Pi Agent with `PI_PROXY_URL`, Gemini CLI, Aider, Goose, Qwen Code, and OpenClaw).
  - Expanded isolated workspace presets (`19 → 36`) and desktop `.exe` routing presets (`17 → 25`).
- **First-Class Custom UX & Progressive Disclosure**:
  - Added prominent `+ Add Custom Client` modal with native `.exe`/`.app` file picker, running-process dropdown, automatic runtime strategy inspection (preventing `--proxy-server` crashes on non-Chromium apps), and manual path override for undetected built-ins.
  - Added visual `+ Custom Site Group` modal saved to `routing_presets.local.json` and synced to the browser extension (`customSiteBundles`), plus `Enabled` filter, `Pin ticked`, progressive preset folding, empty-search 1-click add, and responsive narrow-viewport quick-add bar.
  - Added interactive CLI agent runner bar with `anchor run --smart -- <cmd>` support, `NODE_USE_ENV_PROXY=1`, and `::1` in `NO_PROXY`; CLI gains `--smart`.
- **Native Domestic Direct & Physical NIC TUN/Fake-IP Bypass Engine (`:18100`)**:
  - Added `DirectDomestic` routing (built-in `.cn`, `qq.com`, plus domestic cloud-drive CDNs such as `115.com`, `115cdn.net`, `baidupcs.com`, `alipan.com`, `xunlei.com`, and CN IPv4 CIDRs), plus unrestricted custom user `directDomains` (domains, wildcards, IPs, CIDRs).
  - **Bypasses Clash TUN / Fake-IP (`198.18.0.0/15`)**: resolves via a pure-Rust RFC 1035 DNS client bound to the physical NIC (`223.5.5.5` / `119.29.29.29`, filtering Fake-IP) and pins direct TCP sockets to the physical egress NIC (`IP_UNICAST_IF` on Windows, source IP bind on macOS). Browser PAC automatically routes custom `directDomains` through `:18100` when TUN-bypass is enabled.
  - Added the **`⚡ Physical Direct (Bypass TUN)`** tab in Browser Rules (with 6 one-click cloud-drive/CDN preset packs & freeform custom input) and 1-click Physical Direct buttons in the browser extension popup and subdomain sniffer.
  - Added read-only `~/.codex/config.toml` sandbox hint to diagnose domestic-site failures inside Codex.
- **Underlying Bug Fixes & 16 Security/Routing Audit Fixes**:
  - Unified Tier 2 specificity ordering across all 5 routing engines (Smart Router, PAC, `/api/v1/observe`, `verify_target_route`, and browser extensions) so broader parent direct/bypass rules never override more-specific fixed-IP subdomains; explicit fixed-IP binds automatically clear exact conflicting direct/bypass entries and surface child-domain conflicts.
  - Hot rule updates (`sync_smart_router` / `update_smart_router_rules_in_place`) immediately sever affected active tunnels, with post-dial policy re-verification before sending initial bytes.
  - Restricted domestic CN direct exemptions strictly to paired browser processes in zero-bypass audits so AI clients and isolated workspaces never mask direct public leaks.
  - Added `preset_id` provenance so custom site groups (`site-custom-*`) never steal or delete manual rules; scoped folded Select-All to visible presets and eliminated shared-domain residue when unchecking overlapping presets (e.g., Gemini / Antigravity).
  - Made Chrome, Edge, and Firefox extension pairing report `firefox_containers` / `ok` / `warn` / `sync_err` honestly when initial rule sync fails, and fixed Firefox container selector checkbox state syncing.
  - Canonicalized IPv4 CIDR host-bit masking across Rust, TS, and JS (`203.0.113.42/24` → `203.0.113.0/24`); fixed AWS Console matching (`site-aws`), single-instance AI relaunch port guards, `only_missing` skipping disabled rules, offline Smart Router physical-direct status accuracy, and atomic rollback on config save failures.
  - Wired `WorkspaceKind::Terminal` `appCommand` and preset args; CLI `--smart` now fails closed on empty rules/temp routes and injects `PI_PROXY_URL`, `NODE_USE_ENV_PROXY=1`, and `::1`; added `maskProxyUrlDisplay` for IDE proxy privacy masking and quote-aware CLI argument parsing (`parseCliArgs` / `formatCliArgs`).
  - Fixed `:18100` false-positive leak alarms in `collect_audit_targets`, added macOS Surge `6152`/`6153` & `1087` bypass detection plus `.app/Contents/MacOS/` native bundle parsing.

---

## [1.3.5] - 2027-01-02

### 中文更新说明

本次更新推出 **UI 4.0 全流程交互重构**，彻底解决「浏览器扩展配对码难找」「勾了规则不知道有没有生效」「独立桌面软件（如反重力 Antigravity）绕过专线」三大核心痛点，并新增免输码一键配对、本机运行中软件真走流雷达与 90 秒 4 步真机闭环引导。

- **3 组 8 栏 + 底部设置新导航（含 v1.4 路由器网关预告栏）**：按用户心智重排为「状态与核验」（总览与接入体检 / 实时走流与防漏）、「接入与使用」（日常浏览器分流 / AI 客户端与开发 / 多账号隔离空间 / 路由器与常驻网关预告）、「IP 资产与生态」（固定 IP 池 / 服务商与账本），设置页新增「浏览器扩展配对与本地 API」独立分组，全面对齐插件引导文案。
- **本机运行中软件真走流体检雷达**：只读扫描正在运行的 Antigravity（反重力）、Cursor、Claude Desktop、Windsurf、VS Code、Chrome、Edge、Firefox、Safari 与 Telegram 及其子进程树（Windows TCP 表 / macOS `lsof`），实时亮出「已走固定专线 / 部分分流 / 绕过中 / 待命」三色状态并提供一键修复按钮。
- **Google Antigravity（反重力）及 AI 桌面客户端一键接管中心**：自动探测本机已安装 AI 客户端，原生支持 macOS `.app` 包内部二进制解析与大小写全量代理环境变量注入；内置 `site-antigravity` 专属域名套件，并提供非破坏性 IDE `settings.json` 代理写入（拒绝覆盖含注释的 JSONC 文件）。
- **浏览器扩展免输码一键配对与离线防裸奔锁**：Chrome / Edge / Firefox 扩展升级支持点击「一键连接本机 AnchorIP Studio」发起 4 位确认码授权与桌面端 `/pair` 一次性票据无感配对（严格校验 `chrome-extension://` / `moz-extension://` 来源），内置三大官方商店一键跳转；Chrome/Edge 新增桌面端未启动时防裸奔锁定开关，Firefox 新增普通标签页防绕过重开与域名自动切容器。
- **4 步真机闭环引导与跨平台细节拉齐**：引导页收尾自动核验真实接入状态；监控页空态自动诊断未配对或绕过原因；macOS 自动显示 `⌘K`、生成 `zsh/bash export` 环境变量并隐藏仅 Windows 适用的 ProxiFyre 转发说明。

### English Release Notes

This release introduces the **UI 4.0 End-to-End UX Redesign**, eliminating hard-to-find extension pairing codes, silent rule confusion, and unrouted desktop AI clients (such as Google Antigravity). It adds zero-code 1-click extension pairing, a Live Running-App Socket Radar, and a 4-step live onboarding loop.

- **3-Group 8-Item Navigation + Settings Footer (including v1.4 Router Gateway preview)**: Reorganized around user intent: Observe (Dashboard / Traffic & Verify), Connect (Browser Rules / AI Apps & Dev / Workspaces / Router Gateway preview), and Assets (Fixed IP Pool / Providers & ROI), plus a dedicated `Browser Extension Pairing & Local API` section inside Settings matching the extension popup instructions.
- **Live Running-App Socket Radar**: Read-only process-tree scan of running Antigravity, Cursor, Claude Desktop, Windsurf, VS Code, Chrome, Edge, Firefox, Safari, and Telegram sockets (cached with zero idle CPU when hidden in tray), flagging bypassed apps in amber with 1-click relaunch or pairing buttons.
- **AI Desktop Client 1-Click Takeover Hub (Antigravity Included)**: Auto-discovers installed AI desktop clients across macOS (`/Applications` and `~/Applications` with `.app/Contents/MacOS` resolution) and Windows, injects both uppercase/lowercase proxy environment variables for child processes, adds the `site-antigravity` domain preset, and provides safe non-destructive IDE `settings.json` proxy writes.
- **Zero-Code 1-Click Extension Pairing & Offline Anti-Leak Lock**: Chrome, Edge, and Firefox extensions now support 4-digit confirmation approval and one-time `/pair` ticket handshake (strictly enforcing `chrome-extension://` / `moz-extension://` origins), direct official store links, Chrome/Edge offline anti-leak fail-closed toggle, and Firefox default-tab container reopening with auto-container domain pinning.
- **4-Step Closed-Loop Onboarding & macOS Parity**: Onboarding verifies real handshake/route state before finishing; empty monitor states diagnose exact causes with 1-click fixes; macOS automatically displays `⌘K`, generates `zsh/bash export` snippets, and hides Windows-only ProxiFyre settings.

---

## [1.3.4] - 2026-12-31

### 中文更新说明

本次更新降低了 Windows 退回托盘后的内存占用，修复了首页地图的航线裁切、城市误定位和多个页面的文字溢出。手动安装浏览器扩展的用户，请同时更新本页对应的扩展包。

- **退回托盘后保留草稿。** Windows 可以释放未操作的空闲总览窗口，重新打开时恢复窗口位置和大小。编辑过的页面保留未保存输入和隐私打码状态。录制规则或执行操作时暂缓休眠，后台守护和托盘急停继续工作。
- **首页地图显示完整航线。** 修复窄窗口下纽约等地的终点和标签被截断、马尼拉被识别为洛杉矶的问题，补充苏黎世等城市。相邻标签会避让。无法定位时给出提示，不再画出没有终点的航线。
- **区分历史定位与已核验出口。** 直连专线暂停时，切换无关的上游不会抹掉上次位置。历史记录仅供参考，不能用于放行。出口漂移后清除旧城市和评分，保留漂移锁。已停止监听或等待复核的专线不再显示绿色动态航线。
- **窄窗口下仍能看清并操作。** 监控页保留目标地址列，横向滚动时仍能点击断开。设置页的主备地址和端口不再挤在一起。修复了工作空间菜单越界、英文页名被遮挡、手机扫码和站点拨测按钮被裁切。长名称保留端口标识，脱敏图片也会隐藏名称中的地址和端口。
- **急停后保持暂停。** 保存此前打开的表单、同步配置或热备自动接管，都不会撤销急停。智能分流切换到「严格白名单阻断」时，也会切断未匹配规则的现有连接。
- **换出口后重新核验。** 首次锁定 IP 或地区需要两个独立来源确认同一出口。暂停期间更换出口后，旧体检结果失效。检测到漂移后，即使下次体检失败或重启应用，专线仍保持锁定。
- **减少重复工作。** 总览只刷新变化的数据，后台优先巡检受保护的专线。规则录制器支持分页，达到 4,096 组记录时自动暂停并保留最后一批，方便先保存再继续。
- **保护配置和草稿。** 配置读取或凭据解密失败时保留原文件。新建专线后，体检不会再选中同名旧专线。后台刷新也会保留未保存的 MCP 设置。
- **分流更准确。** 补全网站套件只添加缺失的规则，保留已有绑定和禁用项。临时规则到期后，新请求自动按原有规则匹配。Firefox 容器和命令行工具会复核专线与端口，避免误用已分配给其他专线的旧端口。

> **Windows 单机实测** · 退回托盘后，应用与 WebView2 子进程合计的专用工作集平均为 **6.48 MiB**（空闲总览）和 **21.59 MiB**（设置页有未保存输入）。测试使用 24 条本机回环模拟专线，关闭外部请求和定时探测。隐藏窗口约 9 秒后开始采样，约 75 秒内采集 19 次。数据不含共享内存，实际占用随负载和环境变化。

### English Release Notes

Studio now uses less memory in the Windows tray. This release also fixes clipped routes and incorrect city labels on the dashboard map, along with text overflow across the app. If you installed a browser extension manually, update it using the matching package on this release page.

- **Keep drafts when closing to the tray.** Windows can release an untouched, idle dashboard and restore its size and position when you reopen it. Edited pages retain unsaved input and privacy masking. Recording rules or running a task delays suspension. Background protection and emergency stop remain available.
- **See the full route on the dashboard map.** New York and other endpoints stay visible in narrow windows. Manila no longer matches Los Angeles, and the map now recognizes Zurich and more cities. Nearby labels adjust to avoid overlap. When an exit cannot be located, Studio explains why the route is missing.
- **Tell historical locations from verified exits.** Paused direct lines retain their last known location when an unrelated upstream changes. Historical data cannot authorize connections. Exit drift clears the previous city and score while keeping the lock in place. Stopped and unverified lines no longer show animated green routes.
- **Use controls in smaller windows.** The monitor keeps the destination column readable and the disconnect button visible during horizontal scrolling. Primary and backup addresses and ports fit in Settings. Workspace menus, English page titles, Mobile QR and site checks stay within their panels. Long line names leave room for ports. Redacted images also mask addresses and ports in custom names.
- **Emergency stops stay in effect.** Saving an older form, syncing settings or triggering automatic failover can no longer undo a stop. Switching Smart Routing to Strict Fail-Closed also cuts off existing connections that matched no rule.
- **New exits require fresh checks.** Two independent sources must agree on the exit before the first IP or region lock. Changing the exit while paused invalidates earlier checks. A drift lock survives a failed follow-up check or an app restart.
- **Less background work.** The dashboard refreshes only changed data. Protected lines get priority during checks. The rule recorder now paginates results and pauses at 4,096 groups, keeping the final batch so you can save it.
- **Safer settings and drafts.** Studio preserves the original file if it cannot read the configuration or decrypt credentials. Checks now target the newly created line even if another line has the same name. Background refreshes preserve unsaved MCP settings.
- **More accurate routing.** Completing a site bundle adds only missing rules and preserves existing assignments and disabled entries. New requests follow the original rules as soon as a temporary override expires. Firefox containers and the CLI verify line and port assignments to avoid using a reassigned port.

> **Windows measurement** · The combined private working set of Studio and its WebView2 child processes averaged **6.48 MiB** with an idle dashboard and **21.59 MiB** with unsaved settings. We used one PC with 24 simulated loopback lines, external requests and periodic probes disabled. We took 19 samples over about 75 seconds, starting 9 seconds after closing to the tray. These figures exclude shared memory. Actual usage varies by system and workload.

---

## [1.3.3] - 2026-12-29

### 中文更新说明（LTS 长期稳定封板版）

> **这是 `1.3.x` 分支的长期稳定封板版本（LTS Freeze）**：对网关内核、桌面后端、UI 3.5 交互与隐私打码、CLI / MCP、浏览器扩展以及发版打包链路完成了 4 路全量审计与系统性加固，并自本版本起正式启用自动化双语更新日志。短期内无重大变更计划，可安心长期使用。

#### 安全与防漏加固（Gateway & Fail-Closed）
- **非规范数字 IPv4 与 DNS Rebinding SSRF 防护**：统一拦截八进制/十六进制/整数简写形式的 IPv4 绕过地址；在配置本地上游代理时增加 1500ms 有界 DNS 解析检查（兼容 `198.18.0.0/15` TUN Fake-IP 段），并拦截常见 DNS Rebinding 域名回环探测。
- **零真空配额恢复与锁状态一致性**：抽取 `unpause_line_respecting_lock`，确保 `ExactIpLock` / `RegionLock` 专线在日流量滚零或上调配额后，若缺失或过期探测样本，必须先进入 `Verifying` 复核态，绝不直接降级放行。
- **长连接泄漏与优雅回收**：为所有隧道中继增加双向 1800s 空闲看门狗、半关闭 60s 排空超时与对端写错中止；`:18100` 智能总口在 `FailClosedBlock` 切换时立即轮换取消令牌切断回退隧道，并在 `allow_wsl_docker_bridge` 或局域网凭据变更时自动重启监听器。
- **SSH 三跳连接韧性**：保留健康 SSH 会话处理 `ChannelOpenFailure`，在驱逐与退出时异步发送 `disconnect`，避免长跑句柄与连接堆积。
- **全监听器 `EMFILE` 退避与对齐安全**：为专线、智能总口、租借沙盒、SSH 桥接与本地 API 的 accept 循环增加 50ms 可取消退避；Windows `GetExtendedTcpTable` / `GetAdaptersInfo` 升级为 8 字节对齐缓冲并增加重试；macOS `lsof` 进程反查增加互斥合并与 IPv4/IPv6 单族精确匹配。
- **IPv6 PAC 匹配与预检配额口径一致**：`local_api.rs` 生成 IPv6 规则时同时匹配裸地址与 `[addr]` 方括号形式；`/api/v1/status` 补充导出 `manualPaused` / `quotaPaused`；`/api/v1/agent/preflight` 改读 UTC `daily_traffic_by_line`，与配额熔断逻辑完全一致。

#### 桌面后端稳定性与长跑修复（Tauri Backend）
- **macOS 设备密钥防覆盖保护**：增加内存缓存与 `symlink_metadata` 校验，在 `EMFILE` 或密钥文件损坏时严格拒绝覆盖重建，防止已加密凭据永久丢失；新建密钥采用临时文件 + `0600` 原子替换。
- **AI Agent 租借生命周期加固**：终态租借历史上限设为 50 条防内存增长；`tick_reap` 按「流量超额 → TTL 到期 → 死 PID（≥5s）」严格顺序回收并清理 `pid`；Windows `taskkill` 前通过 `GetProcessTimes` 校验创建时间防误杀复用 PID；修复 `tracked_workspaces` 清理按 PID 匹配且正常 `Released` 不误发过期告警。
- **工作空间删除、临时目录清扫与导入安全**：`delete_workspace` 升级为异步加锁删除并清理关联 Profile / 快照目录；后台每小时自动清扫残留的阅后即焚临时目录；导入备份包同步应用开机自启设置；导入工作空间包自动清理失效浏览器路径并重分配冲突 CDP 端口；日报统计改为本地自然日口径；遥测重试支持新鲜上游列表刷新。

#### UI 3.5 交互、隐私打码与双语打磨
- **新手向导与表单防丢失**：修复已有专线时进入向导误覆盖首条专线的风险，草稿提交保留全部高级字段；关键模态框与表单（规则包、工作空间迁移包、省流排除、PAC、应用路由、平滑换 IP、加密备份与设置）在校验失败时保持弹窗打开并保留输入，防止用户重写；修复设置页切换 MCP 开关时误重置未保存表单草稿。
- **隐私打码全覆盖**：上游地址/端口、Webhook URL、Telegram Chat ID、AdsPower API Key 均随隐私打码自动脱敏为密文框；隐私打码模式下隐藏/禁用所有明文密码查看开关；默认新建专线名不再回填 `ip:port`，并遮罩界面与错误提示中的自由文本 IP 与端口。
- **轮询竞态与吞吐归零**：为 `App.tsx` 3 秒轮询增加请求序号与在途防重入保护，后台隐藏标签页自动降频暂停并在切回时立即刷新；修复 `DashboardView` 空闲时实时网速不归零的问题；修复 `TrafficMonitorView` 过滤依赖数组。
- **英文界面补全与规则合并健壮性**：补齐防关联拦截弹窗、同步目录结果、 drift-lock 原因、守护事件与 Webhook 测试提示的英文翻译；`routing-presets.ts` 增加数组类型与重复 ID 保护；`WorkspacesView` CDP 端口草稿改为字符串并校验系统监听端口冲突，自定义 `.exe` 规则自动复用已有记录 ID；`LinesPoolView` 端口重排后刷新状态并显示实际分配端口范围。

#### CLI、MCP、浏览器扩展与打包链路
- **`anchorip-cli` Windows 安全加固**：修复 `buildSpawnSpec` 在 Windows 下通过 `cmd.exe` 拼接参数导致 `&` 等字符逃逸与非零退出码丢失的问题——直接通过 `PATH`+`PATHEXT` 解析并以 `shell: false` 启动 `.exe`/`.com`，仅对 `.cmd`/`.bat` 执行严格 `^` 转义；补齐 `SIGINT`/`SIGTERM` 透传、`--line=<val>`、YAML 行内 `#` 注释剥离与 30s 启动超时。
- **`anchorip-studio-mcp` 协议加固**：支持 JSON-RPC 2.0 批处理数组请求与 `method` 类型校验；未设置环境变量时动态重读 `~/.anchorip-cli.json` 适配令牌/端口轮换；为 `apiGet`/`apiPost` 增加 8s/30s 超时并优先透传后端 `message`。
- **Chrome / Edge / Firefox 扩展修复**：
  - `pac-builder.js`：收紧 IPv6 校验、展开 `::ffff:a.b.c.d`、允许下划线子域名、生成方括号兼容条件，并将缺失/未监听/`verifying` 快照统一视为未就绪（Fail-Closed）。
  - `browser-extension/popup.js`：全面补全英文态动态文案与提示；切换 PAC 开关后立即刷新判定卡；移除最后 1 处内联样式。
  - `firefox-extension`：移除空快照豁免、在 URL 解析失败前先查容器绑定（异常 URL 对已绑定容器 Fail-Closed `:9`）、`FETCH_STUDIO_LINES` 返回对账后映射并加渲染序号防竞态、支持 `1–65535` 端口校验、空配对码提示及区分 `HTTP 401/403` 与离线。
- **纯 Node POSIX 斜杠打包 & 自动双语 Release Notes**：新增零 Python 依赖的 `scripts/lib/zip-writer.mjs` 驱动 Chrome/Edge 与 Firefox 扩展打包，强制 `/` 路径并校验清单版本与根 `package.json` 一致；新增 `scripts/extract-release-notes.mjs` 接入 GitHub Actions，自动生成带快速安装命令与 SHA-256 校验表的正式 Release 说明。

---

### English Release Notes (LTS Freeze)

> **Long-Term Stability Freeze for `1.3.x`**: Completed a 4-way full-stack audit across the Rust gateway, Tauri desktop backend, UI 3.5 frontend, CLI/MCP, browser extensions, and release automation. Starting with `v1.3.3`, every GitHub Release automatically embeds rich bilingual release notes and SHA-256 checksums.

#### Security & Fail-Closed Hardening
- **Non-canonical IPv4 & DNS rebinding SSRF guards**: Rejected octal/hex/integer IPv4 bypass encodings across SOCKS5/HTTP/LoopGuard, and added bounded 1500ms DNS SSRF validation when an upstream proxy is configured (preserving `198.18.0.0/15` TUN Fake-IP ranges) while blocking known rebinding domains.
- **Lock-safe quota recovery**: Introduced `unpause_line_respecting_lock` so `ExactIpLock` / `RegionLock` lines resuming from daily rollover or raised quota enter `Verifying` whenever probe data is missing or stale — never opening straight to `Active`.
- **Bounded stream relays & router hygiene**: Added 1800s bidirectional idle watchdogs, 60s half-close drain timeouts, and write-error peer aborts; `:18100` Smart Router now rotates its fallback cancel token on `FailClosedBlock` and restarts when WSL bridge / LAN auth settings change.
- **SSH jump handle resilience**: Preserved healthy SSH handles on `ChannelOpenFailure` and asynchronously disconnected handles on eviction and shutdown.
- **EMFILE accept backoff & alignment safety**: Added 50ms cancellable backoff to all accept loops; upgraded Windows `GetExtendedTcpTable` / `GetAdaptersInfo` buffers to 8-byte aligned allocations with retry; serialized macOS `lsof` lookups with family-scoped matching.
- **IPv6 PAC & quota API parity**: Emitted `(host === 'ip' || host === '[ip]')` rules for IPv6 targets, exported `manualPaused`/`quotaPaused` in `/api/v1/status`, and aligned `/api/v1/agent/preflight` `dailyUsedBytes` with UTC enforcement.

#### Desktop Backend & Long-Uptime Fixes
- **macOS device-key Fail-Closed protection**: Cached device key in memory and refused to overwrite corrupt/unreadable `.device.key` files via `symlink_metadata`, writing new keys atomically with `0600` permissions.
- **Agent lease lifecycle & PID-recycle safety**: Bounded terminal lease history (max 50), ordered `tick_reap` checks (`BudgetExceeded` → `Expired` → dead PID ≥5s), verified Windows `GetProcessTimes` before `taskkill`, matched PID before clearing `tracked_workspaces`, and suppressed false expiry alerts on normal `Released` transitions.
- **Cleanup & import safety**: Converted `delete_workspace` to async locked removal of profile/snapshot directories; added hourly ephemeral sandbox sweeps; applied autostart flags on backup restore; cleared missing browser paths and re-allocated conflicting CDP ports on workspace import; aligned daily digest to local day; refreshed telemetry fallback upstreams on retry.

#### UI 3.5, Privacy Masking & i18n Polish
- **Draft safety & onboarding isolation**: Prevented onboarding from silently overwriting an existing line, preserved advanced line fields on submit, kept forms/modals open with user input intact on validation failure, and stopped MCP toggle updates from resetting unrelated Settings drafts.
- **Privacy masking coverage**: Masked upstream host/port, Webhook URL, Telegram Chat ID, and AdsPower API key under privacy mode, disabled password reveal toggles while masked, stopped defaulting blank line names to `ip:port`, and masked free-text IPs/ports across views and error banners.
- **Polling & throughput accuracy**: Added sequence/in-flight guards and background-tab throttling to `App.tsx` 3s polling; fixed `DashboardView` idle throughput decay to `0 B/s`; fixed `TrafficMonitorView` `useMemo` dependency array.
- **i18n & preset robustness**: Localized remaining English messages (anti-association modal, sync directory statuses, drift-lock banner, guard events, webhook test toast); hardened `routing-presets.ts` against duplicate IDs and non-array layers; upgraded `WorkspacesView` CDP port input to string with system-port collision checks and reused existing app route IDs; refreshed actual port range after `LinesPoolView` reassignment.

#### CLI, MCP, Browser Extensions & Release Packaging
- **`anchorip-cli`**: Eliminated Windows `cmd.exe` argument injection and exit-code masking by resolving executables via `PATH`+`PATHEXT` and spawning `.exe`/`.com` with `shell: false` (escaping metacharacters strictly for `.cmd`/`.bat`); added `SIGINT`/`SIGTERM` forwarding, `--line=<val>`, inline YAML `#` comment stripping, and 30s launch timeout.
- **`anchorip-studio-mcp`**: Added JSON-RPC 2.0 batch array support, `method` type validation, 8s/30s fetch timeouts, `body.message` error preference, and dynamic `~/.anchorip-cli.json` reload on token/port rotation.
- **Browser extensions**: Tightened `pac-builder.js` IPv6 validation, `::ffff:` unwrapping, underscore hostnames, bracket matching, and strict `gateState === 'active'` checks; fully localized Chrome/Edge dynamic popup UI and refreshed verdict card on PAC toggle with zero inline styles; hardened Firefox container routing against empty snapshots, malformed URLs on bound containers (Fail-Closed `:9`), stale async renders, `1–65535` pairing ports, and `HTTP 401/403` feedback.
- **Pure-Node ZIP packagers & automated Release Notes**: Added zero-Python `scripts/lib/zip-writer.mjs` enforcing POSIX `/` entry paths and manifest-to-root version parity; wired `scripts/extract-release-notes.mjs` into `.github/workflows/release.yml` so every release includes bilingual notes, quick-install commands, and SHA-256 checksums.

---

## [1.3.2] - 2026-12-28

- **中文**：Windows NSIS 安装包内置微软 WebView2 引导器（离线/LTSC 稳装）；新装默认关闭开机自启减少首次写注册表误报；macOS Apple Silicon / Intel 双架构整包签名并上线 Homebrew Tap（`brew install --cask caseyjie-create/tap/anchorip-studio`）；Chrome/Edge/Firefox 扩展完成商店合规升级。
- **English**: Embedded WebView2 bootstrapper in Windows NSIS installer; deferred autostart to opt-in onboarding on fresh installs; shipped full-bundle ad-hoc signed macOS ARM64/x64 DMGs with official Homebrew Tap; completed Chrome/Edge/Firefox extension store compliance upgrades.

---

## [1.3.1] - 2026-12-27

- **中文**：完成 UI 3.5 全量界面重构与装机统计口径修复，同步上线新版官网 `anchor-ip.cc` 40+ 功能全景展示。
- **English**: Completed UI 3.5 workbench redesign and install telemetry accuracy fixes, alongside the refreshed `anchor-ip.cc` feature atlas.

---

## [1.3.0] - 2026-12-27

- **中文**：重磅上线 `:18100` 单端口智能分流总口、AI Agent 本地身份底座（双门禁 MCP + `:18501+` 租借沙盒 + 16 KiB 流量硬断 + 2FA 人工接管）、全网 ASN 实测口碑雷达、50 条批量免入库预检、Chrome 127+ 离线 Cookie 桥接、内置 `russh` 零部署 SSH 三跳与 `:18198` 手机局域网遥控。
- **English**: Launched `:18100` Smart Router, AI Agent Local Identity Foundation (dual-gate MCP + `:18501+` lease sandboxes + 16 KiB cutoff + human handoff), Community ASN Radar, 50-proxy batch pre-verify, Chrome 127+ offline Cookie bridge, built-in `russh` 3-hop SSH, and `:18198` mobile LAN panel.
