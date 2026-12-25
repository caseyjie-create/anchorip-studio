# AnchorIP Studio 浏览器助手 v0.2（Chrome / Edge MV3）

无需接管系统代理，通过原生 `chrome.proxy` PAC 脚本实现「指定网站及完整关联域名自动走 AnchorIP Studio 锁定的固定住宅 IP，其他网站原路访问」。

## v0.2 新能力
- **后台自动同步 PAC（MV3 Service Worker）**：在桌面端新增/修改 PAC 规则后，扩展每分钟自动拉取并增量热更新 Chrome 代理配置，无需手动打开弹窗切换。
- **实时标签页状态徽章**：浏览已绑定站点时图标自动显示绿标地区码（如 `US` / `JP`）；若对应固定专线触发精确 IP 漂移熔断，立刻变红显示 `LOCK` 警示。
- **一键绑定完整关联域名组**：访问 ChatGPT / Claude / Gemini / TikTok Shop / Amazon / Stripe 等站点时，可一键将登录、验证与 API 关联域名整套绑定至同一固定专线，防止分流割裂触发风控。

## 安装与配对
1. 打开 `chrome://extensions/`（或 `edge://extensions/`），开启右上角「开发者模式」；
2. 点击「加载已解压的扩展程序」，选择本文件夹；
3. 在 AnchorIP Studio 的「工作空间 → 日常浏览器无感分流」中点击「复制扩展配对码」，粘贴到扩展弹窗即可完成配对。
