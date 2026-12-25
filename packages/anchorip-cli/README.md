# AnchorIP Studio CLI (`anchor`)

零依赖 Node.js ESM 开发者伴侣命令行工具。自动向上读取项目根目录的 `.anchor-ip.yaml`（不含任何敏感凭据），在启动命令前通过本地认证 API 做 **Fail-Closed 防漂移核验**，校验通过后自动注入固定住宅 IP 环境变量。

## 快速上手
```bash
# 1. 配对本地 API（从客户端「设置 → AI 开发者工具一键接入」复制）
node bin/anchor.mjs pair 18199:ast_...

# 2. 查看专线状态或核验当前项目绑定
node bin/anchor.mjs status
node bin/anchor.mjs check

# 3. 经由固定住宅 IP 启动 AI CLI / 开发命令（若已熔断将拒绝启动）
node bin/anchor.mjs run -- claude
node bin/anchor.mjs run -- codex
node bin/anchor.mjs run --line 18101 -- git push
```
