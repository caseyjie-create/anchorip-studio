# AnchorIP Studio Local MCP Server

Read-only Model Context Protocol (MCP) server for **Claude Code**, **Cursor**, and **Codex**.
Allows your AI coding agent to query fixed IP lines, upstream health, PAC routing, and live observed connections — strictly read-only with zero proxy credentials exposed.

## Quick Setup (Claude Code / Cursor)
```json
{
  "mcpServers": {
    "anchorip-studio": {
      "command": "node",
      "args": ["D:/AnchorIP Studio/packages/anchorip-studio-mcp/bin/mcp-server.mjs"],
      "env": {
        "ANCHORIP_STUDIO_PORT": "18199",
        "ANCHORIP_STUDIO_TOKEN": "<从 AnchorIP Studio 设置页复制的本地令牌>"
      }
    }
  }
}
```
