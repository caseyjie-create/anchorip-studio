import { Bot, Copy, X } from 'lucide-react'
import { useState } from 'react'
import { maskFreeTextIpsAndPorts } from '../data/geo-places'
import type { FixedLineConfig, WorkspaceConfig } from '../types'

type FrameworkId = 'playwright_mcp' | 'devtools_mcp' | 'openclaw' | 'browser_use' | 'agent_browser'

export function AgentSnippetModal({
  workspace,
  line,
  masked = false,
  bi,
  onClose,
  onCopyText,
}: {
  workspace: WorkspaceConfig | null
  line?: FixedLineConfig
  masked?: boolean
  bi: (zh: string, en: string) => string
  onClose: () => void
  onCopyText: (text: string, label: string) => void
}) {
  const [fw, setFw] = useState<FrameworkId>('playwright_mcp')
  if (!workspace) return null

  const cdpPort = workspace.cdpPort || 19222
  const proxyPort = line?.localPort || 18101
  const dispCdpPort = masked ? '••••' : String(cdpPort)
  const dispProxyPort = masked ? '••••' : String(proxyPort)

  const snippets: Record<FrameworkId, { title: string; subtitle: string; code: string }> = {
    playwright_mcp: {
      title: 'Playwright MCP',
      subtitle: bi(
        '直接复用 AnchorIP Studio 启动的固定 IP 浏览器会话（含已登录 Cookie 与防 WebRTC 隔离）',
        'Attach Microsoft Playwright MCP directly to this fixed-IP CDP browser',
      ),
      code: JSON.stringify(
        {
          mcpServers: {
            playwright: {
              command: 'npx',
              args: [
                '@playwright/mcp@latest',
                `--cdp-endpoint=http://127.0.0.1:${cdpPort}`,
              ],
            },
          },
        },
        null,
        2,
      ),
    },
    devtools_mcp: {
      title: 'Chrome DevTools MCP',
      subtitle: bi(
        '官方 Chrome DevTools MCP 接管本机回环 CDP 端口',
        'Attach official Chrome DevTools MCP to this loopback CDP port',
      ),
      code: JSON.stringify(
        {
          mcpServers: {
            'chrome-devtools': {
              command: 'npx',
              args: [
                '-y',
                'chrome-devtools-mcp@latest',
                `--browser-url=http://127.0.0.1:${cdpPort}`,
              ],
            },
          },
        },
        null,
        2,
      ),
    },
    openclaw: {
      title: 'OpenClaw',
      subtitle: bi(
        'OpenClaw 本地固定住宅 IP 浏览器接管配置',
        'OpenClaw local fixed-IP browser endpoint config',
      ),
      code: JSON.stringify(
        {
          browser: {
            cdpUrl: `http://127.0.0.1:${cdpPort}`,
            proxy: `http://127.0.0.1:${proxyPort}`,
            workspaceId: workspace.id,
          },
        },
        null,
        2,
      ),
    },
    browser_use: {
      title: 'browser-use (Python)',
      subtitle: bi(
        'Python browser-use 直接接管已核验隔离浏览器，零 Cookie 丢失',
        'Connect Python browser-use to this pre-verified isolated browser',
      ),
      code: `from browser_use import Agent, Browser, BrowserConfig

browser = Browser(
    config=BrowserConfig(
        cdp_url="http://127.0.0.1:${cdpPort}",
    )
)
# Fixed residential IP line: ${line?.name ?? workspace.lineId} (127.0.0.1:${proxyPort})`,
    },
    agent_browser: {
      title: 'agent-browser / Playwright JS',
      subtitle: bi(
        'Node.js / Playwright / Vercel agent-browser 一行接管命令',
        'CLI & Node.js connectOverCDP snippet',
      ),
      code: `# CLI (agent-browser)
agent-browser --cdp http://127.0.0.1:${cdpPort} open https://anchor-ip.cc/check/

# Node.js / Playwright
const browser = await chromium.connectOverCDP("http://127.0.0.1:${cdpPort}");`,
    },
  }

  const active = snippets[fw]

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal"
        style={{ width: 'min(640px, 94vw)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
          <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Bot size={16} color="var(--gh-accent)" />
            {bi(`AI Agent 接管配置 · ${workspace.name}`, `AI Agent Snippets · ${workspace.name}`)}
          </h3>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            <X size={13} />
          </button>
        </div>

        <div className="muted" style={{ fontSize: 12 }}>
          {bi(
            `本机回环 CDP: 127.0.0.1:${dispCdpPort} · 固定通道端口: 127.0.0.1:${dispProxyPort}（也可在「设置 → AI Agent 编排授权」中开启 MCP lease_workspace 自动编排）`,
            `Loopback CDP: 127.0.0.1:${dispCdpPort} · Fixed port: 127.0.0.1:${dispProxyPort} (or enable opt-in MCP lease_workspace in Settings)`,
          )}
        </div>

        <div className="segmented" role="tablist" style={{ flexWrap: 'wrap' }}>
          {(Object.keys(snippets) as FrameworkId[]).map((id) => (
            <button key={id} type="button" aria-pressed={fw === id} onClick={() => setFw(id)}>
              {snippets[id].title}
            </button>
          ))}
        </div>

        <div className="muted" style={{ fontSize: 12 }}>
          {active.subtitle}
        </div>

        <pre
          className="mono"
          style={{
            margin: 0,
            padding: 12,
            borderRadius: 8,
            background: 'var(--gh-subtle)',
            border: '1px solid var(--gh-border)',
            fontSize: 12,
            overflowX: 'auto',
            lineHeight: 1.5,
          }}
        >
          {maskFreeTextIpsAndPorts(active.code, masked)}
        </pre>

        <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            {bi('关闭', 'Close')}
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() =>
              onCopyText(
                active.code,
                bi(`已复制 ${active.title} 接管配置`, `Copied ${active.title} config`),
              )
            }
          >
            <Copy size={12} />
            {bi(`复制 ${active.title} 配置`, `Copy ${active.title}`)}
          </button>
        </div>
      </div>
    </div>
  )
}
