import {
  AlertTriangle,
  AppWindow,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  FileCode2,
  Layers,
  Plus,
  RefreshCw,
  Terminal,
  Zap,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { maskIpDisplay } from '../data/geo-places'
import { BrandIcon } from '../data/workspace-presets'
import type { DashboardState, InstalledAiApp, WorkspaceConfig } from '../types'
import { buildShellProxySnippet, isMacDesktop } from '../utils/platform'
import { SmartRouterBar } from './SmartRouterBar'

interface AiClientMeta {
  appId: string
  nameZh: string
  nameEn: string
  iconId: string
  badgeBg: string
  badgeFg: string
  shortCode: string
  descZh: string
  descEn: string
  supportsIdeSettings: boolean
}

const CANONICAL_AI_CLIENTS: AiClientMeta[] = [
  {
    appId: 'antigravity',
    nameZh: 'Google Antigravity (反重力)',
    nameEn: 'Google Antigravity IDE',
    iconId: 'antigravity',
    badgeBg: '#1A73E8',
    badgeFg: '#FFFFFF',
    shortCode: 'AG',
    descZh: '自动把固定代理注入反重力 IDE 主进程及 language_server 子进程，防止直接点 Dock/图标绕过。',
    descEn: 'Injects fixed IP env into Antigravity and its language_server child processes.',
    supportsIdeSettings: true,
  },
  {
    appId: 'cursor',
    nameZh: 'Cursor IDE',
    nameEn: 'Cursor IDE',
    iconId: 'cursor',
    badgeBg: '#111827',
    badgeFg: '#FFFFFF',
    shortCode: 'CR',
    descZh: '支持一键环境变量拉起，也支持非破坏性写入 User/settings.json 的 http.proxy。',
    descEn: 'Launch with proxy env or safely write http.proxy into User/settings.json.',
    supportsIdeSettings: true,
  },
  {
    appId: 'claude-desktop',
    nameZh: 'Claude Desktop',
    nameEn: 'Claude Desktop',
    iconId: 'claude-web',
    badgeBg: '#D97757',
    badgeFg: '#FFFFFF',
    shortCode: 'CL',
    descZh: '官方桌面客户端一键代理注入启动，避免对话与 MCP 请求裸走本机直连。',
    descEn: 'Launch official Claude Desktop with fixed residential proxy injected.',
    supportsIdeSettings: false,
  },
  {
    appId: 'windsurf',
    nameZh: 'Windsurf IDE',
    nameEn: 'Windsurf IDE',
    iconId: 'github',
    badgeBg: '#0EA5E9',
    badgeFg: '#FFFFFF',
    shortCode: 'WS',
    descZh: 'AI 编程客户端与 Cascade 子进程一键接管，与日常浏览器规则无缝联动。',
    descEn: 'Route Windsurf IDE and Cascade child processes via fixed IP.',
    supportsIdeSettings: true,
  },
  {
    appId: 'vscode',
    nameZh: 'VS Code',
    nameEn: 'VS Code',
    iconId: 'github',
    badgeBg: '#007ACC',
    badgeFg: '#FFFFFF',
    shortCode: 'VS',
    descZh: '适配 Copilot、Claude Code 插件与终端，支持一键写入/还原 settings.json。',
    descEn: 'Ideal for Copilot & Claude Code extensions with safe settings.json toggle.',
    supportsIdeSettings: true,
  },
]

export function AiAppsHubView({
  state,
  masked = false,
  busy,
  bi,
  onLaunchAiClient,
  onConfigureIdeProxy,
  onCreateWorkspace,
  onRefreshRadar,
  onGoSettingsAi,
  onGoLegacyAppRoutes,
  onRefreshState,
  onCopyText,
  onNotify,
}: {
  state: DashboardState
  masked?: boolean
  busy?: string | null
  bi: (zh: string, en: string) => string
  onLaunchAiClient: (appId: string, lineId: string, useSmartRouter: boolean) => void
  onConfigureIdeProxy: (appId: string, proxyUrl: string | null) => void
  onCreateWorkspace: (ws: WorkspaceConfig) => Promise<WorkspaceConfig | null>
  onRefreshRadar?: () => void
  onGoSettingsAi: () => void
  onGoLegacyAppRoutes?: () => void
  onRefreshState?: () => Promise<void>
  onCopyText: (text: string, label: string) => void
  onNotify?: (kind: 'ok' | 'error', msg: string) => void
}) {
  const activeLines = useMemo(
    () => state.config.lines.filter((l) => l.enabled && !l.standby && l.localPort > 0),
    [state.config.lines],
  )
  const [selectedLineId, setSelectedLineId] = useState<string>(() => activeLines[0]?.id ?? '')
  const [useSmartRouter, setUseSmartRouter] = useState(true)
  const [shellTab, setShellTab] = useState<'posix' | 'powershell'>(() =>
    isMacDesktop() ? 'posix' : 'powershell',
  )
  const [legacyOpen, setLegacyOpen] = useState(false)

  const effectiveLineId = activeLines.some((l) => l.id === selectedLineId)
    ? selectedLineId
    : (activeLines[0]?.id ?? '')
  const selectedLine = activeLines.find((l) => l.id === effectiveLineId) ?? null
  const smartRouterPort = state.config.smartRouter?.listenPort || 18100
  const targetProxyPort = useSmartRouter ? smartRouterPort : (selectedLine?.localPort || smartRouterPort)
  const targetProxyUrl = `http://127.0.0.1:${targetProxyPort}`

  const installedMap = useMemo(() => {
    const map = new Map<string, InstalledAiApp>()
    for (const app of state.installedAiApps ?? []) {
      map.set(app.appId, app)
    }
    return map
  }, [state.installedAiApps])

  const radarMap = useMemo(() => {
    const map = new Map<string, NonNullable<DashboardState['runningAppRadar']>[number]>()
    for (const item of state.runningAppRadar ?? []) {
      map.set(item.appId, item)
    }
    return map
  }, [state.runningAppRadar])

  const cliScript = state.runtimePaths?.cliBinPath
  const cliRunCmd = cliScript
    ? `node "${cliScript}" run --line ${effectiveLineId || 'demo_us'} -- claude`
    : 'anchor run -- claude'
  const shellSnippet = buildShellProxySnippet(
    targetProxyPort,
    shellTab,
    useSmartRouter
      ? bi('AnchorIP 智能分流总口', 'AnchorIP Smart Router')
      : (selectedLine?.name ?? 'Fixed IP'),
  )

  const liveLeases = (state.agentLeases ?? []).filter(
    (l) => l.state === 'active' || l.state === 'waitingHuman' || l.state === 'resumed',
  )

  return (
    <div className="stack" style={{ gap: 14, minWidth: 0 }}>
      {/* Section 1: AI Desktop Clients Wall */}
      <section className="gh-box" style={{ minWidth: 0 }}>
        <div className="gh-box-header" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
            <h3 className="gh-box-title">
              <Zap size={14} color="var(--gh-accent)" />
              {bi('AI 桌面客户端一键固定 IP 接管', 'AI Desktop Clients — 1-Click Fixed IP Launch')}
            </h3>
            <span className="pill pill-info">
              {bi(
                `${installedMap.size} 款本机已检测`,
                `${installedMap.size} detected`,
              )}
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            {activeLines.length > 0 && (
              <select
                className="select"
                aria-label={bi('选择目标固定专线', 'Target fixed line')}
                style={{ width: 'auto', maxWidth: 220, height: 30, fontSize: 12 }}
                value={effectiveLineId}
                onChange={(e) => setSelectedLineId(e.target.value)}
              >
                {activeLines.map((l) => (
                  <option key={l.id} value={l.id}>
                    :{masked ? '••••' : l.localPort} · {l.name}
                  </option>
                ))}
              </select>
            )}
            {onRefreshRadar && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy !== null}
                onClick={onRefreshRadar}
              >
                <RefreshCw size={12} />
                {bi('刷新检测', 'Rescan')}
              </button>
            )}
          </div>
        </div>

        <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              flexWrap: 'wrap',
              padding: '9px 12px',
              borderRadius: 9,
              background: 'var(--gh-subtle)',
              border: '1px solid var(--gh-border-muted)',
              fontSize: 12,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                <input
                  type="radio"
                  name="ai-route-mode"
                  checked={useSmartRouter}
                  onChange={() => setUseSmartRouter(true)}
                />
                <span>
                  {bi(
                    `智能分流总口 :${masked ? '••••' : smartRouterPort}（推荐 · 仅 AI/规则域名走固定 IP）`,
                    `Smart Router :${masked ? '••••' : smartRouterPort} (Recommended · rule-matched only)`,
                  )}
                </span>
              </label>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                <input
                  type="radio"
                  name="ai-route-mode"
                  checked={!useSmartRouter}
                  onChange={() => setUseSmartRouter(false)}
                />
                <span>
                  {bi(
                    `整客户端锁定单线 ${selectedLine ? `:${masked ? '••••' : selectedLine.localPort}` : ''}`,
                    `Lock entire app to ${selectedLine ? `:${masked ? '••••' : selectedLine.localPort}` : 'selected line'}`,
                  )}
                </span>
              </label>
            </div>
            <span className="muted" style={{ fontSize: 11.5 }}>
              {bi(
                '重要：若客户端已从桌面图标打开，请先完全退出后再点下方「一键启动」，子进程才能完整继承代理。',
                'Tip: Quit an already-running app first, then click Launch so child processes inherit the proxy.',
              )}
            </span>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
              gap: 10,
            }}
          >
            {CANONICAL_AI_CLIENTS.map((meta) => {
              const detected = installedMap.get(meta.appId)
              const radar = radarMap.get(meta.appId)
              const isBypass = radar?.status === 'bypassing_direct'
              const isRouted =
                radar?.status === 'routed_fixed_ip' || radar?.status === 'partial_or_split'

              return (
                <div
                  key={meta.appId}
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 9,
                    padding: '12px 13px',
                    borderRadius: 10,
                    background: 'var(--gh-canvas)',
                    border: isBypass
                      ? '1px solid var(--gh-warn-border)'
                      : '1px solid var(--gh-border)',
                    minWidth: 0,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
                      <BrandIcon presetId={meta.iconId} size={16} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 700, fontSize: 13 }}>
                          {bi(meta.nameZh, meta.nameEn)}
                        </div>
                        <div className="muted mono" style={{ fontSize: 10.5, overflowWrap: 'anywhere' }}>
                          {detected
                            ? detected.displayPath
                            : bi('未在默认安装目录检测到', 'Not detected in default path')}
                        </div>
                      </div>
                    </div>
                    {isBypass ? (
                      <span className="pill pill-warn" style={{ flexShrink: 0 }}>
                        <AlertTriangle size={10} style={{ marginRight: 3 }} />
                        {bi('绕过中', 'Bypassing')}
                      </span>
                    ) : isRouted ? (
                      <span className="pill pill-ok" style={{ flexShrink: 0 }}>
                        <CheckCircle2 size={10} style={{ marginRight: 3 }} />
                        {bi('已接管', 'Routed')}
                      </span>
                    ) : detected ? (
                      <span className="pill" style={{ flexShrink: 0 }}>{bi('已安装', 'Installed')}</span>
                    ) : (
                      <span className="pill" style={{ flexShrink: 0, opacity: 0.65 }}>{bi('未安装', 'Not Found')}</span>
                    )}
                  </div>

                  <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.5 }}>
                    {bi(meta.descZh, meta.descEn)}
                  </div>

                  {detected?.ideProxyConfigured && detected.ideProxyValue && (
                    <div className="mono" style={{ fontSize: 11, color: 'var(--gh-success-fg)', overflowWrap: 'anywhere' }}>
                      settings.json: http.proxy = {masked ? maskIpDisplay(detected.ideProxyValue, true).replace(/:(\d{2,5})\b/g, ':••••') : detected.ideProxyValue}
                    </div>
                  )}

                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginTop: 'auto' }}>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busy !== null || !detected || (!useSmartRouter && !effectiveLineId)}
                      onClick={() => onLaunchAiClient(meta.appId, effectiveLineId, useSmartRouter)}
                    >
                      <Zap size={12} />
                      {bi('用固定 IP 一键启动', 'Launch on Fixed IP')}
                    </button>

                    {meta.supportsIdeSettings && detected && (
                      detected.ideProxyConfigured ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy !== null}
                          onClick={() => onConfigureIdeProxy(meta.appId, null)}
                        >
                          {bi('还原默认代理', 'Clear IDE Proxy')}
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy !== null}
                          onClick={() => onConfigureIdeProxy(meta.appId, targetProxyUrl)}
                        >
                          <FileCode2 size={12} />
                          {bi('写入 IDE 代理', 'Write IDE Proxy')}
                        </button>
                      )
                    )}

                    {effectiveLineId && (
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        disabled={busy !== null}
                        onClick={() =>
                          void onCreateWorkspace({
                            id: '',
                            name: bi(meta.nameZh, meta.nameEn),
                            kind: 'app',
                            lineId: effectiveLineId,
                            presetId: meta.appId,
                            category: 'ai',
                            browser: null,
                            startupUrls: [],
                            projectDir: null,
                            appCommand: detected?.executable || null,
                            preflightCheck: true,
                            blockWebrtcLeak: false,
                            disableQuic: false,
                            alignTimezoneLang: false,
                            createdAt: new Date().toISOString(),
                          })
                        }
                      >
                        <Plus size={12} />
                        {bi('存为快捷空间', 'Save Workspace')}
                      </button>
                    )}
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      </section>

      {/* Section 2: Smart Router Bar + Shell Env Snippets */}
      <SmartRouterBar
        settings={
          state.config.smartRouter ?? {
            enabled: false,
            listenPort: 18100,
            fallbackMode: 'upstreamOrDirect',
            allowWslDockerBridge: false,
            lanShare: false,
          }
        }
        status={state.smartRouterStatus}
        lanIp={state.lanIp}
        masked={masked}
        bi={bi}
        onUpdated={async () => {
          await onRefreshState?.()
        }}
        onCopyText={onCopyText}
        onNotify={(k, m) => onNotify?.(k, m)}
      />

      <section className="gh-box" style={{ minWidth: 0 }}>
        <div className="gh-box-header" style={{ flexWrap: 'wrap', gap: 8 }}>
          <h3 className="gh-box-title">
            <Terminal size={14} color="var(--gh-accent)" />
            {bi('终端 / CLI / Claude Code 固定 IP 启动命令', 'Terminal / CLI / Claude Code Proxy Commands')}
          </h3>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            <button
              type="button"
              className={`btn btn-sm ${shellTab === 'posix' ? 'btn-accent' : ''}`}
              onClick={() => setShellTab('posix')}
            >
              macOS / Linux (zsh/bash)
            </button>
            <button
              type="button"
              className={`btn btn-sm ${shellTab === 'powershell' ? 'btn-accent' : ''}`}
              onClick={() => setShellTab('powershell')}
            >
              Windows PowerShell
            </button>
          </div>
        </div>
        <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
            <pre
              className="mono"
              style={{
                margin: 0,
                padding: '9px 11px',
                borderRadius: 8,
                background: 'var(--gh-inset)',
                border: '1px solid var(--gh-border)',
                overflowX: 'auto',
                flex: '1 1 280px',
                fontSize: 11.5,
                whiteSpace: 'pre-wrap',
                overflowWrap: 'anywhere',
              }}
            >
              {shellSnippet}
            </pre>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                onCopyText(
                  shellSnippet,
                  bi('已复制终端固定 IP 环境变量命令', 'Copied shell proxy snippet'),
                )
              }
            >
              <Copy size={12} />
              {bi('复制命令', 'Copy')}
            </button>
          </div>

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              flexWrap: 'wrap',
              padding: '8px 11px',
              borderRadius: 8,
              background: 'var(--gh-subtle)',
              border: '1px solid var(--gh-border-muted)',
            }}
          >
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 11.5, fontWeight: 600 }}>
                {bi('更推荐：单进程包裹启动（仅该命令走固定 IP，不污染全局终端）', 'Cleaner: Single-command wrapper via Anchor CLI')}
              </div>
              <div className="mono muted" style={{ fontSize: 11.5, overflowWrap: 'anywhere' }}>
                {cliRunCmd}
              </div>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                onCopyText(cliRunCmd, bi('已复制 anchor run 命令', 'Copied anchor run command'))
              }
            >
              <Copy size={12} />
              {bi('复制', 'Copy')}
            </button>
          </div>
        </div>
      </section>

      {/* Section 3: AI Agent MCP Sandbox Status */}
      <section className="gh-box" style={{ minWidth: 0 }}>
        <div className="gh-box-header" style={{ flexWrap: 'wrap', gap: 8 }}>
          <h3 className="gh-box-title">
            <Bot size={14} color="var(--gh-accent)" />
            {bi('AI Agent MCP 隔离浏览器授权底座', 'AI Agent MCP Isolated Browser Leases')}
          </h3>
          <span className={`pill ${liveLeases.length > 0 ? 'pill-ok' : ''}`}>
            {bi(`${liveLeases.length} 个活跃租借`, `${liveLeases.length} active lease(s)`)}
          </span>
        </div>
        <div className="gh-box-body" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
          <div className="muted" style={{ fontSize: 12, flex: '1 1 240px' }}>
            {bi(
              '为 Claude Code / Cursor / Windsurf 等 Agent 提供带流量配额与超时回收的本地只读 MCP 能力，支持人工接管验证码后安全交回。',
              'Grant Claude Code / Cursor / Windsurf quota-capped, TTL-expiring local MCP access to isolated browser workspaces.',
            )}
          </div>
          <button type="button" className="btn btn-sm" onClick={onGoSettingsAi}>
            <Layers size={12} />
            {bi('前往设置安装 IDE MCP 配置 →', 'Configure IDE MCP in Settings →')}
          </button>
        </div>
      </section>

      {/* Section 4: Collapsible Windows ProxiFyre Legacy App Routing Drawer */}
      <section className="gh-box" style={{ minWidth: 0 }}>
        <button
          type="button"
          className="gh-box-header"
          style={{
            width: '100%',
            border: 'none',
            background: 'transparent',
            cursor: 'pointer',
            textAlign: 'left',
          }}
          onClick={() => setLegacyOpen((v) => !v)}
        >
          <span className="gh-box-title">
            <AppWindow size={14} color="var(--gh-fg-muted)" />
            {bi(
              `Windows 传统 .exe 进程网卡级分流（ProxiFyre · 已绑 ${state.config.appRoutes.length} 条）`,
              `Windows Legacy .exe Process Routing (ProxiFyre · ${state.config.appRoutes.length} rule(s))`,
            )}
          </span>
          {legacyOpen ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
        </button>
        {legacyOpen && (
          <div className="gh-box-body" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
            <div className="muted" style={{ fontSize: 12, flex: '1 1 260px' }}>
              {isMacDesktop()
                ? bi(
                    'macOS 不使用 WinpkFilter / ProxiFyre 驱动；在 macOS 上请优先使用上方「AI 客户端一键启动」或「独立隔离浏览器」。',
                    'ProxiFyre is Windows-only. On macOS, use 1-Click Fixed IP Launch above or Isolated Workspaces.',
                  )
                : bi(
                    '针对不支持 HTTP/SOCKS5 代理环境变量的旧版 Windows 桌面程序，可继续使用 ProxiFyre 驱动级按进程名转发。',
                    'For legacy Windows desktop executables that ignore proxy environment variables, use ProxiFyre process routing.',
                  )}
            </div>
            {onGoLegacyAppRoutes && (
              <button type="button" className="btn btn-sm" onClick={onGoLegacyAppRoutes}>
                {bi('管理 .exe 进程规则 →', 'Manage .exe Rules →')}
              </button>
            )}
          </div>
        )}
      </section>
    </div>
  )
}
