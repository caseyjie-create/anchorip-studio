import {
  AlertTriangle,
  AppWindow,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  FileCode2,
  FolderOpen,
  Layers,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { maskFreeTextIpsAndPorts, maskProxyUrlDisplay } from '../data/geo-places'
import { BrandIcon } from '../data/workspace-presets'
import type {
  AiClientCategory,
  CustomAiClientConfig,
  DashboardState,
  InstalledAiApp,
  WorkspaceConfig,
} from '../types'
import { buildShellProxySnippet, isMacDesktop } from '../utils/platform'
import { CustomAiClientModal } from './CustomAiClientModal'
import { SmartRouterBar } from './SmartRouterBar'

const STRATEGY_BADGE: Record<string, { zh: string; en: string }> = {
  electronChromium: { zh: 'Electron/Chromium', en: 'Electron' },
  nativeEnvOnly: { zh: '原生安全环境变量', en: 'Native Env' },
  tauriWebview: { zh: 'Tauri/WebView2', en: 'WebView2' },
  jvmIde: { zh: 'JetBrains/JVM', en: 'JVM IDE' },
  terminalCli: { zh: 'CLI 终端', en: 'CLI' },
}

const ICON_BY_APP_ID: Record<string, string> = {
  antigravity: 'antigravity',
  cursor: 'cursor',
  'claude-desktop': 'claude-web',
  codex: 'chatgpt',
  windsurf: 'windsurf',
  zed: 'zed',
  vscode: 'github',
  'claude-code': 'claude-code',
  'codex-cli': 'codex-cli',
  'opencode-cli': 'opencode-cli',
  'pi-cli': 'pi-cli',
  'gemini-cli': 'gemini-cli',
  tradingview: 'tradingview',
}

const CLI_CMD_FALLBACK: Record<string, { label: string; cmd: string; tool?: string }> = {
  'claude-code': { label: 'Claude Code', cmd: 'claude' },
  'codex-cli': { label: 'Codex CLI', cmd: 'codex' },
  'opencode-cli': { label: 'OpenCode', cmd: 'opencode --standalone' },
  'pi-cli': { label: 'Pi Agent', cmd: 'pi', tool: 'pi' },
  'gemini-cli': { label: 'Gemini CLI', cmd: 'gemini' },
  'aider-cli': { label: 'Aider', cmd: 'aider' },
  'goose-cli': { label: 'Goose', cmd: 'goose' },
  'qwen-cli': { label: 'Qwen Code', cmd: 'qwen' },
  'openclaw-cli': { label: 'OpenClaw', cmd: 'openclaw' },
}

type CategoryFilter = 'all' | AiClientCategory | 'custom'

export function AiAppsHubView({
  state,
  masked = false,
  busy,
  bi,
  onLaunchAiClient,
  onConfigureIdeProxy,
  onSaveCustomClient,
  onDeleteCustomClient,
  onSetBuiltinPath,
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
  onSaveCustomClient?: (client: CustomAiClientConfig) => Promise<void>
  onDeleteCustomClient?: (id: string) => Promise<void>
  onSetBuiltinPath?: (appId: string, path: string | null) => Promise<void>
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
  const [useSmartRouter, setUseSmartRouter] = useState<boolean>(() =>
    Boolean(state.smartRouterStatus?.listening || state.config.smartRouter?.enabled),
  )
  const [catFilter, setCatFilter] = useState<CategoryFilter>('all')
  const [dirOpen, setDirOpen] = useState(false)
  const [dirQuery, setDirQuery] = useState('')
  const [shellTab, setShellTab] = useState<'posix' | 'powershell'>(() =>
    isMacDesktop() ? 'posix' : 'powershell',
  )
  const [selectedCliId, setSelectedCliId] = useState<string>('claude-code')
  const [legacyOpen, setLegacyOpen] = useState(false)
  const [modalState, setModalState] = useState<{
    open: boolean
    mode: 'custom' | 'locate'
    app: InstalledAiApp | null
  }>({ open: false, mode: 'custom', app: null })

  const effectiveLineId = activeLines.some((l) => l.id === selectedLineId)
    ? selectedLineId
    : (activeLines[0]?.id ?? '')
  const selectedLine = activeLines.find((l) => l.id === effectiveLineId) ?? null
  const smartRouterPort = state.config.smartRouter?.listenPort || 18100
  const targetProxyPort = useSmartRouter ? smartRouterPort : (selectedLine?.localPort || smartRouterPort)
  const targetProxyUrl = `http://127.0.0.1:${targetProxyPort}`

  const allApps = useMemo(() => state.installedAiApps ?? [], [state.installedAiApps])

  const radarMap = useMemo(() => {
    const map = new Map<string, NonNullable<DashboardState['runningAppRadar']>[number]>()
    for (const item of state.runningAppRadar ?? []) {
      map.set(item.appId, item)
    }
    return map
  }, [state.runningAppRadar])

  const isDetected = (app: InstalledAiApp) => app.detected !== false

  const desktopApps = useMemo(
    () => allApps.filter((a) => a.category !== 'cliAgent' && a.launchStrategy !== 'terminalCli'),
    [allApps],
  )
  const cliApps = useMemo(
    () => allApps.filter((a) => a.category === 'cliAgent' || a.launchStrategy === 'terminalCli'),
    [allApps],
  )

  const filterMatches = (app: InstalledAiApp) => {
    if (catFilter === 'all') return true
    if (catFilter === 'custom') return Boolean(app.isCustom)
    return (app.category ?? 'desktopApp') === catFilter
  }

  const formatSandboxHint = (hint: string) => {
    const localized = hint.includes('network_access = false')
      ? bi(hint, 'Sandbox networking is disabled in ~/.codex/config.toml (network_access = false); external requests may be blocked by Codex itself.')
      : hint.includes('.network.domains]')
        ? bi(hint, 'Custom domain allowlist found in ~/.codex/config.toml; allow qq.com or other sites inside Codex if blocked.')
        : hint
    return maskFreeTextIpsAndPorts(localized, masked)
  }

  const readyDesktopApps = useMemo(
    () =>
      (catFilter === 'custom'
        ? allApps.filter((a) => Boolean(a.isCustom))
        : desktopApps.filter((a) => (isDetected(a) || a.isCustom) && filterMatches(a))),
    [allApps, desktopApps, catFilter],
  )
  const undetectedDesktopApps = useMemo(() => {
    const q = dirQuery.trim().toLowerCase()
    return desktopApps.filter((a) => {
      if (isDetected(a) || a.isCustom) return false
      if (!filterMatches(a)) return false
      if (!q) return true
      return (
        a.name.toLowerCase().includes(q) ||
        a.appId.toLowerCase().includes(q) ||
        (a.processNames ?? []).some((p) => p.toLowerCase().includes(q))
      )
    })
  }, [desktopApps, catFilter, dirQuery])

  const totalDetectedCount = useMemo(() => allApps.filter((a) => isDetected(a)).length, [allApps])
  const customCount = useMemo(() => allApps.filter((a) => a.isCustom).length, [allApps])

  const cliChips = useMemo(() => {
    const list: { id: string; label: string; cmd: string; detected: boolean; isCustom: boolean; tool?: string; app?: InstalledAiApp }[] = []
    const seen = new Set<string>()
    for (const a of cliApps) {
      seen.add(a.appId)
      const fb = CLI_CMD_FALLBACK[a.appId]
      const cmdParts = [
        a.isCustom && a.executable
          ? (/\s/.test(a.executable) ? `"${a.executable}"` : a.executable)
          : (fb?.cmd?.split(' ')[0] || a.displayPath || a.appId),
        ...(a.extraArgs ?? []),
      ]
      list.push({
        id: a.appId,
        label: fb?.label || a.name,
        cmd: cmdParts.join(' ').trim(),
        detected: isDetected(a),
        isCustom: Boolean(a.isCustom),
        tool: fb?.tool || (a.appId === 'pi-cli' ? 'pi' : undefined),
        app: a,
      })
    }
    for (const [id, fb] of Object.entries(CLI_CMD_FALLBACK)) {
      if (!seen.has(id)) {
        list.push({
          id,
          label: fb.label,
          cmd: fb.cmd,
          detected: false,
          isCustom: false,
          tool: fb.tool,
        })
      }
    }
    return list
  }, [cliApps])

  const activeCli = cliChips.find((c) => c.id === selectedCliId) ?? cliChips[0]
  const cliScript = state.runtimePaths?.cliBinPath
  const cliFlag = useSmartRouter ? '--smart' : `--line ${effectiveLineId || 'demo_us'}`
  const cliRunCmd = cliScript
    ? `node "${cliScript}" run ${cliFlag} -- ${activeCli?.cmd || 'claude'}`
    : `anchor run ${cliFlag} -- ${activeCli?.cmd || 'claude'}`
  const shellSnippet = buildShellProxySnippet(
    targetProxyPort,
    shellTab,
    useSmartRouter
      ? bi('AnchorIP 智能分流总口', 'AnchorIP Smart Router')
      : (selectedLine?.name ?? 'Fixed IP'),
    { tool: activeCli?.tool },
  )

  const liveLeases = (state.agentLeases ?? []).filter(
    (l) => l.state === 'active' || l.state === 'waitingHuman' || l.state === 'resumed',
  )

  return (
    <div className="stack" style={{ gap: 14, minWidth: 0 }}>
      {/* Tier A + Tier B: Desktop Clients Wall */}
      <section className="gh-box" style={{ minWidth: 0 }}>
        <div className="gh-box-header" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
            <h3 className="gh-box-title">
              <Zap size={14} color="var(--gh-accent)" />
              {bi('AI 与金融客户端固定 IP 接管', 'AI & Finance Clients — Fixed IP Launch')}
            </h3>
            <span className="pill pill-info">
              {bi(
                `已就绪 ${totalDetectedCount} / ${allApps.length}`,
                `${totalDetectedCount} / ${allApps.length} ready`,
              )}
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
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
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setModalState({ open: true, mode: 'custom', app: null })}
            >
              <Plus size={12} />
              {bi('添加自定义客户端', 'Add Custom Client')}
            </button>
            {onRefreshRadar && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy !== null}
                onClick={onRefreshRadar}
              >
                <RefreshCw size={12} />
                {bi('重新扫描', 'Rescan')}
              </button>
            )}
          </div>
        </div>

        <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {/* Route mode strip + category filter pills */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              flexWrap: 'wrap',
              padding: '8px 12px',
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
                    `智能总口 :${masked ? '••••' : smartRouterPort}（规则走固定 IP + 国内直连）`,
                    `Smart Router :${masked ? '••••' : smartRouterPort} (Rules + CN Direct)`,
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
                    `整端锁单线 ${selectedLine ? `:${masked ? '••••' : selectedLine.localPort}` : ''}`,
                    `Lock app to ${selectedLine ? `:${masked ? '••••' : selectedLine.localPort}` : 'line'}`,
                  )}
                </span>
              </label>
            </div>
            <div className="segmented" role="group">
              {(
                [
                  ['all', bi('全部', 'All')],
                  ['ide', bi('IDE', 'IDEs')],
                  ['desktopApp', bi('桌面端', 'Desktop')],
                  ['financeApp', bi('金融', 'Finance')],
                  ['custom', bi(`自定义 ${customCount}`, `Custom ${customCount}`)],
                ] as [CategoryFilter, string][]
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={catFilter === id}
                  onClick={() => setCatFilter(id)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* Tier A: Ready & Custom Grid + prominent dashed Add Custom card */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fill, minmax(min(100%, 260px), 1fr))',
              gap: 10,
            }}
          >
            {readyDesktopApps.map((app) => {
              const radar = radarMap.get(app.appId)
              const isBypass = radar?.status === 'bypassing'
              const isRouted = radar?.status === 'routed' || radar?.status === 'partial_routed'
              const strat = app.launchStrategy ? STRATEGY_BADGE[app.launchStrategy] : undefined
              const iconId = ICON_BY_APP_ID[app.appId]

              return (
                <div
                  key={app.appId}
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                    padding: '11px 12px',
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
                      {iconId ? (
                        <BrandIcon presetId={iconId} size={16} />
                      ) : (
                        <span
                          className="mono-badge"
                          style={{
                            width: 30,
                            height: 30,
                            borderRadius: 9,
                            background: app.isCustom ? 'var(--gh-accent)' : '#334155',
                            color: '#FFFFFF',
                            fontSize: 11,
                            display: 'inline-grid',
                            placeItems: 'center',
                            flexShrink: 0,
                          }}
                        >
                          {app.name.slice(0, 2).toUpperCase()}
                        </span>
                      )}
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 5, flexWrap: 'wrap' }}>
                          <strong style={{ fontSize: 13 }}>{app.name}</strong>
                          {app.isCustom && (
                            <span className="pill pill-info" style={{ fontSize: 10, padding: '0 6px' }}>
                              {bi('自定义', 'Custom')}
                            </span>
                          )}
                        </div>
                        <div className="muted mono" style={{ fontSize: 10.5, overflowWrap: 'anywhere' }}>
                          {app.displayPath}
                        </div>
                      </div>
                    </div>

                    {isBypass ? (
                      <span className="pill pill-warn" style={{ flexShrink: 0 }}>
                        <AlertTriangle size={10} style={{ marginRight: 3 }} />
                        {bi('绕过中', 'Bypass')}
                      </span>
                    ) : isRouted ? (
                      <span className="pill pill-ok" style={{ flexShrink: 0 }}>
                        <CheckCircle2 size={10} style={{ marginRight: 3 }} />
                        {bi('已接管', 'Routed')}
                      </span>
                    ) : (
                      <span className="pill" style={{ flexShrink: 0 }}>
                        {bi('就绪', 'Ready')}
                      </span>
                    )}
                  </div>

                  {strat && (
                    <div className="muted" style={{ fontSize: 11, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <span>{bi(strat.zh, strat.en)}</span>
                      {app.isPathOverridden && (
                        <span className="pill" style={{ fontSize: 9.5, padding: '0 5px' }}>
                          {bi('手动路径', 'Custom Path')}
                        </span>
                      )}
                    </div>
                  )}

                  {app.sandboxHint && (
                    <div
                      style={{
                        fontSize: 11,
                        padding: '6px 8px',
                        borderRadius: 7,
                        background: 'var(--gh-warn-bg)',
                        border: '1px solid var(--gh-warn-border)',
                        color: 'var(--gh-warn-fg)',
                        lineHeight: 1.4,
                      }}
                    >
                      {formatSandboxHint(app.sandboxHint)}
                    </div>
                  )}

                  {app.ideProxyConfigured && app.ideProxyValue && (
                    <div className="mono" style={{ fontSize: 11, color: 'var(--gh-success-fg)', overflowWrap: 'anywhere' }}>
                      {app.ideProxyKind?.kind === 'customJsonKey'
                        ? app.ideProxyKind.jsonKey
                        : app.appId === 'zed'
                          ? 'proxy'
                          : 'http.proxy'}{' '}
                      = {maskProxyUrlDisplay(app.ideProxyValue, masked)}
                    </div>
                  )}

                  <div style={{ display: 'flex', alignItems: 'center', gap: 5, flexWrap: 'wrap', marginTop: 'auto' }}>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busy !== null || !isDetected(app) || (!useSmartRouter && !effectiveLineId)}
                      onClick={() => onLaunchAiClient(app.appId, effectiveLineId, useSmartRouter)}
                    >
                      <Zap size={12} />
                      {bi('固定 IP 启动', 'Launch')}
                    </button>

                    {app.supportsIdeSettings && isDetected(app) && (
                      app.ideProxyConfigured ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy !== null}
                          onClick={() => onConfigureIdeProxy(app.appId, null)}
                        >
                          {bi('清除 IDE 代理', 'Clear Proxy')}
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy !== null}
                          onClick={() => onConfigureIdeProxy(app.appId, targetProxyUrl)}
                        >
                          <FileCode2 size={12} />
                          {bi('写入 IDE 代理', 'IDE Proxy')}
                        </button>
                      )
                    )}

                    {app.isCustom ? (
                      <>
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          title={bi('编辑自定义客户端', 'Edit custom client')}
                          onClick={() => setModalState({ open: true, mode: 'custom', app })}
                        >
                          <Pencil size={12} />
                        </button>
                        {onDeleteCustomClient && (
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            title={bi('删除自定义客户端', 'Delete custom client')}
                            onClick={() => void onDeleteCustomClient(app.appId)}
                          >
                            <Trash2 size={12} />
                          </button>
                        )}
                      </>
                    ) : (
                      app.isPathOverridden && (
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          title={bi('更改或清除手动路径', 'Edit custom path')}
                          onClick={() => setModalState({ open: true, mode: 'locate', app })}
                        >
                          <FolderOpen size={12} />
                        </button>
                      )
                    )}

                    {effectiveLineId && !app.isCustom && (
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        title={bi('存为工作空间快捷方式', 'Save as workspace')}
                        disabled={busy !== null}
                        onClick={() =>
                          void onCreateWorkspace({
                            id: '',
                            name: app.name,
                            kind: 'app',
                            lineId: effectiveLineId,
                            presetId: app.appId,
                            category: app.category === 'financeApp' ? 'finance' : 'ai',
                            browser: null,
                            startupUrls: [],
                            projectDir: null,
                            appCommand: app.executable || null,
                            preflightCheck: true,
                            blockWebrtcLeak: false,
                            disableQuic: false,
                            alignTimezoneLang: false,
                            createdAt: new Date().toISOString(),
                          })
                        }
                      >
                        <Plus size={12} />
                      </button>
                    )}
                  </div>
                </div>
              )
            })}

            {/* Prominent Dashed Add Custom Client Card */}
            <button
              type="button"
              onClick={() => setModalState({ open: true, mode: 'custom', app: null })}
              style={{
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                gap: 6,
                minHeight: 112,
                padding: 14,
                borderRadius: 10,
                border: '1.5px dashed var(--gh-border)',
                background: 'var(--gh-subtle)',
                color: 'var(--gh-fg-muted)',
                cursor: 'pointer',
              }}
            >
              <Plus size={18} color="var(--gh-accent)" />
              <strong style={{ fontSize: 12.5, color: 'var(--gh-fg)' }}>
                {bi('添加自定义客户端 / CLI', 'Add Custom Client / CLI')}
              </strong>
              <span style={{ fontSize: 11, textAlign: 'center' }}>
                {bi('支持任意 .exe / .app、运行中进程或终端智能体', 'Any .exe / .app, running process, or CLI agent')}
              </span>
            </button>
          </div>

          {/* Tier B: Collapsible Compact Directory of Undetected Built-in Presets */}
          {undetectedDesktopApps.length > 0 || dirQuery.trim() ? (
            <div style={{ borderTop: '1px solid var(--gh-border-muted)', paddingTop: 10 }}>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{ paddingLeft: 4, fontWeight: 600 }}
                onClick={() => setDirOpen((v) => !v)}
              >
                {dirOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                {bi(
                  `展开其余 ${undetectedDesktopApps.length} 款未检测到预置客户端（可手动指定路径）`,
                  `Show ${undetectedDesktopApps.length} more supported preset(s) (locate path manually)`,
                )}
              </button>

              {dirOpen && (
                <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ position: 'relative', maxWidth: 280 }}>
                    <Search
                      size={12}
                      style={{ position: 'absolute', left: 9, top: '50%', transform: 'translateY(-50%)', color: 'var(--gh-fg-muted)' }}
                    />
                    <input
                      className="input"
                      style={{ paddingLeft: 28, height: 28, fontSize: 12 }}
                      value={dirQuery}
                      onChange={(e) => setDirQuery(e.target.value)}
                      placeholder={bi('搜索 Zed / Trae / Kiro / LM Studio…', 'Filter presets…')}
                    />
                  </div>
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fill, minmax(min(100%, 240px), 1fr))',
                      gap: 6,
                    }}
                  >
                    {undetectedDesktopApps.map((app) => (
                      <div
                        key={app.appId}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 8,
                          minHeight: 46,
                          padding: '6px 10px',
                          borderRadius: 8,
                          border: '1px solid var(--gh-border-muted)',
                          background: 'var(--gh-subtle)',
                          minWidth: 0,
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontSize: 12, fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {app.name}
                          </div>
                          <div className="muted mono" style={{ fontSize: 10.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {(app.processNames ?? [])[0] || app.displayPath}
                          </div>
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ flexShrink: 0, height: 24, padding: '0 8px', fontSize: 11 }}
                          onClick={() => setModalState({ open: true, mode: 'locate', app })}
                        >
                          {bi('指定路径…', 'Locate…')}
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : null}
        </div>
      </section>

      {/* Smart Router Bar (includes v1.3.6 CN Domestic Direct toggle!) */}
      <SmartRouterBar
        settings={
          state.config.smartRouter ?? {
            enabled: false,
            listenPort: 18100,
            fallbackMode: 'upstreamOrDirect',
            bypassDomesticDirect: true,
            directDomains: [],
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

      {/* Tier C: Interactive CLI Coding Agents Bar */}
      <section className="gh-box" style={{ minWidth: 0 }}>
        <div className="gh-box-header" style={{ flexWrap: 'wrap', gap: 8 }}>
          <h3 className="gh-box-title">
            <Terminal size={14} color="var(--gh-accent)" />
            {bi('CLI 编程智能体固定 IP 启动栏', 'CLI Coding Agents — Fixed IP Runner')}
          </h3>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            <button
              type="button"
              className={`btn btn-sm ${shellTab === 'posix' ? 'btn-accent' : ''}`}
              onClick={() => setShellTab('posix')}
            >
              macOS / Linux
            </button>
            <button
              type="button"
              className={`btn btn-sm ${shellTab === 'powershell' ? 'btn-accent' : ''}`}
              onClick={() => setShellTab('powershell')}
            >
              PowerShell
            </button>
          </div>
        </div>
        <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
            {cliChips.map((chip) => (
              <button
                key={chip.id}
                type="button"
                className={`btn btn-sm ${activeCli?.id === chip.id ? 'btn-primary' : ''}`}
                onClick={() => setSelectedCliId(chip.id)}
              >
                {chip.detected && <span className="dot dot-ok" />}
                <span>{chip.label}</span>
              </button>
            ))}
          </div>

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              flexWrap: 'wrap',
              padding: '9px 11px',
              borderRadius: 8,
              background: 'var(--gh-subtle)',
              border: '1px solid var(--gh-border-muted)',
            }}
          >
            <div style={{ minWidth: 0, flex: '1 1 260px' }}>
              <div style={{ fontSize: 11.5, fontWeight: 600 }}>
                {bi(
                  `推荐：用 anchor run ${useSmartRouter ? '--smart ' : ''}单进程运行 ${activeCli?.label ?? ''}`,
                  `Recommended: run ${activeCli?.label ?? ''} isolated via Anchor CLI`,
                )}
              </div>
              <div className="mono muted" style={{ fontSize: 11.5, overflowWrap: 'anywhere' }}>
                {maskFreeTextIpsAndPorts(cliRunCmd, masked)}
              </div>
            </div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {activeCli?.detected && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busy !== null || (!useSmartRouter && !effectiveLineId)}
                  onClick={() => onLaunchAiClient(activeCli.id, effectiveLineId, useSmartRouter)}
                >
                  <Zap size={12} />
                  {bi('打开固定 IP 终端', 'Launch Terminal')}
                </button>
              )}
              {activeCli?.isCustom && activeCli.app && (
                <>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    title={bi('编辑自定义 CLI', 'Edit custom CLI')}
                    onClick={() => setModalState({ open: true, mode: 'custom', app: activeCli.app! })}
                  >
                    <Pencil size={12} />
                  </button>
                  {onDeleteCustomClient && (
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      title={bi('删除自定义 CLI', 'Delete custom CLI')}
                      onClick={() => void onDeleteCustomClient(activeCli.id)}
                    >
                      <Trash2 size={12} />
                    </button>
                  )}
                </>
              )}
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  onCopyText(cliRunCmd, bi('已复制 anchor run 命令', 'Copied anchor run command'))
                }
              >
                <Copy size={12} />
                {bi('复制命令', 'Copy')}
              </button>
            </div>
          </div>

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
                fontSize: 11,
                whiteSpace: 'pre-wrap',
                overflowWrap: 'anywhere',
              }}
            >
              {maskFreeTextIpsAndPorts(shellSnippet, masked)}
            </pre>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                onCopyText(
                  shellSnippet,
                  bi('已复制环境变量命令（含 NODE_USE_ENV_PROXY=1）', 'Copied shell proxy env snippet'),
                )
              }
            >
              <Copy size={12} />
              {bi('复制环境变量', 'Copy Env')}
            </button>
          </div>
        </div>
      </section>

      {/* AI Agent MCP Sandbox Status */}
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
              '为 Claude Code / Cursor / Windsurf / OpenCode 等 Agent 提供带流量配额与超时回收的本地只读 MCP 能力，支持人工接管后安全交回。',
              'Grant coding agents quota-capped, TTL-expiring local MCP access to isolated browser workspaces.',
            )}
          </div>
          <button type="button" className="btn btn-sm" onClick={onGoSettingsAi}>
            <Layers size={12} />
            {bi('前往设置安装 IDE MCP 配置 →', 'Configure IDE MCP in Settings →')}
          </button>
        </div>
      </section>

      {/* Collapsible Windows ProxiFyre Legacy App Routing Drawer */}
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
                    'macOS 不使用 WinpkFilter / ProxiFyre 驱动；请优先使用上方一键启动或独立隔离空间。',
                    'ProxiFyre is Windows-only. Use 1-Click Launch above or Isolated Workspaces.',
                  )
                : bi(
                    '针对不支持代理环境变量的旧版 Windows 桌面程序，可继续使用 ProxiFyre 驱动级按进程名转发。',
                    'For legacy Windows desktop executables that ignore proxy env vars, use ProxiFyre routing.',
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

      <CustomAiClientModal
        open={modalState.open}
        mode={modalState.mode}
        initialApp={modalState.app}
        customClients={state.config.customAiClients}
        bi={bi}
        onClose={() => setModalState({ open: false, mode: 'custom', app: null })}
        onSaveCustom={async (client) => {
          if (!onSaveCustomClient) return
          await onSaveCustomClient(client)
        }}
        onSetBuiltinPath={async (appId, path) => {
          if (!onSetBuiltinPath) return
          await onSetBuiltinPath(appId, path)
        }}
      />
    </div>
  )
}
