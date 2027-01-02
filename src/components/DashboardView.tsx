import {
  Activity,
  Copy,
  ExternalLink,
  Flame,
  Globe,
  Layers,
  Lock,
  Network,
  Play,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Trash2,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { openExternal } from '../api'
import { isRecentProbe, maskFreeTextIpsAndPorts, maskIpDisplay, matchingUpstream, resolveRouteGeo, routeStatus } from '../data/geo-places'
import {
  evaluateSitePresetStatus,
  SITE_ROUTING_PRESETS,
  type SiteRoutingPreset,
} from '../data/routing-presets'
import { BrandIcon } from '../data/workspace-presets'
import type { DashboardState, FixedLineConfig, ProbeReport, WorkspaceConfig } from '../types'
import {
  GlobalRouteMap,
  type MapArcItem,
  PurityScoreRing,
  RouteHopTrack,
} from './GlobalRouteMap'
import { OnboardingGuide } from './OnboardingGuide'
import { formatProbeVerdict } from './PurityScorecard'
import { RunningAppRadarCard } from './RunningAppRadarCard'
import {
  hasOnlineFixedLine,
  pickPreferredStoreBrowser,
  type ExtensionStoreBrowser,
} from './ExtensionStoreInstallBar'

function formatBytes(n: number) {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

function maskTextIps(text: string | null | undefined, masked: boolean): string {
  return maskFreeTextIpsAndPorts(text, masked)
}

function formatFreshness(
  ts: string | null | undefined,
  bi: (zh: string, en: string) => string,
): { ageSecs: number; label: string } {
  if (!ts) return { ageSecs: Infinity, label: bi('未实测', 'Unprobed') }
  const parsed = Date.parse(ts)
  if (!Number.isFinite(parsed) || parsed > Date.now()) return { ageSecs: Infinity, label: bi('时间无效', 'Invalid time') }
  const ageSecs = Math.max(0, Math.floor((Date.now() - parsed) / 1000))
  if (ageSecs < 60) return { ageSecs, label: bi(`${ageSecs}秒前实证`, `${ageSecs}s ago`) }
  if (ageSecs < 3600) {
    const mins = Math.floor(ageSecs / 60)
    return { ageSecs, label: bi(`${mins}分钟前核验`, `${mins}m ago`) }
  }
  const hrs = Math.floor(ageSecs / 3600)
  return { ageSecs, label: bi(`${hrs}小时前（待复核）`, `${hrs}h ago (Stale)`) }
}

export function DashboardView({
  state,
  trafficSample,
  sitePresets = SITE_ROUTING_PRESETS,
  bi,
  busy,
  masked = false,
  showGuide,
  onDismissGuide,
  onCheckUpstream,
  onProbeLine,
  onCreateAndProbeLine,
  onCreateWorkspace,
  onLaunchWorkspace,
  onBatchUpsertPacRules,
  onBatchDeletePacRules,
  onToggleLaunchAtLogin,
  onCopyText,
  onConfirmSwap,
  onClearEvents,
  onGoProviders,
  onGoMonitor,
  onGoRoutingSites,
  onGoRoutingIsolated,
  onGoLines,
  onRunScene,
  onLaunchSandbox,
  onGoSettingsSection,
  onStartBrowserPairing,
  onInstallFromStore,
  onLaunchAiClient,
  onRefreshRadar,
  onGoAiApps,
}: {
  state: DashboardState
  trafficSample?: { elapsedMs: number }
  sitePresets?: SiteRoutingPreset[]
  bi: (zh: string, en: string) => string
  busy: string | null
  masked?: boolean
  showGuide: boolean
  onDismissGuide: () => void
  onCheckUpstream: () => void
  onProbeLine: (lineId: string) => void
  onCreateAndProbeLine: (
    line: FixedLineConfig,
  ) => Promise<{ line: FixedLineConfig; report: ProbeReport | null } | null>
  onCreateWorkspace: (ws: WorkspaceConfig) => Promise<WorkspaceConfig | null>
  onLaunchWorkspace: (id: string) => void
  onBatchUpsertPacRules: (
    domains: string[],
    lineId: string,
    note?: string,
    onlyMissing?: boolean,
    presetId?: string | null,
  ) => Promise<void>
  onBatchDeletePacRules: (
    domains: string[],
    label?: string,
    sourcePresetId?: string | null,
  ) => Promise<void>
  onToggleLaunchAtLogin?: (enabled: boolean) => Promise<void>
  onCopyText: (text: string, label: string) => void
  onConfirmSwap: (lineId: string) => void
  onClearEvents: () => void
  onGoProviders: () => void
  onGoMonitor: () => void
  onGoRoutingSites: () => void
  onGoRoutingIsolated: () => void
  onGoLines: (lineId?: string) => void
  onRunScene?: (sceneId: string) => void
  onLaunchSandbox?: (lineId: string) => void
  onGoSettingsSection?: (section: string) => void
  onStartBrowserPairing?: () => void
  onInstallFromStore?: (kind: ExtensionStoreBrowser, viaFixedLine?: boolean) => void
  onLaunchAiClient?: (appId: string) => void
  onRefreshRadar?: () => void
  onGoAiApps?: () => void
}) {
  const { config, snapshots, upstreamHealth, probes, events, dailyTrafficBytes } = state
  const isEn = config.language === 'en'
  const activePoolLines = useMemo(
    () => config.lines.filter((l) => !l.standby && l.localPort > 0),
    [config.lines],
  )
  const standbyCount = useMemo(
    () => config.lines.filter((l) => l.standby || l.localPort <= 0).length,
    [config.lines],
  )
  const activePorts = useMemo(
    () => new Map(activePoolLines.filter(l => l.enabled).map(l => [l.id, l.localPort])),
    [activePoolLines],
  )
  const activeSnapshots = useMemo(
    () => snapshots.filter((s) => activePorts.get(s.lineId) === s.localPort),
    [snapshots, activePorts],
  )
  const [selectedLineId, setSelectedLineId] = useState<string>(
    () => config.lines.find((l) => !l.standby && l.localPort > 0)?.id ?? '',
  )

  // Live traffic throughput tracker
  const totalBytesUp = useMemo(() => snapshots.reduce((s, x) => s + x.bytesUp, 0), [snapshots])
  const totalBytesDown = useMemo(() => snapshots.reduce((s, x) => s + x.bytesDown, 0), [snapshots])
  const totalActiveConns = useMemo(
    () => snapshots.reduce((s, x) => s + x.activeConnections, 0),
    [snapshots],
  )
  const totalBlockedConns = useMemo(
    () => snapshots.reduce((s, x) => s + x.blockedConnections, 0),
    [snapshots],
  )
  const prevTrafficRef = useRef<{ ts: number; up: number; down: number } | null>(null)
  const [rates, setRates] = useState<{ upBps: number; downBps: number }>({ upBps: 0, downBps: 0 })

  useEffect(() => {
    const now = Date.now()
    const prev = prevTrafficRef.current
    if (prev && trafficSample?.elapsedMs === 0) {
      setRates({ upBps: 0, downBps: 0 })
    } else if (prev && now > prev.ts) {
      if (!trafficSample && totalBytesUp === prev.up && totalBytesDown === prev.down && now - prev.ts < 800) {
        return
      }
      const dtSecs = Math.max(0.5, (trafficSample?.elapsedMs ?? now - prev.ts) / 1000)
      const upBps = Math.max(0, Math.round((totalBytesUp - prev.up) / dtSecs))
      const downBps = Math.max(0, Math.round((totalBytesDown - prev.down) / dtSecs))
      setRates({ upBps, downBps })
    }
    prevTrafficRef.current = { ts: now, up: totalBytesUp, down: totalBytesDown }
  }, [snapshots, totalBytesUp, totalBytesDown, trafficSample])

  const activeLine =
    activePoolLines.find((l) => l.id === selectedLineId) ?? activePoolLines[0]
  const activeProbe = activeLine ? probes[activeLine.id] : undefined
  const activeSnap = activeLine
    ? activeSnapshots.find((s) => s.lineId === activeLine.id)
    : undefined
  const localApiPort = config.localApiPort || 18199
  const browserVerifyUrl = `http://127.0.0.1:${localApiPort}/verify${
    activeLine && activeLine.localPort > 0 ? `?port=${activeLine.localPort}` : ''
  }`

  // Idle dashboard updates reuse the probe object as verification ages out.
  const recentCount = activePoolLines.reduce((count, line) => count + Number(isRecentProbe(probes[line.id])), 0)
  const mapRoutes: MapArcItem[] = useMemo(() => {
    const byId = new Map(activeSnapshots.map(s => [s.lineId, s]))
    return activePoolLines.map((line) => {
      const probe = probes[line.id]
      const snap = byId.get(line.id)
      const geo = resolveRouteGeo(line, probe, matchingUpstream(upstreamHealth, snap))
      const status = routeStatus(line, snap, probe)
      return {
        id: line.id,
        label: maskTextIps(line.name, masked),
        port: line.localPort,
        from: geo.from,
        to: geo.to,
        status: status === 'blocked' ? 'bad' : status,
        selected: activeLine?.id === line.id,
      }
    })
  }, [activePoolLines, probes, activeSnapshots, upstreamHealth, activeLine?.id, masked, recentCount])

  const pausedLines = activeSnapshots.filter((s) => s.gateState === 'pausedByLock')
  const verifyingLines = activeSnapshots.filter((s) => s.gateState === 'verifying')
  const bypassLeaks = (state.bypassAudits ?? []).filter((a) => a.directBypassCount > 0)
  const listeningCount = activeSnapshots.filter((s) => s.listening).length
  const exactLockCount = activePoolLines.filter((l) => l.protectionMode === 'exactIpLock').length
  const todayStart = new Date()
  todayStart.setHours(0, 0, 0, 0)
  const todayAnomalies = events.filter(
    (e) => e.severity !== 'ok' && new Date(e.ts).getTime() >= todayStart.getTime(),
  )

  const activeSiteSummary = useMemo(() => {
    const pacByDomain = new Map(
      config.pacRules
        .filter((r) => r.enabled)
        .map((r) => [r.domain.trim().toLowerCase(), r] as const),
    )
    const matchedPresets = sitePresets.filter((p) => {
      const s = evaluateSitePresetStatus(p, pacByDomain).state
      return s === 'checked' || s === 'partial'
    })
    const presetDomainSet = new Set(
      sitePresets.flatMap((p) => p.domains.map((d) => d.toLowerCase())),
    )
    const customRules = config.pacRules.filter(
      (r) => r.enabled && !presetDomainSet.has(r.domain.trim().toLowerCase()),
    )
    return { matchedPresets, customRules }
  }, [config.pacRules, sitePresets])

  const shouldShowGuide = config.lines.length === 0 || showGuide

  const activeIsPaused = activeLine && routeStatus(activeLine, activeSnap, activeProbe) === 'blocked'

  const activeGeo = mapRoutes.find(route => route.selected)
  const activeHealth = matchingUpstream(upstreamHealth, activeSnap)
  const hasFullProbe = activeProbe?.ok && activeProbe.grade !== '-'
  const locationHint = !activeGeo ? null
    : !activeGeo.to
      ? bi('暂时无法定位当前出口，未绘制该航线', 'Exit location unavailable. This route is not plotted.')
      : !activeProbe
        ? bi('根据专线配置估算位置，待体检', 'Estimated from line settings. Check the exit to verify.')
        : activeGeo.status !== 'ok'
          ? bi('上次定位，待复核', 'Last known location, pending verification')
          : !activeGeo.from
            ? bi('中转位置未知，仅显示出口', 'Hop location unavailable. Showing the exit only.')
            : null
  const activeMidLabel =
    activeLine?.chainMode === 'direct'
      ? bi('直连方式', 'Direct')
      : activeLine?.chainMode === 'jumpChain'
        ? bi('专属跳板', 'Jump VPS')
        : bi('本机上游', 'Local Gateway')
  const activeMidValue =
    activeLine?.chainMode === 'direct'
      ? bi('免中转直连', 'No Hop')
      : activeLine?.chainMode === 'jumpChain'
        ? activeLine.jump?.host
          ? maskIpDisplay(activeLine.jump.host, masked)
          : bi('跳板 VPS', 'Jump Host')
        : upstreamHealth && !activeHealth
          ? bi('待复核', 'Pending')
        : activeHealth?.reachable
          ? `${activeHealth.countryCode ?? 'OK'} · ${activeHealth.latencyMs ?? 0}ms`
          : bi('未开启', 'Offline')
  const activeMidOnline =
    activeLine?.chainMode === 'direct' ||
    activeLine?.chainMode === 'jumpChain' ||
    Boolean(activeHealth?.reachable)

  const activeDestLabel = hasFullProbe
    ? `${activeProbe.countryCode || activeGeo?.to?.countryCode || 'IP'} · ${
        activeProbe.isDatacenter === true
          ? bi('机房', 'DC')
          : activeProbe.isDualIsp
            ? bi('双 ISP 住宅', 'Dual-ISP')
            : bi('住宅', 'Resi')
      }`
    : activeProbe?.ok ? bi('待体检', 'Unverified') : bi('静态固定出口', 'Fixed Exit')
  const activeDestValue =
    activeProbe?.city ||
    (activeGeo?.to ? (isEn ? activeGeo.to.nameEn : activeGeo.to.nameZh) : activeProbe ? '—' : activeLine?.regionTag || '—')

  const displayedExitIp = maskIpDisplay(activeProbe ? activeProbe.exitIp : activeLine?.exit.host, masked)
  const localProxyAddr = activeLine
    ? `127.0.0.1:${masked ? '••••' : activeLine.localPort}`
    : '127.0.0.1:18101'

  const activeDailyBytes = activeLine
    ? (dailyTrafficBytes?.[activeLine.id] ?? (activeSnap ? activeSnap.bytesDown + activeSnap.bytesUp : 0))
    : 0
  const activeDailyMb = activeDailyBytes / (1024 * 1024)
  const activeDailyLimitMb = activeLine?.dailyTrafficLimitMb ?? null
  const activeBudgetPct = activeDailyLimitMb
    ? Math.min(100, Math.round((activeDailyMb / Math.max(1, activeDailyLimitMb)) * 100))
    : Math.min(100, Math.max(4, Math.round((activeDailyMb / 500) * 100)))

  return (
    <div className="stack">
      {/* 60-Second 3-Step Quick Start Guide */}
      {shouldShowGuide && (
        <OnboardingGuide
          state={state}
          bi={bi}
          busy={busy}
          masked={masked}
          canDismiss={config.lines.length > 0}
          onDismiss={onDismissGuide}
          onCheckUpstream={onCheckUpstream}
          onCreateAndProbeLine={onCreateAndProbeLine}
          onCreateWorkspace={onCreateWorkspace}
          onLaunchWorkspace={onLaunchWorkspace}
          onBatchUpsertPacRules={onBatchUpsertPacRules}
          onBatchDeletePacRules={onBatchDeletePacRules}
          onToggleLaunchAtLogin={onToggleLaunchAtLogin}
          onCopyText={onCopyText}
          onGoProviders={onGoProviders}
          onGoRoutingSites={onGoRoutingSites}
          onGoLines={onGoLines}
          onStartBrowserPairing={onStartBrowserPairing}
          onInstallFromStore={onInstallFromStore}
          onGoAiApps={onGoAiApps}
        />
      )}

      {/* OS-Level Process Bypass Leak Alert Banner */}
      {bypassLeaks.length > 0 && (
        <div
          className="gh-box"
          style={{
            borderColor: 'var(--gh-danger-border)',
            background: 'var(--gh-danger-bg)',
          }}
        >
          <div
            className="gh-box-header"
            style={{
              background: 'transparent',
              borderBottomColor: 'var(--gh-danger-border)',
            }}
          >
            <h3 className="gh-box-title" style={{ color: 'var(--gh-danger-fg)' }}>
              <ShieldAlert size={15} />
              {bi(
                `检测到 ${bypassLeaks.length} 个受监控进程存在旁路直连（未走固定 IP 端口！）`,
                `Detected ${bypassLeaks.length} process(es) bypassing their fixed IP port!`,
              )}
            </h3>
            <button type="button" className="btn btn-danger btn-sm" onClick={onGoMonitor}>
              {bi('前往监控页排查 →', 'Inspect Leaks →')}
            </button>
          </div>
          <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
            {bypassLeaks.map((a) => (
              <div key={`${a.source}:${a.pid}`}>
                <strong>{a.label}</strong>{' '}
                <span className="mono muted">
                  ({a.processName} PID {a.pid})
                </span>{' '}
                — {bi(`发现 ${a.directBypassCount} 条绕过 :${masked ? '••••' : a.expectedPort} 的直连/其他代理连接`, `${a.directBypassCount} socket(s) bypassed :${masked ? '••••' : a.expectedPort}`)}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Zero-Vacuum Verifying Gate Notice */}
      {verifyingLines.length > 0 && (
        <div
          className="gh-box"
          style={{
            borderColor: 'var(--gh-warn-border)',
            background: 'var(--gh-warn-bg)',
          }}
        >
          <div className="gh-box-body" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, fontSize: 12.5 }}>
            <span style={{ color: 'var(--gh-warn-fg)', fontWeight: 600 }}>
              🟡 {bi(
                `零真空启动/唤醒复核中：${verifyingLines.map((s) => s.lineName).join('、')} 正在核验出口一致性（通过前暂不放行连接）`,
                `Zero-vacuum preflight verification running on ${verifyingLines.map((s) => s.lineName).join(', ')}`,
              )}
            </span>
          </div>
        </div>
      )}

      {/* Paused Drift Lock Alert Banner */}
      {pausedLines.length > 0 && (
        <div
          className="gh-box"
          style={{
            borderColor: 'var(--gh-danger-border)',
            background: 'var(--gh-danger-bg)',
          }}
        >
          <div
            className="gh-box-header"
            style={{
              background: 'transparent',
              borderBottomColor: 'var(--gh-danger-border)',
            }}
          >
            <h3 className="gh-box-title" style={{ color: 'var(--gh-danger-fg)' }}>
              <ShieldAlert size={15} />
              {bi(
                `${pausedLines.length} 条固定 IP 已触发防漂移自动断网保护，已物理拦截新连接`,
                `${pausedLines.length} line(s) paused by Fail-Closed Drift Lock`,
              )}
            </h3>
          </div>
          <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {pausedLines.map((snap) => (
              <div
                key={snap.lineId}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                  flexWrap: 'wrap',
                }}
              >
                <div>
                  <strong>{maskTextIps(snap.lineName, masked)}</strong>{' '}
                  <span className="mono">:{masked ? '••••' : snap.localPort}</span> —{' '}
                  {bi(
                    maskTextIps(snap.pauseReason, masked),
                    `Drift lock active — ${maskTextIps(snap.pauseReason, masked) || 'exit verification required'}`,
                  )}
                </div>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={busy !== null}
                  onClick={() => onConfirmSwap(snap.lineId)}
                >
                  {bi('复测并确认更换出口', 'Re-verify & Accept New Exit')}
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* UI 4.0 3-Light Full-Chain Readiness Strip */}
      {(() => {
        const upOk = Boolean(upstreamHealth?.reachable || upstreamHealth?.directOnline)
        const poolOk = listeningCount > 0 && pausedLines.length === 0
        const bypassingApps = (state.runningAppRadar ?? []).filter(
          (i) => i.status === 'bypassing',
        )
        const extOnline = Boolean(state.extensionStatus?.online)
        const extEverConnected = Boolean(state.extensionStatus?.everConnected)
        const preferredBrowser = pickPreferredStoreBrowser(state)
        const activeLineOnline = hasOnlineFixedLine(state)
        const clientsOk = extOnline && bypassingApps.length === 0
        return (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
              gap: 9,
              minWidth: 0,
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                padding: '9px 12px',
                borderRadius: 10,
                background: 'var(--gh-canvas)',
                border: '1px solid var(--gh-border)',
                minWidth: 0,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                <span className={`dot ${upOk ? 'dot-ok' : 'dot-warn'}`} />
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 12, fontWeight: 700 }}>{bi('① 本机上游通道', '① Local Gateway')}</div>
                  <div className="muted" style={{ fontSize: 11 }}>
                    {upstreamHealth?.reachable
                      ? bi(`已就绪 · ${upstreamHealth.latencyMs ?? 0}ms`, `Ready · ${upstreamHealth.latencyMs ?? 0}ms`)
                      : upstreamHealth?.directOnline
                        ? bi('直连模式可用', 'Direct mode OK')
                        : bi('待检测通道', 'Check gateway')}
                  </div>
                </div>
              </div>
              <button type="button" className="btn btn-sm btn-ghost" onClick={onCheckUpstream}>
                <RefreshCw size={11} />
              </button>
            </div>

            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                padding: '9px 12px',
                borderRadius: 10,
                background: 'var(--gh-canvas)',
                border: '1px solid var(--gh-border)',
                minWidth: 0,
                cursor: 'pointer',
              }}
              onClick={() => onGoLines()}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                <span className={`dot ${poolOk ? 'dot-ok' : pausedLines.length > 0 ? 'dot-danger' : 'dot-warn'}`} />
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 12, fontWeight: 700 }}>{bi('② 固定住宅 IP 池', '② Fixed IP Pool')}</div>
                  <div className="muted" style={{ fontSize: 11 }}>
                    {pausedLines.length > 0
                      ? bi(`${pausedLines.length} 条防漂移暂停中`, `${pausedLines.length} drift-locked`)
                      : bi(`${listeningCount}/${activePoolLines.length} 条在网锁定`, `${listeningCount}/${activePoolLines.length} listening`)}
                  </div>
                </div>
              </div>
            </div>

            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                padding: '9px 12px',
                borderRadius: 10,
                background: clientsOk ? 'var(--gh-canvas)' : 'var(--gh-warn-bg)',
                border: clientsOk ? '1px solid var(--gh-border)' : '1px solid var(--gh-warn-border)',
                minWidth: 0,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                <span className={`dot ${clientsOk ? 'dot-ok' : 'dot-warn'}`} />
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 12, fontWeight: 700 }}>{bi('③ 浏览器与客户端', '③ Browser & Apps')}</div>
                  <div className="muted" style={{ fontSize: 11 }}>
                    {bypassingApps.length > 0
                      ? bi(`${bypassingApps.length} 款软件绕过专线`, `${bypassingApps.length} bypassing`)
                      : extOnline
                        ? bi('扩展已连接 · 就绪', 'Extension online')
                        : extEverConnected
                          ? bi('扩展已安装 · 当前离线', 'Extension offline')
                          : bi('未安装浏览器扩展', 'Extension not installed')}
                  </div>
                </div>
              </div>
              <div style={{ display: 'flex', gap: 4, flexShrink: 0 }}>
                {!extOnline && !extEverConnected && onInstallFromStore && (
                  <button
                    type="button"
                    className="btn btn-emerald btn-sm"
                    disabled={busy !== null}
                    onClick={() =>
                      onInstallFromStore(
                        preferredBrowser,
                        preferredBrowser === 'chrome' && activeLineOnline,
                      )
                    }
                  >
                    {bi('装插件', 'Install')}
                  </button>
                )}
                {!extOnline && onStartBrowserPairing ? (
                  <button
                    type="button"
                    className={`btn btn-sm ${!extEverConnected && onInstallFromStore ? '' : 'btn-emerald'}`}
                    style={{ flexShrink: 0 }}
                    onClick={onStartBrowserPairing}
                  >
                    {bi('配对', 'Pair')}
                  </button>
                ) : bypassingApps.length > 0 && onGoAiApps ? (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    style={{ flexShrink: 0 }}
                    onClick={onGoAiApps}
                  >
                    {bi('接管', 'Fix')}
                  </button>
                ) : null}
              </div>
            </div>
          </div>
        )
      })()}

      {/* Top 4-Card Precision KPI Ribbon */}
      <div className="kpi-grid">
        <div className="kpi-tile">
          <div className="kpi-tile-label">
            <span>{bi('在网固定航线', 'Active Fixed Lines')}</span>
            <span className={`dot ${listeningCount > 0 ? 'dot-ok' : 'dot-warn'}`} />
          </div>
          <div className="kpi-tile-num mono">
            {listeningCount}{' '}
            <span className="muted" style={{ fontSize: 13, fontWeight: 500 }}>
              / {activePoolLines.length}
              {standbyCount > 0
                ? bi(` (+${standbyCount} 热备)`, ` (+${standbyCount} standby)`)
                : ''}
            </span>
          </div>
          <div className="muted" style={{ fontSize: 11.5 }}>
            {bi(
              `精确 IP 锁定 ${exactLockCount} 条 · 零系统劫持`,
              `${exactLockCount} exact-locked · zero hijack`,
            )}
          </div>
        </div>

        <div className="kpi-tile" style={{ cursor: 'pointer' }} onClick={onGoMonitor}>
          <div className="kpi-tile-label">
            <span>{bi('实时隧道吞吐', 'Live Throughput')}</span>
            <Activity size={13} color="var(--gh-accent)" />
          </div>
          <div className="kpi-tile-num mono" style={{ color: 'var(--gh-accent)' }}>
            ↓ {formatBytes(rates.downBps)}/s
          </div>
          <div className="muted mono" style={{ fontSize: 11.5 }}>
            {totalActiveConns} {bi('活跃', 'live')} · ↑ {formatBytes(rates.upBps)}/s ·{' '}
            {formatBytes(totalBytesDown + totalBytesUp)}
          </div>
        </div>

        <div className="kpi-tile">
          <div className="kpi-tile-label">
            <span>{bi('今日防漂移守护', 'Drift Guard Today')}</span>
            <ShieldCheck
              size={13}
              color={todayAnomalies.length > 0 ? 'var(--gh-warn-fg)' : 'var(--gh-success-fg)'}
            />
          </div>
          <div
            className="kpi-tile-num mono"
            style={{
              color:
                todayAnomalies.length > 0 ? 'var(--gh-warn-fg)' : 'var(--gh-success-fg)',
            }}
          >
            {todayAnomalies.length === 0
              ? bi('0 漂移', '0 Drift')
              : bi(`${todayAnomalies.length} 告警`, `${todayAnomalies.length} Alerts`)}
          </div>
          <div className="muted" style={{ fontSize: 11.5 }}>
            {totalBlockedConns > 0
              ? bi(`物理拦截泄漏 ${totalBlockedConns} 次`, `${totalBlockedConns} leaks blocked`)
              : bi('Fail-Closed 物理防漏就绪', 'Fail-Closed Kill-Switch armed')}
          </div>
        </div>

        <div className="kpi-tile" style={{ cursor: 'pointer' }} onClick={onGoRoutingIsolated}>
          <div className="kpi-tile-label">
            <span>{bi('隔离与分流规则', 'Isolated & Routed')}</span>
            <Layers size={13} color="var(--gh-fg-muted)" />
          </div>
          <div className="kpi-tile-num mono">
            {config.workspaces.length}{' '}
            <span className="muted" style={{ fontSize: 13, fontWeight: 500 }}>
              {bi('个环境', 'spaces')}
            </span>
          </div>
          <div className="muted" style={{ fontSize: 11.5 }}>
            {bi(
              `${config.pacRules.length} 条网站规则 · ${config.appRoutes.length} 款软件`,
              `${config.pacRules.length} site rules · ${config.appRoutes.length} apps`,
            )}
          </div>
        </div>
      </div>

      {/* Signature Dark Observatory Hero: Global Flight-Path Map + Live Telemetry Instrument */}
      <section className="gh-box">
        <div className="radar-split">
          <div className="radar-stage">
            <div className="radar-overlay-top">
              <div className="radar-overlay-pills">
                {mapRoutes.length > 0 ? (
                  mapRoutes.map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      title={r.label}
                      aria-pressed={r.selected}
                      className={`route-pill ${r.selected ? 'active' : ''}`}
                      onClick={() => setSelectedLineId(r.id)}
                    >
                      <span
                        className={`dot ${
                          r.status === 'ok'
                            ? 'dot-ok'
                            : r.status === 'bad'
                              ? 'dot-danger'
                              : r.status === 'warn'
                                ? 'dot-warn'
                                : 'dot-blue'
                        }`}
                      />
                      <span className="route-name">{r.label}</span>
                      <span className="mono" style={{ opacity: 0.78, fontSize: 10.5 }}>
                        :{masked ? '••••' : r.port}
                      </span>
                    </button>
                  ))
                ) : (
                  <span className="route-pill">
                    <Radar size={12} />
                    {bi('全球固定 IP 航线图', 'Global Fixed IP Radar')}
                  </span>
                )}
              </div>

              <button
                type="button"
                className="route-pill"
                onClick={() => void openExternal(browserVerifyUrl)}
                title={bi(
                  '在浏览器内实测当前真实公网出口 IP、WebRTC 零泄漏与时区一致性',
                  'Verify real browser exit IP, WebRTC leak protection, and timezone alignment',
                )}
              >
                <ExternalLink size={11} />
                <span>{bi('浏览器真走流自检', 'Browser IP Check')}</span>
              </button>
            </div>

            <GlobalRouteMap
              routes={mapRoutes}
              onSelect={setSelectedLineId}
              masked={masked}
              isEn={isEn}
              emptyHint={bi(
                '添加第一条静态住宅 IP 后，这里将实时绘制全球航线轨迹',
                'Add your first fixed IP line to plot live global flight paths',
              )}
            />

            {locationHint && <div className="radar-location-hint">{locationHint}</div>}
            <div className="radar-footer">
              <span>
                {activeLine ? (
                  <>
                    {bi('当前航线：', 'Active route: ')}
                    <strong className="route-name" title={activeGeo?.label}>{activeGeo?.label}</strong>
                    {' · '}
                    <span className="mono">:{masked ? '••••' : activeLine.localPort}</span>
                    {' → '}
                    {activeMidValue}
                    {' → '}
                    {maskTextIps(activeDestValue, masked)}
                    {activeProbe?.latencyMs ? ` (${activeProbe.latencyMs}ms)` : ''}
                  </>
                ) : (
                  bi('等待配置固定住宅 IP 专线…', 'Waiting for fixed residential IP configuration…')
                )}
              </span>
              <span style={{ whiteSpace: 'nowrap', opacity: 0.8 }}>
                {bi('零系统代理劫持', 'Zero Sysproxy Hijack')}
              </span>
            </div>
          </div>

          <div className="telemetry-pane">
            {activeLine ? (
              <>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    {activeIsPaused ? (
                      <span className="gh-label gh-label-danger">
                        <ShieldAlert size={11} />
                        {bi('已熔断拦截', 'Fail-Closed Blocked')}
                      </span>
                    ) : activeSnap?.gateState === 'verifying' ? (
                      <span className="gh-label gh-label-warn">
                        <RefreshCw size={11} />
                        {bi('零真空复核中', 'Verifying Gate')}
                      </span>
                    ) : activeLine.protectionMode === 'exactIpLock' ? (
                      <span className="gh-label gh-label-ok">
                        <Lock size={11} />
                        {bi('精确 IP 锁定', 'Exact IP Lock')}
                      </span>
                    ) : activeLine.protectionMode === 'regionLock' ? (
                      <span className="gh-label gh-label-info">
                        <Lock size={11} />
                        {bi('同区锁定', 'Region Lock')}
                      </span>
                    ) : (
                      <span className="gh-label">{bi('仅监测', 'Monitor Only')}</span>
                    )}

                    {(() => {
                      if (!activeProbe?.ok) return null
                      if (activeProbe.rotationDetected) {
                        return (
                          <span className="gh-label gh-label-danger">
                            {bi('🔴 疑似伪静态/轮换', '🔴 Rotation Detected')}
                          </span>
                        )
                      }
                      const fresh = formatFreshness(
                        activeProbe.sentinelCheckedAt || activeProbe.probedAt,
                        bi,
                      )
                      const isFresh = fresh.ageSecs <= 120 && activeGeo?.status === 'ok'
                      const isStale = fresh.ageSecs >= 300 || activeGeo?.status !== 'ok'
                      const witnessTag =
                        (activeProbe.witnessCount ?? 0) >= 3
                          ? bi(' · 三源一致', ' · 3-Witness')
                          : activeProbe.dualSourceMatch
                            ? bi(' · 双源一致', ' · 2-Witness')
                            : ''
                      return (
                        <span
                          className={`gh-label mono ${
                            isStale ? 'gh-label-warn' : isFresh ? 'gh-label-ok' : ''
                          }`}
                          title={bi(
                            '由 30 秒轻量哨兵与三源体检持续刷新，超过 5 分钟自动标黄待复核',
                            'Continuously refreshed by the 30s lightweight sentinel & 3-source probe',
                          )}
                        >
                          {isStale
                            ? bi(`🟡 待复核 · ${fresh.label}`, `🟡 Stale · ${fresh.label}`)
                            : `🟢 ${fresh.label}${witnessTag}`}
                        </span>
                      )
                    })()}

                    {activeProbe?.ok && activeProbe.asn && (
                      <span className="gh-label mono" title={activeProbe.org ?? activeProbe.asn}>
                        {activeProbe.asn}
                      </span>
                    )}
                  </div>

                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 10,
                    }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div
                        className="mono"
                        style={{
                          fontSize: 20,
                          fontWeight: 750,
                          letterSpacing: '-0.025em',
                          color: 'var(--gh-fg)',
                          lineHeight: 1.2,
                        }}
                      >
                        {displayedExitIp}
                      </div>
                      <div
                        className="muted"
                        style={{
                          marginTop: 3,
                          fontSize: 11.5,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                        title={
                          activeProbe?.ok
                            ? [activeProbe.country, activeProbe.city, activeProbe.org]
                                .filter(Boolean)
                                .join(' · ')
                            : undefined
                        }
                      >
                        {activeProbe?.ok
                          ? [
                              activeProbe.countryCode || activeProbe.country,
                              activeProbe.city,
                              activeProbe.org,
                            ]
                              .filter(Boolean)
                              .join(' · ')
                          : bi('待执行真伪体检与出口核验', 'Run probe to verify exit & purity')}
                      </div>
                      {hasFullProbe && (
                        <div
                          style={{
                            marginTop: 3,
                            fontSize: 11.5,
                            fontWeight: 600,
                            color: activeProbe.degradedRiskSignals
                              ? 'var(--gh-fg-muted)'
                              : 'var(--gh-success-fg)',
                          }}
                        >
                          {formatProbeVerdict(activeProbe, bi)}
                        </div>
                      )}
                    </div>

                    <PurityScoreRing
                      score={hasFullProbe ? activeProbe.score : undefined}
                      grade={hasFullProbe ? activeProbe.grade : undefined}
                      degraded={activeProbe?.degradedRiskSignals}
                      isEn={isEn}
                    />
                  </div>

                  <RouteHopTrack
                    localPort={activeLine.localPort}
                    midLabel={activeMidLabel}
                    midValue={activeMidValue}
                    destLabel={activeDestLabel}
                    destValue={maskTextIps(activeDestValue, masked)}
                    blocked={activeIsPaused}
                    midOnline={activeMidOnline}
                    exitVerified={activeGeo?.status === 'ok'}
                    masked={masked}
                  />

                  {/* Daily Traffic Budget Micro-Meter */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        fontSize: 11,
                      }}
                    >
                      <span className="muted">
                        {activeDailyLimitMb
                          ? bi('今日流量限额', 'Daily Traffic Budget')
                          : bi('今日已走固定流量', 'Today Protected Traffic')}
                      </span>
                      <span className="mono" style={{ fontWeight: 600, fontSize: 11 }}>
                        {activeDailyMb.toFixed(1)} MB
                        {activeDailyLimitMb ? ` / ${activeDailyLimitMb} MB` : ''}
                      </span>
                    </div>
                    <div className="budget-bar-track">
                      <div
                        className="budget-bar-fill"
                        style={{
                          width: `${activeBudgetPct}%`,
                          background:
                            activeDailyLimitMb && activeBudgetPct >= 90
                              ? 'var(--gh-danger-fg)'
                              : undefined,
                        }}
                      />
                    </div>
                  </div>
                </div>

                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                    paddingTop: 10,
                    borderTop: '1px solid var(--gh-border-muted)',
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                    }}
                  >
                    <span className="muted" style={{ fontSize: 11 }}>
                      SOCKS5 / HTTP
                    </span>
                    <span className="mono" style={{ fontWeight: 650, fontSize: 12, color: 'var(--gh-fg)' }}>
                      {localProxyAddr}
                    </span>
                  </div>
                  <div className="row-actions-nowrap" style={{ justifyContent: 'space-between' }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      style={{ flex: 1 }}
                      onClick={() =>
                        onCopyText(
                          `socks5://127.0.0.1:${activeLine.localPort}`,
                          bi(
                            `已复制本地代理地址 socks5://127.0.0.1:${masked ? '••••' : activeLine.localPort}`,
                            `Copied socks5://127.0.0.1:${masked ? '••••' : activeLine.localPort}`,
                          ),
                        )
                      }
                      title={bi('复制本地固定代理地址', 'Copy local proxy address')}
                    >
                      <Copy size={12} />
                      {bi('复制端口', 'Copy Port')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      style={{ flex: 1 }}
                      disabled={busy !== null}
                      onClick={() => onProbeLine(activeLine.id)}
                    >
                      <RefreshCw size={12} />
                      {busy === `probe:${activeLine.id}`
                        ? bi('体检中…', 'Probing…')
                        : bi('立即体检', 'Probe')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() => onGoLines(activeLine.id)}
                    >
                      {bi('体检单 →', 'Inspect →')}
                    </button>
                  </div>
                </div>
              </>
            ) : (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'center',
                  alignItems: 'flex-start',
                  gap: 10,
                  height: '100%',
                }}
              >
                <div style={{ fontWeight: 650, fontSize: 14 }}>
                  {bi('尚未接入固定住宅 IP 专线', 'No Fixed IP Lines Yet')}
                </div>
                <div className="muted">
                  {bi(
                    '添加任意一条静态住宅 SOCKS5 / HTTP 代理后，这里将实时展示出口纯净度、三跳链路与防漂移熔断状态。',
                    'Add a static residential SOCKS5 / HTTP proxy to monitor purity, hop chain, and Fail-Closed drift lock.',
                  )}
                </div>
                <button type="button" className="btn btn-primary btn-sm" onClick={() => onGoLines()}>
                  {bi('前往固定 IP 池添加 →', 'Add in Fixed IP Pool →')}
                </button>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Compact Quick-Start & System Capability Bar */}
      {activePoolLines.length > 0 && (
        <div className="slim-strip">
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', minWidth: 0 }}>
            <Sparkles size={13} color="var(--gh-accent)" />
            <span className="muted" style={{ fontSize: 11.5, fontWeight: 600 }}>
              {bi('快捷开工：', 'Quick Start:')}
            </span>
            {(config.scenes ?? []).slice(0, 3).map((scene) => (
              <button
                key={scene.id}
                type="button"
                className="btn btn-sm"
                style={{ minHeight: 24, padding: '2px 8px', fontSize: 11.5 }}
                disabled={busy !== null}
                onClick={() => (onRunScene ? onRunScene(scene.id) : onGoRoutingIsolated())}
                title={bi(
                  `一键开工：按序核验启动 ${scene.workspaceIds.length} 个工作空间`,
                  `Run scene (${scene.workspaceIds.length} workspace(s))`,
                )}
              >
                <Play size={10} />
                {scene.name}
              </button>
            ))}
            {(config.scenes ?? []).length === 0 && (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{ minHeight: 24, padding: '2px 7px', fontSize: 11.5 }}
                onClick={onGoRoutingIsolated}
              >
                {bi('+ 编排场景', '+ Scene Routine')}
              </button>
            )}
            {activeLine &&
              activeLine.enabled &&
              activeSnap?.listening &&
              activeSnap?.gateState === 'active' &&
              onLaunchSandbox && (
              <button
                type="button"
                className="btn btn-sm"
                style={{ minHeight: 24, padding: '2px 8px', fontSize: 11.5 }}
                disabled={busy !== null}
                onClick={() => onLaunchSandbox(activeLine.id)}
                title={bi(
                  `使用 ${activeGeo?.label} 启动阅后即焚临时隔离浏览器（关闭瞬间销毁 Cookie 与缓存）`,
                  `Launch burn-after-use ephemeral sandbox on ${activeGeo?.label}`,
                )}
              >
                <Flame size={11} color="var(--amber)" />
                {bi('临时沙盒', 'Sandbox')}
              </button>
            )}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', flexShrink: 0 }}>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              style={{ minHeight: 24, padding: '2px 7px', fontSize: 11.5 }}
              onClick={onGoRoutingSites}
              title={bi('前往配置单端口智能分流总口', 'Configure Smart Router')}
            >
              <Network
                size={11}
                color={state.smartRouterStatus?.listening ? 'var(--gh-success-fg)' : 'var(--gh-fg-muted)'}
              />
              <span className="mono">
                :{masked ? '••••' : config.smartRouter?.listenPort || 18100}
              </span>
              <span>
                {state.smartRouterStatus?.listening
                  ? bi('总口在线', 'Router Live')
                  : bi('智能总口', 'Smart Router')}
              </span>
            </button>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              style={{ minHeight: 24, padding: '2px 7px', fontSize: 11.5 }}
              onClick={() => (onGoSettingsSection ? onGoSettingsSection('remote') : onGoMonitor())}
              title={bi('管理手机局域网遥控面板与全局急停热键', 'Manage Mobile LAN Remote & Panic Hotkey')}
            >
              <Smartphone
                size={11}
                color={state.remotePanelListening ? 'var(--gh-success-fg)' : 'var(--gh-fg-muted)'}
              />
              <span>
                {state.remotePanelListening
                  ? bi(`遥控 :${masked ? '••••' : config.remotePanel?.listenPort || 18198}`, `Remote :${masked ? '••••' : config.remotePanel?.listenPort || 18198}`)
                  : bi('手机遥控', 'Remote Panel')}
              </span>
            </button>
            {(state.roiSummary?.zombieCount ?? 0) > 0 && (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{
                  minHeight: 24,
                  padding: '2px 7px',
                  fontSize: 11.5,
                  color: 'var(--gh-warn-fg)',
                }}
                onClick={onGoProviders}
              >
                {bi(
                  `发现 ${state.roiSummary!.zombieCount} 条闲置可省 $${state.roiSummary!.zombieMonthlyWasteUsd.toFixed(2)}/月 →`,
                  `${state.roiSummary!.zombieCount} idle ($${state.roiSummary!.zombieMonthlyWasteUsd.toFixed(2)}/mo) →`,
                )}
              </button>
            )}
          </div>
        </div>
      )}

      {/* Bottom Clean 2-Column Workspace: Quick-Launch Spaces | Routed Sites & Guard Activity */}
      <div className="grid-2">
        <section className="gh-box">
          <div className="gh-box-header">
            <h3 className="gh-box-title">
              <Globe size={14} color="var(--gh-accent)" />
              {bi('独立隔离工作空间 · 一键启动', 'Isolated Workspaces · Quick Launch')}
              <span className="gh-counter">{config.workspaces.length}</span>
            </h3>
            <button type="button" className="btn btn-sm" onClick={onGoRoutingIsolated}>
              {bi('管理空间 →', 'Manage →')}
            </button>
          </div>
          <div className="gh-box-body dash-box-scroll">
            {config.workspaces.length === 0 ? (
              <div className="empty-state" style={{ padding: '22px 12px' }}>
                {bi(
                  '需要多店铺 / 多账号彻底隔离 Cookie 时，点击右上角一键创建独立隔离浏览器窗口。',
                  'Create isolated browser profiles when you need complete Cookie & fingerprint separation.',
                )}
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {config.workspaces.map((ws) => {
                  const rawLine = config.lines.find((l) => l.id === ws.lineId)
                  const displayName = maskTextIps(rawLine?.name, masked)
                  const line =
                    rawLine && !rawLine.standby && rawLine.localPort > 0 ? rawLine : undefined
                  const snap = line ? activeSnapshots.find((s) => s.lineId === line.id) : undefined
                  const paused =
                    snap?.gateState === 'pausedByLock' || snap?.gateState === 'pausedManual'
                  const unavailable =
                    !line || !line.enabled || !snap?.listening || snap.gateState !== 'active'
                  const engineLabel =
                    ws.kind === 'terminal'
                      ? 'CLI'
                      : ws.kind === 'app'
                        ? 'APP'
                        : ws.browser === 'camoufox'
                          ? 'Camoufox'
                          : ws.browser === 'cloakBrowser'
                            ? 'CloakBrowser'
                            : ws.browser === 'custom'
                              ? bi('自定义', 'Custom')
                              : (ws.browser ?? 'chrome').toUpperCase()
                  return (
                    <div key={ws.id} className="ws-mini-row">
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 10,
                          minWidth: 0,
                          flex: 1,
                        }}
                      >
                        <span style={{ flexShrink: 0, display: 'inline-flex' }}>
                          <BrandIcon presetId={ws.presetId} size={18} />
                        </span>
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              flexWrap: 'wrap',
                              gap: '3px 6px',
                              minWidth: 0,
                            }}
                          >
                            <span
                              style={{
                                fontWeight: 650,
                                fontSize: 12.5,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                              title={maskTextIps(ws.name, masked)}
                            >
                              {maskTextIps(ws.name, masked)}
                            </span>
                            <span className="pill pill-info" style={{ fontSize: 10, padding: '0 6px' }}>
                              {engineLabel}
                            </span>
                            {ws.kind === 'browser' &&
                              ws.browser !== 'camoufox' &&
                              ws.browser !== 'firefox' &&
                              !(ws.browser === 'custom' && /firefox|camoufox/i.test(ws.customBrowserPath ?? '')) &&
                              ws.cdpEnabled && (
                                <span className="pill mono" style={{ fontSize: 10, padding: '0 6px' }}>
                                  CDP :{masked ? '••••' : (ws.cdpPort || 19222)}
                                </span>
                              )}
                          </div>
                          <div
                            className="muted mono"
                            style={{
                              fontSize: 11,
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                              marginTop: 1,
                            }}
                            title={
                              line
                                ? `${displayName} (:${masked ? '••••' : line.localPort})`
                                : rawLine?.standby
                                  ? `${displayName} (${bi('热备池', 'Standby')})`
                                  : undefined
                            }
                          >
                            {line
                              ? `${displayName} · :${masked ? '••••' : line.localPort}${!line.enabled ? bi(' · 已停用', ' · Disabled') : paused ? bi(' · 已暂停', ' · Paused') : ''}`
                              : rawLine?.standby
                                ? bi(`${displayName} · 热备池`, `${displayName} · Standby`)
                                : bi('专线缺失', 'No line')}
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-emerald btn-sm"
                        style={{ flexShrink: 0 }}
                        disabled={busy !== null || unavailable}
                        onClick={() => onLaunchWorkspace(ws.id)}
                      >
                        <Play size={11} />
                        {bi('启动', 'Launch')}
                      </button>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        </section>

        <section className="gh-box">
          <div className="gh-box-header">
            <h3 className="gh-box-title">
              <ShieldCheck size={14} color="var(--gh-success-fg)" />
              {bi('网站分流快览 & 守护动态', 'Routed Sites & Guard Activity')}
            </h3>
            <div className="row-actions-nowrap">
              <button type="button" className="btn btn-sm" onClick={onGoRoutingSites}>
                {bi('勾选网站', 'Sites')}
              </button>
              <button type="button" className="btn btn-sm" onClick={onGoMonitor}>
                {bi('实时监控 →', 'Monitor →')}
              </button>
            </div>
          </div>
          <div className="gh-box-body dash-box-scroll" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* Compact Ticked Site Chips */}
            <div>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: 7,
                }}
              >
                <span className="muted" style={{ fontSize: 11.5, fontWeight: 600 }}>
                  {bi(
                    `已启用固定出口规则 (${config.pacRules.length})`,
                    `Active Fixed-IP Site Rules (${config.pacRules.length})`,
                  )}
                </span>
                {config.appRoutes.length > 0 && (
                  <span className="muted" style={{ fontSize: 11 }}>
                    {bi(`+ ${config.appRoutes.length} 款桌面软件`, `+ ${config.appRoutes.length} desktop apps`)}
                  </span>
                )}
              </div>
              {activeSiteSummary.matchedPresets.length === 0 &&
              activeSiteSummary.customRules.length === 0 ? (
                <div className="muted" style={{ fontSize: 12 }}>
                  {bi(
                    '尚未勾选常用网站，点击右上角「勾选网站」即可 1 秒让日常浏览器走固定出口。',
                    'No sites ticked yet — click "Sites" to route daily browser domains via fixed IPs.',
                  )}
                </div>
              ) : (
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {activeSiteSummary.matchedPresets.map((p) => (
                    <span key={p.id} className="gh-site-chip">
                      <span>✓</span>
                      {bi(p.nameZh, p.nameEn)}
                    </span>
                  ))}
                  {activeSiteSummary.customRules.slice(0, 6).map((r) => (
                    <span key={r.id} className="gh-site-chip ip mono">
                      {maskFreeTextIpsAndPorts(r.domain, masked)}
                    </span>
                  ))}
                  {activeSiteSummary.customRules.length > 6 && (
                    <span className="pill">+{activeSiteSummary.customRules.length - 6}</span>
                  )}
                </div>
              )}
            </div>

            {/* Compact Guard Timeline */}
            <div style={{ borderTop: '1px solid var(--gh-border-muted)', paddingTop: 10 }}>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: 6,
                }}
              >
                <span className="muted" style={{ fontSize: 11.5, fontWeight: 600 }}>
                  {bi('近期守护事件', 'Recent Guard Events')} ({events.length})
                </span>
                {events.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    style={{ height: 22, padding: '0 6px', fontSize: 11 }}
                    disabled={busy !== null}
                    onClick={onClearEvents}
                  >
                    <Trash2 size={11} />
                    {bi('清空', 'Clear')}
                  </button>
                )}
              </div>
              {events.length === 0 ? (
                <div className="muted" style={{ fontSize: 12 }}>
                  {bi('暂无异常或守护事件。点击右上角「全量体检」核验出口。', 'No guard events yet.')}
                </div>
              ) : (
                <div className="gh-timeline">
                  {events.slice(0, 8).map((ev) => (
                    <div key={ev.id} className="gh-tl-item">
                      <span
                        className={`dot ${
                          ev.severity === 'ok'
                            ? 'dot-ok'
                            : ev.severity === 'warn'
                              ? 'dot-warn'
                              : 'dot-danger'
                        }`}
                        style={{ marginTop: 5 }}
                      />
                      <div style={{ flex: 1, minWidth: 0, overflowWrap: 'anywhere' }}>
                        <div style={{ fontWeight: 600, color: 'var(--gh-fg)', fontSize: 12 }}>
                          {maskTextIps(ev.lineName, masked)}
                        </div>
                        <div className="muted" style={{ fontSize: 11.5 }}>
                          {bi(
                            maskTextIps(ev.message, masked),
                            ev.kind === 'lock_paused'
                              ? `Drift lock triggered (Fail-Closed): ${maskTextIps(ev.message, masked)}`
                              : ev.kind === 'agent_budget_exceeded'
                                ? 'AI Agent lease hit byte budget — tunnel cut off.'
                                : ev.kind === 'agent_lease_expired'
                                  ? 'AI Agent lease expired — sandbox closed.'
                                  : maskTextIps(ev.message, masked),
                          )}
                        </div>
                      </div>
                      <span className="muted mono" style={{ fontSize: 11, flexShrink: 0 }}>
                        {new Date(ev.ts).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* UI 4.0 Live App Traffic Radar */}
      <RunningAppRadarCard
        items={state.runningAppRadar}
        masked={masked}
        busy={busy}
        bi={bi}
        onRefresh={onRefreshRadar}
        onStartBrowserPairing={onStartBrowserPairing}
        onInstallFromStore={onInstallFromStore}
        extensionStatus={state.extensionStatus}
        hasActiveFixedLine={hasOnlineFixedLine(state)}
        onLaunchAiClient={onLaunchAiClient}
        onGoAiApps={onGoAiApps}
        compact
      />
    </div>
  )
}
