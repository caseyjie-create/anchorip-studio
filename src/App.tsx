import {
  Activity,
  AlertTriangle,
  Anchor,
  Bot,
  Compass,
  Eye,
  EyeOff,
  Layers,
  LayoutDashboard,
  Moon,
  Network,
  RefreshCw,
  Rocket,
  Router,
  Search,
  Settings,
  ShieldCheck,
  Sparkles,
  Store,
  Sun,
} from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  addBypassDomain,
  addDirectDomains,
  allowDomainGuardHost,
  clearDirectDomains,
  openBrowserExtensionStore,
  removeDirectDomain,
  removeDirectDomains,
  saveSmartRouterSettings,
  approveExtensionPairing,
  batchDeletePacRules,
  batchImportLines,
  batchSetLinesLock,
  batchUpsertPacRules,
  checkUpstreamHealth,
  checkWorkspaceAssociationRisk,
  clearConnectionRecords,
  clearGuardEvents,
  clearLineHealthHistory,
  clearWorkspaceCache,
  closeActiveConnection,
  closeAllActiveConnections,
  configureIdeProxySettings,
  confirmExitSwapAndResume,
  createWorkspaceShortcut,
  deleteAppRoute,
  deleteCustomAiClient,
  deleteLine,
  deletePacRule,
  deleteWorkspace,
  dismissStarPrompt,
  exportBackupBundle,
  exportRulePack,
  exportWorkspaceBundle,
  generateDiagnosticReport,
  getDashboardState,
  getInitialPreviewCatalog,
  getLocalRoutingPresets,
  getProviderCatalog,
  importBackupBundle,
  importRulePack,
  importWorkspaceBundle,
  launchAiClientFixedIp,
  launchEphemeralSandbox,
  launchWorkspace,
  openLocalRoutingPresetsFile,
  openWorkspaceProfileDir,
  panicPauseAllLines,
  probeAdhocProxy,
  probeAdhocSites,
  probeAllLines,
  probeLine,
  probeLineSites,
  promoteStandbyToLine,
  refreshRunningAppRadar,
  rejectExtensionPairing,
  removeBypassDomain,
  replaceLineExit,
  resetTrafficLedger,
  runSceneRoutine,
  saveCustomAiClient,
  saveLocalRoutingPresets,
  saveStudioSettings,
  setBuiltinAiClientPath,
  setLineLockBaseline,
  startOneClickBrowserPairing,
  subscribeCatalogUpdates,
  subscribeLocalRoutingPresetsUpdates,
  subscribeStarPromptReady,
  testAlertWebhook,
  toggleLineLanShare,
  toggleLinePause,
  upsertAppRoute,
  upsertLine,
  upsertPacRule,
  upsertWorkspace,
  writeProjectEnv,
  blockDomainGuardHost,
} from './api'
import { AiAppsHubView } from './components/AiAppsHubView'
import { CommandPalette } from './components/CommandPalette'
import { DashboardView } from './components/DashboardView'
import { ExtensionPairApprovalModal } from './components/ExtensionPairApprovalModal'
import { LinesPoolView } from './components/LinesPoolView'
import { ProvidersView } from './components/ProvidersView'
import { RouterGatewayPreviewView } from './components/RouterGatewayPreviewView'
import { SettingsView } from './components/SettingsView'
import { StarPromptPopover } from './components/StarPromptPopover'
import { TrafficMonitorView } from './components/TrafficMonitorView'
import { UpdatePromptModal } from './components/UpdatePromptModal'
import { WorkspacesView, type RoutingSubTab } from './components/WorkspacesView'
import { platformShortcutLabel } from './utils/platform'
import {
  DESKTOP_APP_PRESETS,
  mergeAppRoutingPresets,
  mergeSiteRoutingPresets,
  SITE_ROUTING_PRESETS,
} from './data/routing-presets'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from './data/geo-places'
import { meetsLineProtection } from './utils/line-verification'
import type {
  AlertSettings,
  AppRouteBinding,
  AssociationRiskCheck,
  ChainMode,
  DashboardState,
  FixedLineConfig,
  LocalRoutingPresetsResponse,
  PreverifiedBatchImportItem,
  ProbeReport,
  ProtectionMode,
  ProviderCatalog,
  RemoteRoutingPresets,
  UpstreamSettings,
  WorkspaceConfig,
} from './types'

type NavTab =
  | 'dashboard'
  | 'monitor'
  | 'browser-rules'
  | 'ai-apps'
  | 'workspaces'
  | 'router-gateway'
  | 'pool'
  | 'providers'
  | 'settings'

const FALLBACK_APP_VERSION = '1.3.5'
const UPDATE_SKIP_STORAGE_KEY = 'anchorip_skipped_release_ver'
const UPDATE_SNOOZE_STORAGE_KEY = 'anchorip_snoozed_release_until'

function isNewerSemver(remoteVer?: string | null, localVer = FALLBACK_APP_VERSION): boolean {
  if (!remoteVer) return false
  const clean = (v: string) =>
    v
      .trim()
      .replace(/^v/i, '')
      .split(/[-+]/)[0]
      .split('.')
      .map((n) => Number(n) || 0)
  const r = clean(remoteVer)
  const l = clean(localVer)
  for (let i = 0; i < 3; i += 1) {
    if ((r[i] ?? 0) > (l[i] ?? 0)) return true
    if ((r[i] ?? 0) < (l[i] ?? 0)) return false
  }
  return false
}

export function App() {
  const [tab, setTab] = useState<NavTab>('dashboard')
  const [routingSubTab, setRoutingSubTab] = useState<RoutingSubTab>('pac')
  const [focusLineId, setFocusLineId] = useState<string | null>(null)
  const [settingsFocusSection, setSettingsFocusSection] = useState<string | null>(null)
  const [showGuide, setShowGuide] = useState(false)
  const [privacyMasked, setPrivacyMasked] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if (e.isComposing || e.keyCode === 229) return
        if (!paletteOpen && document.querySelector('.modal-backdrop, .gh-modal-backdrop')) {
          return
        }
        e.preventDefault()
        setPaletteOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [paletteOpen])
  const [state, setState] = useState<DashboardState | null>(null)
  const [catalog, setCatalog] = useState<ProviderCatalog | null>(() => getInitialPreviewCatalog())
  const [localPresets, setLocalPresets] = useState<LocalRoutingPresetsResponse | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  useEffect(() => {
    document.documentElement.dataset.appBusy = String(busy !== null)
    return () => { delete document.documentElement.dataset.appBusy }
  }, [busy])
  const [toast, setToast] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null)
  const [pendingAssocRisk, setPendingAssocRisk] = useState<{
    ws: WorkspaceConfig
    risk: AssociationRiskCheck
  } | null>(null)
  const [updateModalOpen, setUpdateModalOpen] = useState(false)
  const [autoPromptedVersion, setAutoPromptedVersion] = useState<string | null>(null)
  const privacyMaskedRef = useRef(privacyMasked)
  const reloadSeqRef = useRef(0)
  const pollInFlightRef = useRef(false)
  const busyDepthRef = useRef(0)
  const toastTimerRef = useRef<number | null>(null)
  const dashboardRef = useRef<DashboardState | null>(null)
  const tabRef = useRef(tab)
  const lastSampleAt = useRef(0)
  const needsZeroRate = useRef(false)
  const [trafficSample, setTrafficSample] = useState<{ elapsedMs: number }>()
  useEffect(() => { tabRef.current = tab }, [tab])
  useEffect(() => {
    privacyMaskedRef.current = privacyMasked
  }, [privacyMasked])

  const enterBusy = useCallback((key: string) => {
    busyDepthRef.current += 1
    setBusy(key)
  }, [])

  const leaveBusy = useCallback(() => {
    busyDepthRef.current = Math.max(0, busyDepthRef.current - 1)
    if (busyDepthRef.current === 0) setBusy(null)
  }, [])

  const notify = useCallback((kind: 'ok' | 'error', rawText: string) => {
    const text = maskFreeTextIpsAndPorts(rawText, privacyMaskedRef.current)
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current)
    }
    setToast({ kind, text })
    toastTimerRef.current = window.setTimeout(() => {
      toastTimerRef.current = null
      setToast((prev) => (prev?.text === text ? null : prev))
    }, 4000)
  }, [])

  const patchDashboard = useCallback((changes: Partial<DashboardState>) => {
    const previous = dashboardRef.current
    if (!previous) return
    // A local event can arrive after the backend took its snapshot.
    reloadSeqRef.current += 1
    pollInFlightRef.current = false
    dashboardRef.current = { ...previous, ...changes }
    setState(dashboardRef.current)
  }, [])

  const reload = useCallback(async () => {
    const seq = ++reloadSeqRef.current
    pollInFlightRef.current = true
    try {
      const previous = dashboardRef.current
      const next = await getDashboardState(previous)
      if (seq === reloadSeqRef.current) {
        dashboardRef.current = next
        const now = Date.now()
        const elapsedMs = lastSampleAt.current ? now - lastSampleAt.current : 0
        lastSampleAt.current = now
        const reset = elapsedMs <= 0 || elapsedMs > 15_000
        const changed = next.snapshots !== previous?.snapshots
        const monitoring = tabRef.current === 'monitor'
        const active = monitoring && next.snapshots.some((s) => s.activeConnections > 0)
        if (reset || changed || needsZeroRate.current || active) {
          // Retain the actual poll interval after skipped idle renders, then emit
          // one final zero-rate sample when a transfer stops.
          needsZeroRate.current = changed && !reset
          if (monitoring || tabRef.current === 'dashboard') {
            setTrafficSample({ elapsedMs: reset ? 0 : elapsedMs })
          }
        }
        if (next !== previous) {
          setState(next)
        } else if (reset || Math.floor(now / 60_000) !== Math.floor((now - elapsedMs) / 60_000) ||
          (tabRef.current === 'dashboard' && Object.values(next.probes).some((p) => {
            if (!p.ok || p.rotationDetected) return false
            const age = now - Date.parse(p.sentinelCheckedAt || p.probedAt)
            if (!Number.isFinite(age) || age < 0) return false
            // DashboardView measures age from the probe, including the first
            // second outside its <=120s fresh and <=300s normal ranges.
            const before = age - elapsedMs
            const unit = age < 3_600_000 ? 60_000 : 3_600_000
            return before < 60_000 || Math.floor(age / unit) !== Math.floor(before / unit) ||
              (before < 121_000 && age >= 121_000) || (before < 301_000 && age >= 301_000)
          }))) {
          // Keep wall-clock labels fresh without rebuilding the connection tables.
          setState({ ...next })
        }
      }
    } catch (err) {
      if (seq === reloadSeqRef.current) {
        notify('error', String(err))
      }
    } finally {
      if (reloadSeqRef.current === seq) {
        pollInFlightRef.current = false
      }
    }
  }, [notify])

  const reloadCatalog = useCallback(async (force = false, throwOnError = false) => {
    try {
      const c = await getProviderCatalog(force)
      setCatalog(c)
      return c
    } catch (err) {
      if (throwOnError) throw err
      // Keep previous catalog on background silent polling
      return null
    }
  }, [])

  const reloadLocalPresets = useCallback(async () => {
    try {
      const resp = await getLocalRoutingPresets()
      setLocalPresets(resp)
      return resp
    } catch {
      return null
    }
  }, [])

  useEffect(() => {
    // The tray listener runs before React mounts and filters stale native tickets.
    let inTray = document.documentElement.dataset.inTray === 'true'
    if (!inTray && document.visibilityState !== 'hidden') void reload()
    void reloadCatalog(false)
    void reloadLocalPresets()
    let disposed = false
    let unlisten: (() => void) | undefined
    let unlistenPresets: (() => void) | undefined
    let unlistenStar: (() => void) | undefined
    void subscribeCatalogUpdates((next) => {
      if (!disposed) setCatalog(next)
    }).then((fn) => {
      if (disposed) fn()
      else unlisten = fn
    })
    void subscribeLocalRoutingPresetsUpdates((next) => {
      if (!disposed) setLocalPresets(next)
    }).then((fn) => {
      if (disposed) fn()
      else unlistenPresets = fn
    })
    void subscribeStarPromptReady((starStatus) => {
      if (!disposed) patchDashboard({ starPrompt: starStatus })
    }).then((fn) => {
      if (disposed) fn()
      else unlistenStar = fn
    })
    let lastResume = -Infinity
    const suspend = () => {
      lastResume = -Infinity
      lastSampleAt.current = 0
      reloadSeqRef.current += 1
      pollInFlightRef.current = false
    }
    const onTray = () => {
      inTray = true
      suspend()
    }
    const resume = () => {
      const now = Date.now()
      if (now >= lastResume && now - lastResume < 500) return
      lastResume = now
      lastSampleAt.current = 0
      void reload()
      void reloadCatalog(false)
      void reloadLocalPresets()
    }
    const onRestored = () => {
      inTray = false
      resume()
    }
    const onVisible = () => {
      if (document.visibilityState === 'hidden') suspend()
      else if (!inTray) resume()
    }
    window.addEventListener('anchorip:tray', onTray)
    window.addEventListener('anchorip:restored', onRestored)
    document.addEventListener('visibilitychange', onVisible)
    const timer = window.setInterval(() => {
      if (inTray || document.visibilityState === 'hidden' || pollInFlightRef.current) return
      void reload()
    }, 3000)
    return () => {
      disposed = true
      suspend()
      window.removeEventListener('anchorip:tray', onTray)
      window.removeEventListener('anchorip:restored', onRestored)
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
      unlisten?.()
      unlistenPresets?.()
      unlistenStar?.()
    }
  }, [reload, reloadCatalog, reloadLocalPresets, patchDashboard])

  useEffect(() => {
    if (tab === 'providers') {
      void reloadCatalog(false)
    }
    if (tab === 'workspaces' || tab === 'browser-rules') {
      void reloadLocalPresets()
    }
  }, [tab, reloadCatalog, reloadLocalPresets])

  const effectiveSitePresets = useMemo(
    () =>
      mergeSiteRoutingPresets(
        SITE_ROUTING_PRESETS,
        catalog?.routingPresets,
        localPresets?.presets,
      ),
    [catalog?.routingPresets, localPresets?.presets],
  )

  const effectiveAppPresets = useMemo(
    () =>
      mergeAppRoutingPresets(
        DESKTOP_APP_PRESETS,
        catalog?.routingPresets,
        localPresets?.presets,
      ),
    [catalog?.routingPresets, localPresets?.presets],
  )

  const presetsVersionLabel =
    localPresets?.presets?.version || catalog?.routingPresets?.version || catalog?.version || 'builtin'

  const liveAppVersion = state?.appVersion || FALLBACK_APP_VERSION
  const latestRelease = catalog?.latestRelease ?? null
  const hasNewRelease = Boolean(
    latestRelease && isNewerSemver(latestRelease.version, liveAppVersion),
  )

  useEffect(() => {
    if (!state || !latestRelease || !hasNewRelease) return
    if (autoPromptedVersion === latestRelease.version) return
    if (!latestRelease.mandatory) {
      try {
        const skipped = window.localStorage.getItem(UPDATE_SKIP_STORAGE_KEY)
        if (skipped === latestRelease.version) return
        const snoozedUntil = Number(window.localStorage.getItem(UPDATE_SNOOZE_STORAGE_KEY) || '0')
        if (Number.isFinite(snoozedUntil) && Date.now() < snoozedUntil) return
      } catch {
        // Ignore storage read restrictions
      }
    }
    setAutoPromptedVersion(latestRelease.version)
    setUpdateModalOpen(true)
  }, [state, latestRelease, hasNewRelease, autoPromptedVersion])

  const handleSnoozeUpdate = useCallback(() => {
    try {
      window.localStorage.setItem(
        UPDATE_SNOOZE_STORAGE_KEY,
        String(Date.now() + 24 * 3600 * 1000),
      )
    } catch {
      // Ignore storage write restrictions
    }
    setUpdateModalOpen(false)
  }, [])

  const handleSkipUpdateVersion = useCallback((ver: string) => {
    try {
      window.localStorage.setItem(UPDATE_SKIP_STORAGE_KEY, ver)
    } catch {
      // Ignore storage write restrictions
    }
    setUpdateModalOpen(false)
  }, [])

  const lang = state?.config.language ?? 'zh'
  const bi = useCallback((zh: string, en: string) => (lang === 'en' ? en : zh), [lang])

  const isDark = useMemo(() => {
    const pref = state?.config.theme ?? 'system'
    if (pref === 'dark') return true
    if (pref === 'light') return false
    return typeof window !== 'undefined' && window.matchMedia('(prefers-color-scheme: dark)').matches
  }, [state?.config.theme])

  useEffect(() => {
    document.documentElement.dataset.theme = isDark ? 'dark' : 'light'
  }, [isDark])

  const pausedCount = useMemo(
    () => (state?.snapshots ?? []).filter((s) => s.gateState === 'pausedByLock').length,
    [state?.snapshots],
  )

  const portRangeText = useMemo(() => {
    const activeLines = (state?.config.lines ?? []).filter((l) => !l.standby && l.localPort > 0)
    if (activeLines.length === 0) return '127.0.0.1:18101+'
    if (privacyMasked) return '127.0.0.1:••••'
    const ports = activeLines.map((l) => l.localPort).sort((a, b) => a - b)
    if (ports.length === 1) return `127.0.0.1:${ports[0]}`
    return `127.0.0.1:${ports[0]}–${ports[ports.length - 1]}`
  }, [state?.config.lines, privacyMasked])

  const runAction = async (key: string, fn: () => Promise<string | void>, rethrow = false) => {
    enterBusy(key)
    try {
      const msg = await fn()
      await reload()
      if (msg) notify('ok', msg)
    } catch (err) {
      notify('error', String(err))
      if (rethrow) throw err
    } finally {
      leaveBusy()
    }
  }

  const handleToggleTheme = () => {
    const nextTheme = isDark ? 'light' : 'dark'
    void runAction('themeToggle', async () => {
      await saveStudioSettings({ theme: nextTheme })
    })
  }

  const handleCreateAndProbeLine = async (
    line: FixedLineConfig,
  ): Promise<{ line: FixedLineConfig; report: ProbeReport | null } | null> => {
    enterBusy('createAndProbe')
    try {
      // Several accounts can share a display name, host and port.
      const id = line.id || 'line_' + Array.from(
        crypto.getRandomValues(new Uint8Array(16)),
        (b) => b.toString(16).padStart(2, '0'),
      ).join('')
      const expected = line.id ? state?.config.lines.find((l) => l.id === line.id) : undefined
      const cfg = await upsertLine({ ...line, id }, expected)
      const saved = cfg.lines.find((l) => l.id === id)
      if (saved) {
        try {
          const report = await probeLine(saved.id)
          await reload()
          const isStandby = Boolean(saved.standby || saved.localPort <= 0)
          const portLabelZh = isStandby
            ? '热备池 / Standby'
            : `:${privacyMasked ? '••••' : String(saved.localPort)}`
          const portLabelEn = isStandby
            ? 'Standby'
            : `:${privacyMasked ? '••••' : String(saved.localPort)}`
          const shownIp = maskIpDisplay(report.exitIp, privacyMasked)
          if (report.ok && (report.lockTriggered || report.rotationDetected)) {
            notify(
              'error',
              (report.lockMessage
                ? maskFreeTextIpsAndPorts(report.lockMessage, privacyMasked)
                : null) ??
                bi(
                  `已保存「${saved.name}」(${portLabelZh})，但检出多源/双建连出口跳变（疑似动态轮换代理），已触发防漏拦截！`,
                  `Saved "${saved.name}" (${portLabelEn}), but rotating exit IPs detected — blocked by Drift Lock!`,
                ),
            )
          } else if (report.ok && !meetsLineProtection(saved, report)) {
            notify('error', bi(
              `已保存「${saved.name}」，锁定条件尚未满足，请重新核验出口`,
              `Saved "${saved.name}". Exit lock unconfirmed. Retest the line.`,
            ))
          } else if (report.ok) {
            notify(
              'ok',
              bi(
                `已添加「${saved.name}」(${portLabelZh}) · 实测出口 ${shownIp} (${report.grade} · ${report.score}分)`,
                `Added "${saved.name}" (${portLabelEn}) · Exit ${shownIp} (${report.grade})`,
              ),
            )
          } else {
            notify(
              'error',
              report.error ?? bi('已保存专线，但当前体检未连通，请检查连接方式或账密', 'Line saved, probe failed'),
            )
          }
          return { line: saved, report }
        } catch (err) {
          await reload()
          notify('error', String(err))
          return { line: saved, report: null }
        }
      }
      await reload()
      notify('error', bi('未找到刚保存的专线，已停止体检', 'Saved line not found. Verification stopped.'))
      return null
    } catch (err) {
      notify('error', String(err))
      return null
    } finally {
      leaveBusy()
    }
  }

  const handleCreateWorkspaceReturning = async (
    ws: WorkspaceConfig,
  ): Promise<WorkspaceConfig | null> => {
    enterBusy('saveWs')
    try {
      const cfg = await upsertWorkspace(ws)
      await reload()
      const saved = cfg.workspaces[cfg.workspaces.length - 1] ?? null
      const msg =
        ws.kind === 'app'
          ? bi(`桌面应用空间「${ws.name}」已创建，点击即可通过固定 IP 启动`, `App workspace "${ws.name}" created`)
          : ws.kind === 'terminal'
            ? bi(`CLI 终端空间「${ws.name}」已创建，点击即可打开固定 IP 终端`, `Terminal workspace "${ws.name}" created`)
            : bi(`工作空间「${ws.name}」已创建，点击即可打开隔离浏览器`, `Workspace "${ws.name}" created`)
      notify('ok', msg)
      return saved
    } catch (err) {
      notify('error', String(err))
      return null
    } finally {
      leaveBusy()
    }
  }

  const handleSafeLaunchWorkspace = async (workspaceId: string) => {
    const ws = state?.config.workspaces.find((w) => w.id === workspaceId)
    if (ws) {
      const boundLine = state?.config.lines.find((l) => l.id === ws.lineId)
      const boundSnap = state?.snapshots.find((s) => s.lineId === ws.lineId)
      if (!boundLine || !boundLine.enabled || boundLine.standby) {
        notify(
          'error',
          bi(
            `工作空间「${ws.name}」绑定的专线未启用或处于热备池，请先启用专线或改绑`,
            `Workspace "${ws.name}" is bound to a disabled or standby line`,
          ),
        )
        return
      }
      if (boundSnap && boundSnap.gateState !== 'active') {
        notify(
          'error',
          bi(
            `工作空间「${ws.name}」绑定的专线「${boundLine.name}」当前处于防漏暂停/复核状态，已阻止启动`,
            `Line "${boundLine.name}" is paused/verifying — launch blocked (Fail-Closed)`,
          ),
        )
        return
      }
    }
    if (ws && ws.kind === 'browser') {
      try {
        const risk = await checkWorkspaceAssociationRisk(workspaceId)
        if (risk.hasRisk) {
          setPendingAssocRisk({ ws, risk })
          return
        }
      } catch {
        // Fallback to direct launch if risk check unavailable
      }
    }
    await runAction(`launch:${workspaceId}`, () => launchWorkspace(workspaceId))
  }

  if (!state) {
    return (
      <div style={{ display: 'grid', placeItems: 'center', height: '100vh', color: 'var(--muted)' }}>
        AnchorIP Studio…
      </div>
    )
  }

  const handleProbeLine = (lineId: string) => {
    void runAction(`probe:${lineId}`, async () => {
      const report = await probeLine(lineId)
      const line = state.config.lines.find((l) => l.id === lineId)
      if (!line || !meetsLineProtection(line, report)) {
        notify('error', report.lockMessage || report.error || bi(
          '出口未通过核验，请重新体检',
          'Exit verification incomplete. Retest the line.',
        ))
        return
      }
      const ip = maskIpDisplay(report.exitIp, privacyMasked)
      return bi(`实测出口 ${ip} · ${report.grade} (${report.verdict})`, `Exit ${ip} · ${report.grade}`)
    })
  }

  const pageTitle: Record<NavTab, string> = {
    dashboard: bi('总览与体检', 'Guard Overview'),
    monitor: bi('实时走流与防漏', 'Traffic & Monitor'),
    'browser-rules': bi('日常浏览器分流', 'Browser Routing'),
    'ai-apps': bi('AI 客户端与开发', 'AI Clients & Dev'),
    workspaces: bi('多账号隔离空间', 'Isolated Spaces'),
    'router-gateway': bi('路由器与常驻网关', 'Router Gateway'),
    pool: bi('固定 IP 池', 'Fixed IP Pool'),
    providers: bi('服务商与账本', 'Providers & ROI'),
    settings: bi('系统设置', 'Settings'),
  }

  const pageSubtitle: Record<NavTab, string> = {
    dashboard: bi('全球固定 IP 航线态势与三灯全链路体检', 'Global route radar & 3-light readiness'),
    monitor: bi('实时逐条走流核验 · 智能诊断 · 平台直通矩阵', 'Live trace · Diagnostics · Platform health'),
    'browser-rules': bi('浏览器扩展一键免码配对 · 97 款常用网站勾选分流', '1-click extension pairing · 97 site bundles'),
    'ai-apps': bi('反重力 / Cursor / Claude 桌面端一键固定 IP 接管与 CLI 总口', '1-click AI desktop launch & Smart Router'),
    workspaces: bi('独立隔离浏览器 · Cookie / WebRTC / 时区防串号', 'Isolated browsers · Cookie & WebRTC lock'),
    'router-gateway': bi('v1.4 即将推出：华硕 Merlin / OpenWrt / NAS 常驻网关', 'Coming in v1.4: anchor-gatewayd router node'),
    pool: bi('固定端口池 · 实时纯净度检视与售后举证', 'Fixed port pool · Purity inspector & evidence'),
    providers: bi('合规静态住宅 IP 与指纹生态 · 全网实测口碑', 'Verified static residential IPs & antidetect ecosystem'),
    settings: bi('上游通道 · 扩展配对 · 告警 · 风控密钥与备份', 'Gateway · Extension · Alerts & backup'),
  }

  const handleStartBrowserPairing = () => {
    void runAction('pairBrowser', async () => {
      await startOneClickBrowserPairing()
      return bi(
        '已在默认浏览器打开免码配对页：若已安装扩展将自动完成配对；若未安装可直接点击页内官方商店按钮',
        'Opened 1-click pairing page: pairs automatically if extension is installed, or shows official store links.',
      )
    })
  }

  const handleInstallExtensionFromStore = (
    kind: 'edge' | 'firefox' | 'chrome',
    viaFixedLine = false,
  ) => {
    void runAction(`openExtStore:${kind}`, async () => {
      return await openBrowserExtensionStore(kind, viaFixedLine)
    })
  }

  const handleLaunchAiClient = (appId: string, lineId?: string, useSmartRouter?: boolean) => {
    const resolvedSmart =
      useSmartRouter ??
      Boolean(state.smartRouterStatus?.listening || state.config.smartRouter?.enabled)
    const fallbackLine =
      lineId ||
      state.config.lines.find((l) => l.enabled && !l.standby && l.localPort > 0)?.id ||
      ''
    void runAction(`launchAi:${appId}`, async () => {
      return await launchAiClientFixedIp({
        appId,
        lineId: fallbackLine || null,
        useSmartRouter: resolvedSmart,
      })
    })
  }

  const handleRefreshRadar = () => {
    void runAction('refreshRadar', async () => {
      const nextRadar = await refreshRunningAppRadar()
      patchDashboard({ runningAppRadar: nextRadar })
      return bi(`已重新扫描 ${nextRadar.length} 款运行中受关注软件`, `Scanned ${nextRadar.length} running app(s)`)
    })
  }

  const handleHotReloadPresets = async () => {
    await runAction('hotReloadPresets', async () => {
      const [remoteRes, localRes] = await Promise.allSettled([
        reloadCatalog(true, true),
        reloadLocalPresets(),
      ])
      const freshCatalog = remoteRes.status === 'fulfilled' ? remoteRes.value : catalog
      const freshLocal = localRes.status === 'fulfilled' ? localRes.value : localPresets
      if (remoteRes.status === 'rejected' && !freshLocal?.exists) {
        throw remoteRes.reason
      }
      const nextSites = mergeSiteRoutingPresets(
        SITE_ROUTING_PRESETS,
        freshCatalog?.routingPresets,
        freshLocal?.presets,
      )
      const nextApps = mergeAppRoutingPresets(
        DESKTOP_APP_PRESETS,
        freshCatalog?.routingPresets,
        freshLocal?.presets,
      )
      if (remoteRes.status === 'rejected') {
        return bi(
          `本地实时规则已刷新生效（云端规则源暂不可达，沿用本地缓存）：${nextSites.length} 个网站套件 / ${nextApps.length} 款软件`,
          `Local rules reloaded (remote unreachable, using cached): ${nextSites.length} site bundles / ${nextApps.length} apps`,
        )
      }
      const localTag = freshLocal?.exists ? bi(' + 本地实时规则', ' + local rules') : ''
      return bi(
        `规则库已热更新：${nextSites.length} 个网站套件 / ${nextApps.length} 款软件规则${localTag}`,
        `Presets hot-reloaded: ${nextSites.length} site bundles / ${nextApps.length} app rules${localTag}`,
      )
    })
  }

  const handleOpenLocalPresetsFile = async () => {
    await runAction('openLocalPresets', async () => {
      const path = await openLocalRoutingPresetsFile()
      await reloadLocalPresets()
      return bi(
        `已打开本地实时规则文件：${path}（编辑保存后点「热更规则库」或切回窗口即刻生效）`,
        `Opened local rules file: ${path} (edit, save, then reload or refocus window)`,
      )
    })
  }

  const handleSaveLocalPresets = async (presets: RemoteRoutingPresets) => {
    await runAction(
      'saveLocalPresets',
      async () => {
        const resp = await saveLocalRoutingPresets(presets)
        setLocalPresets(resp)
        return bi(
          `已保存本地实时规则并立即生效（共 ${resp.presets?.sitePresets?.length ?? 0} 条自定义网站覆盖）`,
          `Saved local presets (${resp.presets?.sitePresets?.length ?? 0} site overrides active)`,
        )
      },
      true,
    )
  }

  const copyTextWithToast = (text: string, label: string) => {
    void navigator.clipboard.writeText(text).then(
      () => notify('ok', label),
      () => notify('error', bi('复制失败', 'Copy failed')),
    )
  }

  const handleBatchUpsertPac = async (
    domains: string[],
    lineId: string,
    note?: string,
    onlyMissing = false,
    presetId?: string | null,
  ) => {
    await runAction(
      'pacBatch',
      async () => {
        const [count] = await batchUpsertPacRules({ domains, lineId, note, onlyMissing, presetId })
        if (onlyMissing) {
          return bi(
            `已补全「${note ?? '网站套件'}」的 ${count} 条缺失规则，保留已有绑定`,
            `Added ${count} missing rules for "${note ?? 'site bundle'}". Existing bindings kept.`,
          )
        }
        return bi(
          `已勾选「${note ?? '网站套件'}」(${count} 个关联域名)，日常浏览器插件将自动同步`,
          `Enabled "${note ?? 'site bundle'}" (${count} domain(s))`,
        )
      },
      true,
    )
  }

  const handleBatchDeletePac = async (
    domains: string[],
    label?: string,
    sourcePresetId?: string | null,
  ) => {
    await runAction('pacBatchDel', async () => {
      await batchDeletePacRules(domains, sourcePresetId)
      return bi(`已取消勾选「${label ?? '网站套件'}」`, `Disabled "${label ?? 'site bundle'}"`)
    })
  }

  const handleBatchAddBypassDomains = async (domains: string[]) => {
    const clean = Array.from(
      new Set(
        domains
          .map((d) => d.trim().toLowerCase().replace(/^\*\./, '').replace(/^\.+|\.+$/g, ''))
          .filter(Boolean),
      ),
    )
    if (clean.length === 0) return
    await runAction(
      'batchBypass',
      async () => {
        const fresh = await getDashboardState()
        const existing = fresh.config.bypassDomains ?? []
        const merged = Array.from(new Set([...existing, ...clean]))
        await saveStudioSettings({ bypassDomains: merged })
        return bi(
          `已将 ${clean.length} 个统计/遥测域名批量加入省流排除名单（直连不走住宅 IP）`,
          `Added ${clean.length} domain(s) to Data-Saver Bypass`,
        )
      },
      true,
    )
  }

  const handleSyncLineWhitelist = async (lineId: string, domains: string[]) => {
    if (domains.length === 0) return
    await runAction(
      `syncWl:${lineId}`,
      async () => {
        const fresh = await getDashboardState()
        const target = fresh.config.lines.find((l) => l.id === lineId)
        if (!target) return
        const cleanIncoming = domains
          .map((d) => d.trim().toLowerCase().replace(/^\*\./, '').replace(/^\.+|\.+$/g, ''))
          .filter(Boolean)
        const guard = target.domainGuard ?? { mode: 'off', rules: [], blockHeavyUpdates: false }
        if (guard.mode === 'blacklist') {
          for (const dom of cleanIncoming) {
            await allowDomainGuardHost(lineId, dom)
          }
          return bi(
            `已在「${target.name}」域名防火墙中放行 ${cleanIncoming.length} 条录制域名`,
            `Allowed ${cleanIncoming.length} recorded domain(s) on "${target.name}"`,
          )
        }
        const normalizeRuleKey = (r: string) => {
          const t = r.trim().toLowerCase()
          if (t.includes('/')) return t
          return t.replace(/^\*\./, '').replace(/^\.+|\.+$/g, '')
        }
        const seedPac =
          guard.mode === 'off'
            ? fresh.config.pacRules
                .filter((r) => r.enabled && r.lineId === lineId)
                .map((r) => r.domain)
            : []
        const dedupMap = new Map<string, string>()
        for (const raw of [...(guard.rules ?? []), ...seedPac, ...cleanIncoming]) {
          const k = normalizeRuleKey(raw)
          if (k && !dedupMap.has(k)) {
            dedupMap.set(k, k)
          }
        }
        const mergedRules = Array.from(dedupMap.values())
        await upsertLine({
          ...target,
          domainGuard: {
            ...guard,
            mode: 'strictWhitelist',
            rules: mergedRules,
          },
        }, target)
        return fresh.config.domainGuardEnabled
          ? bi(
              `已同步更新「${target.name}」严格白名单防火墙（共放行 ${mergedRules.length} 条规则）`,
              `Updated Strict Whitelist on "${target.name}" (${mergedRules.length} allowed rules)`,
            )
          : bi(
              `已写入「${target.name}」白名单规则（${mergedRules.length} 条；前往设置开启「专线域名防火墙总开关」即可生效）`,
              `Saved ${mergedRules.length} allowlist rules on "${target.name}" (enable Global Domain Guard in Settings to enforce)`,
            )
      },
      true,
    )
  }

  const listeningCount = state.snapshots.filter((s) => s.listening).length
  const liveConnCount = state.snapshots.reduce((sum, s) => sum + s.activeConnections, 0)
  const enabledPacCount = state.config.pacRules.filter((r) => r.enabled).length
  const bypassingAiCount = (state.runningAppRadar ?? []).filter(
    (i) => i.category !== 'browser' && i.status === 'bypassing',
  ).length
  const extOfflineWithRules =
    enabledPacCount > 0 && Boolean(state.extensionStatus) && !state.extensionStatus?.online
  const initialDashboard = tab === 'dashboard' && state.config.lines.length > 0 &&
    !showGuide && !privacyMasked && !paletteOpen && !pendingAssocRisk &&
    !(state.pendingPairings && state.pendingPairings.length > 0) &&
    !updateModalOpen && !state.starPrompt?.shouldShow && !toast && busy === null

  return (
    <div className="app-shell" data-tray-initial={initialDashboard}>
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <Anchor size={16} strokeWidth={2.3} />
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="brand-title">AnchorIP Studio</div>
            <div className="brand-sub">{bi('固定 IP 防关联工作台', 'Fixed IP Workbench')}</div>
          </div>
        </div>

        <nav className="nav-list">
          <div className="gh-nav-group-label">{bi('态势与核验', 'OVERVIEW & VERIFY')}</div>
          <button
            type="button"
            className={`nav-item ${tab === 'dashboard' ? 'active' : ''}`}
            onClick={() => setTab('dashboard')}
          >
            <LayoutDashboard size={14} />
            <span className="nav-label">{bi('总览与体检', 'Overview')}</span>
            {pausedCount > 0 && <span className="nav-badge danger">{pausedCount}</span>}
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'monitor' ? 'active' : ''}`}
            onClick={() => setTab('monitor')}
          >
            <Activity size={14} />
            <span className="nav-label">{bi('实时走流与防漏', 'Live Traffic')}</span>
            {liveConnCount > 0 && <span className="nav-badge">{liveConnCount}</span>}
          </button>

          <div className="gh-nav-group-label">{bi('场景接入', 'CONNECT & ROUTE')}</div>
          <button
            type="button"
            className={`nav-item ${tab === 'browser-rules' ? 'active' : ''}`}
            onClick={() => {
              setRoutingSubTab('pac')
              setTab('browser-rules')
            }}
          >
            <Layers size={14} />
            <span className="nav-label">{bi('日常浏览器分流', 'Browser Routing')}</span>
            {extOfflineWithRules ? (
              <span className="nav-badge warn" title={bi('规则已勾选但浏览器扩展未连接', 'Rules saved, extension offline')}>!</span>
            ) : (
              <span className="nav-badge">{enabledPacCount}</span>
            )}
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'ai-apps' ? 'active' : ''}`}
            onClick={() => setTab('ai-apps')}
          >
            <Sparkles size={14} />
            <span className="nav-label">{bi('AI 客户端与开发', 'AI Clients')}</span>
            {bypassingAiCount > 0 && (
              <span className="nav-badge warn" title={bi('检测到 AI 客户端绕过专线', 'AI client bypassing')}>
                {bypassingAiCount}
              </span>
            )}
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'workspaces' ? 'active' : ''}`}
            onClick={() => {
              setRoutingSubTab('isolated')
              setTab('workspaces')
            }}
          >
            <Bot size={14} />
            <span className="nav-label">{bi('多账号隔离空间', 'Isolated Spaces')}</span>
            <span className="nav-badge">{state.config.workspaces.length}</span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'router-gateway' ? 'active' : ''}`}
            onClick={() => setTab('router-gateway')}
          >
            <Router size={14} />
            <span className="nav-label">{bi('路由器与常驻网关', 'Router Gateway')}</span>
            <span className="nav-badge preview">v1.4</span>
          </button>

          <div className="gh-nav-group-label">{bi('资产与供给', 'ASSETS & SUPPLY')}</div>
          <button
            type="button"
            className={`nav-item ${tab === 'pool' ? 'active' : ''}`}
            onClick={() => setTab('pool')}
          >
            <Network size={14} />
            <span className="nav-label">{bi('固定 IP 池', 'Fixed IP Pool')}</span>
            <span className="nav-badge">{state.config.lines.length}</span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'providers' ? 'active' : ''}`}
            onClick={() => setTab('providers')}
          >
            <Store size={14} />
            <span className="nav-label">{bi('服务商与账本', 'Providers & ROI')}</span>
          </button>
        </nav>

        <div className="sidebar-foot">
          <button
            type="button"
            className={`nav-item ${tab === 'settings' ? 'active' : ''}`}
            onClick={() => setTab('settings')}
          >
            <Settings size={14} />
            <span className="nav-label">{bi('系统设置', 'Settings')}</span>
          </button>
          <div className="gh-daemon-box">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontWeight: 600 }}>
                <span className={`dot ${listeningCount > 0 ? 'dot-ok' : 'dot-warn'}`} />
                {listeningCount > 0 ? bi('本机守护运行中', 'Daemon Active') : bi('守护待命', 'Daemon Idle')}
              </span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                <span className="muted mono" style={{ fontSize: 10.5 }}>
                  v{liveAppVersion}
                </span>
                {hasNewRelease && latestRelease && (
                  <button
                    type="button"
                    className="pill pill-ok"
                    style={{
                      border: 'none',
                      cursor: 'pointer',
                      fontSize: 10,
                      padding: '1px 6px',
                    }}
                    title={
                      (lang === 'en'
                        ? latestRelease.notesEn || latestRelease.notes
                        : latestRelease.notes) ||
                      bi('点击查看更新说明并一键升级', 'Click to view release notes & upgrade')
                    }
                    onClick={() => setUpdateModalOpen(true)}
                  >
                    {bi(`可升 v${latestRelease.version}`, `v${latestRelease.version}`)}
                  </button>
                )}
              </span>
            </div>
            <div className="mono muted" style={{ fontSize: 11 }}>
              {portRangeText}
            </div>
            <div className="muted" style={{ fontSize: 10.5 }}>
              {bi('零系统代理劫持 · DPAPI 加密', 'Zero Sysproxy Hijack · Local Secrets')}
            </div>
          </div>

          <div className="sidebar-foot-actions">
            <button
              type="button"
              className={`btn btn-sm ${privacyMasked ? 'btn-accent' : ''}`}
              onClick={() => setPrivacyMasked((v) => !v)}
              title={bi('一键遮罩公网 IP 与端口，便于录屏或截图分享', 'Mask public IPs and ports for screen sharing')}
            >
              {privacyMasked ? <EyeOff size={13} /> : <Eye size={13} />}
              <span>{privacyMasked ? bi('已打码', 'Masked') : bi('隐私打码', 'Mask IP')}</span>
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy !== null}
              onClick={handleToggleTheme}
              title={bi('快速切换浅色 / GitHub 深色主题', 'Toggle Light / GitHub Dark theme')}
            >
              {isDark ? <Sun size={13} /> : <Moon size={13} />}
              <span>{isDark ? bi('浅色', 'Light') : bi('深色', 'Dark')}</span>
            </button>
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="gh-breadcrumb">
            <strong>{pageTitle[tab]}</strong>
            <span className="gh-breadcrumb-sub">{pageSubtitle[tab]}</span>
          </div>

          <div className="topbar-actions">
            <button
              type="button"
              className="cmd-search-trigger"
              onClick={() => setPaletteOpen(true)}
              title={bi('全局快捷命令面板：搜专线、工作空间、场景或紧急熔断 (Ctrl+K)', 'Global Command Palette: search lines, workspaces, scenes, or panic kill (Ctrl+K)')}
            >
              <Search size={13} />
              <span className="cmd-search-label">{bi('搜索命令、专线、空间…', 'Search commands…')}</span>
              <kbd className="kbd-chip">{platformShortcutLabel()}</kbd>
            </button>
            {(() => {
              const liveLeases = (state.agentLeases ?? []).filter(
                (l) =>
                  l.state === 'active' ||
                  l.state === 'waitingHuman' ||
                  l.state === 'resumed',
              )
              if (liveLeases.length === 0) return null
              const waitingCount = liveLeases.filter((l) => l.state === 'waitingHuman').length
              return (
                <button
                  type="button"
                  className={`ai-lease-pill ${waitingCount > 0 ? 'ai-lease-pill-handoff' : ''}`}
                  onClick={() => {
                    setRoutingSubTab('isolated')
                    setTab('workspaces')
                  }}
                  title={
                    waitingCount > 0
                      ? bi(
                          `有 ${waitingCount} 个 AI Agent 正在等待人工协助（如验证码/二次确认），点击立即处理`,
                          `${waitingCount} AI Agent lease(s) waiting for human handoff — click to handle`,
                        )
                      : bi(
                          `当前有 ${liveLeases.length} 个 AI Agent 正在租借隔离浏览器，点击查看或释放`,
                          `${liveLeases.length} active AI Agent browser lease(s) — click to manage`,
                        )
                  }
                >
                  <Bot size={13} />
                  <span>
                    {waitingCount > 0
                      ? bi(`待人工接管 (${waitingCount})`, `Handoff (${waitingCount})`)
                      : bi(`AI 租借中 (${liveLeases.length})`, `AI Leases (${liveLeases.length})`)}
                  </span>
                </button>
              )
            })()}
            {(() => {
              const up = state.upstreamHealth
              const enabledActiveLines = state.config.lines.filter((l) => l.enabled && !l.standby)
              const hasConfiguredUpstream = Boolean(
                state.config.upstream.primary ||
                  state.config.upstream.backup ||
                  up?.detectedOsProxy.endpoint,
              )
              const needsLocalUpstream = enabledActiveLines.some(
                (l) =>
                  l.chainMode === 'upstreamChain' ||
                  (l.chainMode === 'jumpChain' && hasConfiguredUpstream),
              )
              const formatEpMasked = (
                ep: { protocol: string; host: string; port: number } | null | undefined,
              ) => {
                if (!ep) return ''
                const hostMasked =
                  ep.host === '127.0.0.1' || ep.host.toLowerCase() === 'localhost'
                    ? ep.host
                    : maskIpDisplay(ep.host, privacyMasked)
                const portMasked = privacyMasked ? '••••' : String(ep.port)
                return `${ep.protocol}://${hostMasked}:${portMasked}`
              }
              const triggerRecheck = () =>
                void runAction('upstream', async () => {
                  const h = await checkUpstreamHealth()
                  if (h.reachable) {
                    const ep =
                      h.activeSlot === 'backup'
                        ? h.effectiveBackup
                        : (h.effectivePrimary ?? h.detectedOsProxy.endpoint)
                    const portTag = ep ? ` (${formatEpMasked(ep)})` : ''
                    return bi(
                      `本机上网通道就绪${portTag} · ${h.country ?? h.countryCode ?? '在线'} · ${h.latencyMs ?? 0}ms`,
                      `Local gateway ready${portTag} · ${h.latencyMs ?? 0}ms`,
                    )
                  }
                  if (h.directOnline) {
                    return bi(
                      '本机已直接联网（TUN / 无系统代理端口）：直连专线可直接使用，两跳专线可在设置中填写本地代理端口或切为直连模式',
                      'Direct/TUN network is online (no local proxy port detected). Direct lines work out-of-the-box.',
                    )
                  }
                  return h.error ?? bi('未检测到本机上网通道', 'No local proxy detected')
                })

              if (up?.reachable) {
                const ep =
                  up.activeSlot === 'backup'
                    ? up.effectiveBackup
                    : (up.effectivePrimary ?? up.detectedOsProxy.endpoint)
                const viaTunLoopback =
                  up.activeSlot !== 'backup' &&
                  up.detectedOsProxy.source === 'loopback-port-readonly'
                const drifted = up.regionDrifted && state.config.upstream.alertOnRegionChange
                const epLabel = formatEpMasked(ep)
                const tip = epLabel
                  ? bi(
                      `${viaTunLoopback ? '已只读兼容 TUN / 本地回环代理端口' : up.activeSlot === 'backup' ? '当前由备用上游接管' : '已只读识别本机代理端口'} ${epLabel}${drifted ? ' · 上游出口地区发生切换（固定住宅 IP 出口保持锁定不变）' : ''}（点击重新检测）`,
                      `Active gateway ${epLabel}${drifted ? ' · upstream region changed' : ''} (click to re-check)`,
                    )
                  : bi('点击重新检测本机上网通道', 'Click to re-check local gateway')
                return (
                  <button
                    type="button"
                    className={`gh-label ${drifted ? 'gh-label-warn' : ''}`}
                    disabled={busy !== null}
                    onClick={triggerRecheck}
                    title={tip}
                  >
                    <span className={`dot ${drifted ? 'dot-warn' : 'dot-ok'}`} />
                    {drifted
                      ? bi('本机通道已切区', 'Gateway Shifted')
                      : bi('本机通道就绪', 'Gateway OK')}{' '}
                    · {up.countryCode ?? 'OK'} ·{' '}
                    <span className="mono">{up.latencyMs ?? 0}ms</span>
                  </button>
                )
              }

              if (state.config.lines.length === 0) {
                return (
                  <button
                    type="button"
                    className="gh-label"
                    disabled={busy !== null}
                    onClick={triggerRecheck}
                    title={bi('点击重新检测本机网络与本地代理端口', 'Click to re-detect local network & proxy port')}
                  >
                    <span className={`dot ${up?.directOnline ? 'dot-ok' : 'dot-blue'}`} />
                    {up?.directOnline
                      ? bi('网络已连通 · 待添加固定 IP', 'Online · Add First IP')
                      : bi('待添加第一条固定 IP', 'Ready for First IP')}
                  </button>
                )
              }

              if (enabledActiveLines.length === 0) {
                return (
                  <button
                    type="button"
                    className="gh-label"
                    disabled={busy !== null}
                    onClick={() => setTab('pool')}
                    title={bi('当前专线均处于停用或热备池状态，点击前往固定 IP 池启用', 'No active enabled line; click to open Fixed IP Pool')}
                  >
                    <span className="dot dot-blue" />
                    {bi('待启用固定专线', 'No Active Line')}
                  </button>
                )
              }

              if (!needsLocalUpstream && up?.directOnline === true) {
                return (
                  <button
                    type="button"
                    className="gh-label"
                    disabled={busy !== null}
                    onClick={triggerRecheck}
                    title={bi('当前启用专线无需本机前置代理端口且本机网络已连通，点击可重新检测', 'Active lines run directly without a local upstream proxy; click to re-check')}
                  >
                    <span className="dot dot-ok" />
                    {bi('直连模式运行中', 'Direct Mode OK')}
                  </button>
                )
              }

              if (up == null) {
                return (
                  <button
                    type="button"
                    className="gh-label"
                    disabled={busy !== null}
                    onClick={triggerRecheck}
                    title={bi('正在检测本机上网通道…', 'Checking local gateway…')}
                  >
                    <span className="dot dot-blue" />
                    {bi('正在检测本机通道…', 'Checking Gateway…')}
                  </button>
                )
              }

              if (up.directOnline) {
                return (
                  <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    <button
                      type="button"
                      className="gh-label gh-label-warn"
                      disabled={busy !== null}
                      onClick={triggerRecheck}
                      title={
                        up.error ??
                        bi(
                          '本机已联网（TUN / 无系统代理端口），但存在两跳专线需要本地代理端口；点击重新探测或点右侧齿轮指定端口 / 将专线改为直连模式',
                          'Network is online (TUN/Direct), but 2-Hop lines require a local proxy port. Click to re-detect or configure.',
                        )
                      }
                    >
                      <span className="dot dot-warn" />
                      {bi('已联网 · 未检出代理端口', 'Online · No Proxy Port')}
                      <RefreshCw size={11} style={{ marginLeft: 3 }} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      style={{ padding: '0 6px', minHeight: 24 }}
                      onClick={() => setTab('settings')}
                      title={bi('前往设置指定本地代理端口，或在固定 IP 池将专线改为直连模式', 'Open Local Gateway settings')}
                    >
                      <Settings size={12} />
                    </button>
                  </div>
                )
              }

              return (
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                  <button
                    type="button"
                    className="gh-label gh-label-warn"
                    disabled={busy !== null}
                    onClick={triggerRecheck}
                    title={
                      up.error ??
                      bi('未检测到本机上网通道，点击立即重新检测', 'Local proxy offline — click to re-check now')
                    }
                  >
                    <span className="dot dot-warn" />
                    {bi('本机上网通道未开启', 'Local Proxy Offline')}
                    <RefreshCw size={11} style={{ marginLeft: 3 }} />
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    style={{ padding: '0 6px', minHeight: 24 }}
                    onClick={() => setTab('settings')}
                    title={bi('前往「设置 → 本机上网通道」查看或手动填写端口', 'Open Local Gateway settings')}
                  >
                    <Settings size={12} />
                  </button>
                </div>
              )
            })()}

            {hasNewRelease && latestRelease && (
              <button
                type="button"
                className="btn btn-emerald btn-sm"
                onClick={() => setUpdateModalOpen(true)}
                title={bi('发现新版本可升级，点击查看更新内容并一键升级', 'New release available — click to upgrade')}
              >
                <Rocket size={13} />
                {bi(`可升级 v${latestRelease.version}`, `Upgrade v${latestRelease.version}`)}
              </button>
            )}

            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => {
                setTab('dashboard')
                setShowGuide((v) => !v)
              }}
              title={bi('打开 60 秒 3 步快速上手向导', 'Open 60-second quick start guide')}
            >
              <Compass size={13} />
              {bi('新手引导', 'Quick Start')}
            </button>

            <StarPromptPopover
              status={state.starPrompt}
              lang={lang}
              bi={bi}
              onDismiss={(clickedStar) => {
                void dismissStarPrompt(clickedStar).then((nextStatus) => {
                  patchDashboard({ starPrompt: nextStatus })
                  if (clickedStar) {
                    notify('ok', bi('感谢你的 Star 支持！', 'Thanks for supporting AnchorIP Studio!'))
                  }
                })
              }}
            />

            {tab === 'dashboard' && state.config.lines.length > 0 && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busy !== null}
                onClick={() =>
                  void runAction('probeAll', async () => {
                    await probeAllLines()
                    return bi('已完成全部固定专线的真伪体检与出口核验', 'Verified all fixed IP lines')
                  })
                }
              >
                <ShieldCheck size={13} />
                {busy === 'probeAll' ? bi('体检中…', 'Verifying…') : bi('全量体检', 'Verify All')}
              </button>
            )}
          </div>
        </header>

        <main className="content-scroll">
          {tab === 'dashboard' && (
            <DashboardView
              state={state}
              trafficSample={trafficSample}
              sitePresets={effectiveSitePresets}
              bi={bi}
              busy={busy}
              masked={privacyMasked}
              showGuide={showGuide}
              onDismissGuide={() => setShowGuide(false)}
              onCheckUpstream={() =>
                void runAction('upstream', async () => {
                  const h = await checkUpstreamHealth()
                  return h.reachable
                    ? bi(
                        `本机上网通道正常 (${h.country ?? maskIpDisplay(h.exitIp, privacyMasked)}, ${h.latencyMs}ms)`,
                        `Local gateway OK (${h.latencyMs}ms)`,
                      )
                    : h.error ?? bi('未检测到本机上网通道，海外用户可直接使用直连模式', 'No local proxy detected')
                })
              }
              onProbeLine={handleProbeLine}
              onCreateAndProbeLine={(line) => {
                // Keep the initial guide mounted when polling discovers the new line mid-probe.
                setShowGuide(true)
                return handleCreateAndProbeLine(line)
              }}
              onCreateWorkspace={handleCreateWorkspaceReturning}
              onLaunchWorkspace={(id) => void handleSafeLaunchWorkspace(id)}
              onBatchUpsertPacRules={handleBatchUpsertPac}
              onBatchDeletePacRules={handleBatchDeletePac}
              onToggleLaunchAtLogin={async (enabled: boolean) => {
                await runAction('autostart', async () => {
                  await saveStudioSettings({ launchAtLogin: enabled })
                  return enabled
                    ? bi(
                        '已开启开机自动守护（重启电脑后自动拉起固定 IP 端口池）',
                        'Enabled launch at login for automatic fixed-IP protection',
                      )
                    : bi('已关闭开机自动启动', 'Disabled launch at login')
                })
              }}
              onCopyText={copyTextWithToast}
              onConfirmSwap={(lineId) =>
                void runAction(`swap:${lineId}`, async () => {
                  const r = await confirmExitSwapAndResume(lineId)
                  const ipStr = maskIpDisplay(r.exitIp, privacyMasked)
                  return bi(`已确认新出口 ${ipStr} 并恢复放行`, `Confirmed new exit ${ipStr}`)
                })
              }
              onClearEvents={() =>
                void runAction('clearEvents', async () => {
                  await clearGuardEvents()
                  return bi('已清空守护事件记录', 'Cleared guard events')
                })
              }
              onGoProviders={() => setTab('providers')}
              onGoMonitor={() => setTab('monitor')}
              onGoRoutingSites={() => {
                setRoutingSubTab('pac')
                setTab('browser-rules')
              }}
              onGoRoutingIsolated={() => {
                setRoutingSubTab('isolated')
                setTab('workspaces')
              }}
              onGoLines={(lineId?: string) => {
                if (lineId) setFocusLineId(lineId)
                setTab('pool')
              }}
              onStartBrowserPairing={handleStartBrowserPairing}
              onInstallFromStore={handleInstallExtensionFromStore}
              onLaunchAiClient={(appId) => handleLaunchAiClient(appId)}
              onRefreshRadar={handleRefreshRadar}
              onGoAiApps={() => setTab('ai-apps')}
              onRunScene={(sceneId: string) =>
                void runAction(`scene:${sceneId}`, async () => {
                  const res = await runSceneRoutine(sceneId)
                  if (res.failed > 0) {
                    const firstErrZh = res.errors?.[0] ? `（${res.errors[0]}）` : ''
                    const firstErrEn = res.errors?.[0] ? ` (${res.errors[0]})` : ''
                    notify(
                      'error',
                      bi(
                        `场景「${res.sceneName}」已启动 ${res.launched} 个，${res.failed} 个失败${firstErrZh}`,
                        `Scene "${res.sceneName}" launched ${res.launched}, ${res.failed} failed${firstErrEn}`,
                      ),
                    )
                    return
                  }
                  return bi(
                    `场景「${res.sceneName}」已启动 ${res.launched} 个工作空间`,
                    `Scene "${res.sceneName}" launched ${res.launched} workspace(s)`,
                  )
                })
              }
              onLaunchSandbox={(lineId: string) =>
                void runAction(`sandbox:${lineId}`, async () => {
                  await launchEphemeralSandbox({ lineId })
                  const lineName = state.config.lines.find((l) => l.id === lineId)?.name ?? lineId
                  return bi(
                    `已启动阅后即焚临时沙盒（${lineName}），关闭浏览器后自动彻底抹除目录`,
                    `Launched burn-after-use sandbox (${lineName}); profile auto-wipes on close`,
                  )
                })
              }
              onGoSettingsSection={(section: string) => {
                setSettingsFocusSection(section)
                setTab('settings')
              }}
            />
          )}

          {(tab === 'browser-rules' || tab === 'workspaces') && (
            <WorkspacesView
              state={state}
              sitePresets={effectiveSitePresets}
              appPresets={effectiveAppPresets}
              localPresets={localPresets}
              presetsVersionLabel={presetsVersionLabel}
              onHotReloadPresets={handleHotReloadPresets}
              onOpenLocalPresetsFile={handleOpenLocalPresetsFile}
              onSaveLocalPresets={handleSaveLocalPresets}
              bi={bi}
              busy={busy}
              masked={privacyMasked}
              subTab={routingSubTab}
              onSubTabChange={(nextSub) => {
                setRoutingSubTab(nextSub)
                if (nextSub === 'pac') setTab('browser-rules')
                else if (nextSub === 'isolated') setTab('workspaces')
              }}
              focusMode={
                tab === 'browser-rules'
                  ? 'browser-rules'
                  : routingSubTab === 'apps'
                    ? 'all'
                    : 'isolated'
              }
              onGoAiApps={() => setTab('ai-apps')}
              onStartBrowserPairing={handleStartBrowserPairing}
              onInstallFromStore={handleInstallExtensionFromStore}
              onSaveWorkspace={async (ws: WorkspaceConfig) => {
                await runAction(
                  'saveWs',
                  async () => {
                    const isEdit = Boolean(ws.id)
                    await upsertWorkspace(ws)
                    return isEdit
                      ? bi(`工作空间「${ws.name}」已更新`, `Workspace "${ws.name}" updated`)
                      : bi(`工作空间「${ws.name}」已添加`, `Workspace "${ws.name}" added`)
                  },
                  true,
                )
              }}
              onDeleteWorkspace={async (id: string) => {
                await runAction('delWs', async () => {
                  await deleteWorkspace(id)
                  return bi('已删除工作空间', 'Workspace deleted')
                })
              }}
              onLaunch={(id) => void handleSafeLaunchWorkspace(id)}
              onExportWorkspaceBundle={async (wsId, passphrase, wsName) => {
                await runAction(
                  `expWs:${wsId}`,
                  async () => {
                    const json = await exportWorkspaceBundle(wsId, passphrase)
                    const blob = new Blob([json], { type: 'application/json' })
                    const url = URL.createObjectURL(blob)
                    const a = document.createElement('a')
                    const safeName = wsName.replace(/[^\w\u4e00-\u9fa5-]+/g, '-').slice(0, 32) || wsId
                    a.href = url
                    a.download = `AnchorIP-Workspace-${safeName}.anchorws.json`
                    a.click()
                    URL.revokeObjectURL(url)
                    return bi(
                      '已导出 AES-256-GCM 加密环境包（含 Cookie 与登录会话，已自动剥离缓存）',
                      'Exported encrypted workspace bundle (Cookies preserved, caches stripped)',
                    )
                  },
                  true,
                )
              }}
              onImportWorkspaceBundle={async (bundleJson, passphrase, targetLineId) => {
                await runAction(
                  'impWs',
                  async () => {
                    const [ws, count] = await importWorkspaceBundle(
                      bundleJson,
                      passphrase,
                      targetLineId,
                    )
                    return bi(
                      `已解密并导入隔离环境「${ws.name}」（恢复 ${count} 个会话/Cookie 文件）`,
                      `Imported workspace "${ws.name}" (${count} session/cookie files restored)`,
                    )
                  },
                  true,
                )
              }}
              onExportRulePack={async (name, description) => {
                await runAction(
                  'expRulePack',
                  async () => {
                    const json = await exportRulePack(name, description)
                    const blob = new Blob([json], { type: 'application/json' })
                    const url = URL.createObjectURL(blob)
                    const a = document.createElement('a')
                    const safeName = name.replace(/[^\w\u4e00-\u9fa5-]+/g, '-').slice(0, 32) || 'rules'
                    a.href = url
                    a.download = `${safeName}.anchor-rules.json`
                    a.click()
                    URL.revokeObjectURL(url)
                    return bi(
                      '已导出可分享分流规则包（不含任何 IP、密码或个人凭据）',
                      'Exported shareable rule pack (zero IPs or secrets included)',
                    )
                  },
                  true,
                )
              }}
              onImportRulePack={async (packJson, targetLineId) => {
                await runAction(
                  'impRulePack',
                  async () => {
                    const [domCount, appCount] = await importRulePack(packJson, targetLineId)
                    return bi(
                      `已导入分流规则包：新增/更新 ${domCount} 条域名规则与 ${appCount} 条桌面应用规则`,
                      `Imported rule pack: ${domCount} domain rule(s), ${appCount} app rule(s)`,
                    )
                  },
                  true,
                )
              }}
              onToggleBypassHeavy={async (enabled) => {
                await runAction('bypassHeavy', async () => {
                  await saveStudioSettings({ bypassHeavyDomains: enabled })
                  return enabled
                    ? bi('已开启大文件省流排除（系统/浏览器自动更新不再消耗住宅 IP 流量）', 'Enabled heavy-domain data saver bypass')
                    : bi('已关闭大文件省流排除', 'Disabled heavy-domain bypass')
                })
              }}
              onAddBypassDomain={async (domain) => {
                await runAction(
                  'addBypass',
                  async () => {
                    await addBypassDomain(domain)
                    return bi(`已将 ${domain} 加入省流排除列表（直连不走住宅 IP）`, `Added ${domain} to data-saver bypass`)
                  },
                  true,
                )
              }}
              onBatchAddBypassDomains={handleBatchAddBypassDomains}
              onSyncLineWhitelist={handleSyncLineWhitelist}
              onRemoveBypassDomain={async (domain) => {
                await runAction('rmBypass', async () => {
                  await removeBypassDomain(domain)
                  return bi(`已从省流排除移除 ${domain}`, `Removed ${domain} from bypass list`)
                })
              }}
              onToggleTunBypassDirect={async (enabled) => {
                await runAction('tunBypass', async () => {
                  const latestCfg = (dashboardRef.current ?? state).config
                  const cur = latestCfg.smartRouter ?? {
                    enabled: false,
                    listenPort: 18100,
                    fallbackMode: 'upstreamOrDirect' as const,
                    allowWslDockerBridge: false,
                    lanShare: false,
                    bypassDomesticDirect: true,
                    tunBypassDirect: true,
                    directDomains: [],
                  }
                  const safeLanShare =
                    cur.lanShare && (!cur.lanPassword || cur.lanPassword.trim().length < 4)
                      ? false
                      : cur.lanShare
                  await saveSmartRouterSettings({
                    ...cur,
                    lanShare: safeLanShare,
                    tunBypassDirect: enabled,
                  })
                  return enabled
                    ? bi('已开启穿透 TUN / Fake-IP（物理直连经 :18100 直绑物理网卡）', 'Enabled TUN / Fake-IP bypass for Physical Direct')
                    : bi('已关闭穿透 TUN（浏览器仅返回普通 DIRECT）', 'Disabled TUN bypass (plain DIRECT in PAC)')
                })
              }}
              onAddDirectDomains={async (domains) => {
                await runAction(
                  'addDirect',
                  async () => {
                    await addDirectDomains(domains)
                    return bi(
                      `已加入 ${domains.length} 条物理真直连规则（直绑物理网卡，绕过 TUN / Fake-IP）`,
                      `Added ${domains.length} physical direct rule(s) (bypasses TUN / Fake-IP)`,
                    )
                  },
                  true,
                )
              }}
              onRemoveDirectDomain={async (domain) => {
                await runAction('rmDirect', async () => {
                  await removeDirectDomain(domain)
                  return bi(`已从物理直连移除 ${domain}`, `Removed ${domain} from physical direct`)
                })
              }}
              onRemoveDirectDomains={async (domains) => {
                await runAction('rmDirectBatch', async () => {
                  await removeDirectDomains(domains)
                  return bi(
                    `已移除 ${domains.length} 条物理直连规则`,
                    `Removed ${domains.length} physical direct rule(s)`,
                  )
                })
              }}
              onClearDirectDomains={async () => {
                await runAction('clrDirect', async () => {
                  await clearDirectDomains()
                  return bi('已清空自定义物理直连列表', 'Cleared custom physical direct list')
                })
              }}
              onCreateShortcut={(id) =>
                void runAction(`shortcut:${id}`, async () => {
                  const p = await createWorkspaceShortcut(id)
                  return bi(`已在桌面生成防绕过快捷方式：${p}`, `Shortcut created: ${p}`)
                })
              }
              onClearCache={(id) =>
                void runAction(`cache:${id}`, async () => {
                  const freed = await clearWorkspaceCache(id)
                  const mb = (freed / (1024 * 1024)).toFixed(1)
                  return bi(
                    `已清理缓存 ${mb} MB（Cookie 与登录状态已完整保留）`,
                    `Cleared ${mb} MB cache (Cookies & logins preserved)`,
                  )
                })
              }
              onOpenProfileDir={(id) =>
                void runAction(`openDir:${id}`, async () => {
                  const p = await openWorkspaceProfileDir(id)
                  return bi(`已打开配置目录：${p}`, `Opened profile dir: ${p}`)
                })
              }
              onUpsertPacRule={async (domain, lineId, note) => {
                await runAction(
                  'pacAdd',
                  async () => {
                    await upsertPacRule(domain, lineId, note)
                    return bi(`已将 ${domain} 加入固定 IP 分流规则`, `Added ${domain} to fixed-IP routing`)
                  },
                  true,
                )
              }}
              onBatchUpsertPacRules={handleBatchUpsertPac}
              onBatchDeletePacRules={handleBatchDeletePac}
              onDeletePacRule={async (ruleId) => {
                await runAction('pacDel', async () => {
                  await deletePacRule(ruleId)
                  return bi('已移除 PAC 域名规则', 'PAC rule removed')
                })
              }}
              onWriteProjectEnv={async (dir, lineId) => {
                await runAction('projEnv', async () => {
                  const p = await writeProjectEnv(dir, lineId)
                  return bi(`已生成项目固定 IP 配置文件：${p}`, `Wrote ${p}`)
                })
              }}
              onUpsertAppRoute={async (route: AppRouteBinding) => {
                await runAction(
                  'appRouteAdd',
                  async () => {
                    await upsertAppRoute(route)
                    return bi(`已绑定 ${route.executableName} 并同步进程路由配置`, `Bound ${route.executableName}`)
                  },
                  true,
                )
              }}
              onDeleteAppRoute={async (routeId: string) => {
                await runAction('appRouteDel', async () => {
                  await deleteAppRoute(routeId)
                  return bi('已移除应用进程路由', 'App route removed')
                })
              }}
              onCopyText={copyTextWithToast}
              onRefreshState={reload}
              onNotify={notify}
            />
          )}

          {tab === 'ai-apps' && (
            <AiAppsHubView
              state={state}
              masked={privacyMasked}
              busy={busy}
              bi={bi}
              onLaunchAiClient={(appId, lineId, useSmartRouter) =>
                handleLaunchAiClient(appId, lineId, useSmartRouter)
              }
              onConfigureIdeProxy={(appId, proxyUrl) =>
                void runAction(`ideProxy:${appId}`, () =>
                  configureIdeProxySettings({ appId, proxyUrl }),
                )
              }
              onSaveCustomClient={async (client) => {
                await runAction(
                  'saveCustomAi',
                  async () => {
                    const saved = await saveCustomAiClient(client)
                    return bi(`已保存自定义客户端「${saved.name}」`, `Saved custom client "${saved.name}"`)
                  },
                  true,
                )
              }}
              onDeleteCustomClient={async (id) => {
                await runAction(`delCustomAi:${id}`, async () => {
                  await deleteCustomAiClient(id)
                  return bi('已删除自定义客户端', 'Deleted custom client')
                })
              }}
              onSetBuiltinPath={async (appId, path) => {
                await runAction(
                  `setAiPath:${appId}`,
                  async () => {
                    await setBuiltinAiClientPath(appId, path)
                    return path
                      ? bi('已保存手动路径', 'Saved custom executable path')
                      : bi('已恢复自动探测', 'Reset to auto-detect')
                  },
                  true,
                )
              }}
              onCreateWorkspace={handleCreateWorkspaceReturning}
              onRefreshRadar={handleRefreshRadar}
              onGoSettingsAi={() => {
                setSettingsFocusSection('ai')
                setTab('settings')
              }}
              onGoLegacyAppRoutes={() => {
                setRoutingSubTab('apps')
                setTab('workspaces')
              }}
              onRefreshState={reload}
              onCopyText={copyTextWithToast}
              onNotify={notify}
            />
          )}

          {tab === 'router-gateway' && (
            <RouterGatewayPreviewView
              bi={bi}
              onGoLines={() => setTab('pool')}
            />
          )}

          {tab === 'monitor' && (
            <TrafficMonitorView
              state={state}
              trafficSample={trafficSample}
              sitePresets={effectiveSitePresets}
              bi={bi}
              busy={busy}
              masked={privacyMasked}
              onClearConnections={() =>
                void runAction('clearConns', async () => {
                  await clearConnectionRecords()
                  return bi('已清空已结束的连接历史记录（流量账本已持久保留）', 'Cleared closed connection records (ledger preserved)')
                })
              }
              onCloseConnection={async (connId) => {
                await runAction(`killConn:${connId}`, async () => {
                  const closed = await closeActiveConnection(connId)
                  return closed
                    ? bi('已断开该条活跃连接', 'Closed active connection')
                    : bi('该连接已自然结束', 'Connection already finished')
                })
              }}
              onCloseAllConnections={async (scopedLineId) => {
                await runAction('killAllConns', async () => {
                  const n = await closeAllActiveConnections(scopedLineId)
                  return bi(`已断开 ${n} 条活跃连接（专线端口保持正常监听）`, `Closed ${n} active connection(s)`)
                })
              }}
              onResetTrafficLedger={async (scope) => {
                await runAction(`resetLedger:${scope}`, async () => {
                  await resetTrafficLedger(scope)
                  return scope === 'daily'
                    ? bi('已清零今日流量账本', "Cleared today's traffic ledger")
                    : bi('已清零今日与本月全部流量账本', 'Cleared daily & monthly traffic ledger')
                })
              }}
              onBatchUpsertPacRules={handleBatchUpsertPac}
              onAddBypassDomain={async (domain) => {
                await runAction('addBypass', async () => {
                  await addBypassDomain(domain)
                  return bi(`已将 ${domain} 加入大文件省流排除列表（直连不走住宅 IP）`, `Added ${domain} to data-saver bypass`)
                })
              }}
              onBatchAddBypassDomains={handleBatchAddBypassDomains}
              onSyncLineWhitelist={handleSyncLineWhitelist}
              onAllowDomainGuardHost={async (lineId, host) => {
                await runAction('allowGuardHost', async () => {
                  await allowDomainGuardHost(lineId, host)
                  return bi(`已热更新专线域名防火墙，放行 ${host}`, `Hot-allowed ${host} in per-line Domain Guard`)
                })
              }}
              onBlockDomainGuardHost={async (lineId, host) => {
                await runAction('blockGuardHost', async () => {
                  await blockDomainGuardHost(lineId, host)
                  return bi(`已将 ${host} 加入该专线域名防火墙黑名单并切断活跃连接`, `Blocked ${host} in per-line Domain Guard`)
                })
              }}
              onGoIsolatedWorkspaces={() => {
                setRoutingSubTab('isolated')
                setTab('workspaces')
              }}
              onProbeCoreSites={(lineId, suite = 'core') =>
                void runAction(`sites:${lineId}`, async () => {
                  const res = await probeLineSites({ lineId, suite, customUrls: null })
                  const okCount = res.filter((r) => r.status === 'reachable').length
                  return bi(
                    `平台直通与地区解锁拨测完成：${okCount}/${res.length} 可直通`,
                    `Platform reachability & unlock check finished: ${okCount}/${res.length} reachable`,
                  )
                })
              }
              onCheckUpstream={() =>
                void runAction('upstream', async () => {
                  const h = await checkUpstreamHealth()
                  return h.reachable
                    ? bi(
                        `本机上网通道正常 (${h.country ?? maskIpDisplay(h.exitIp, privacyMasked)}, ${h.latencyMs}ms)`,
                        `Local gateway OK (${h.latencyMs}ms)`,
                      )
                    : h.error ?? bi('未检测到本机上网通道', 'No local proxy detected')
                })
              }
              onCopyText={copyTextWithToast}
              onStartBrowserPairing={handleStartBrowserPairing}
              onGoBrowserRules={() => {
                setRoutingSubTab('pac')
                setTab('browser-rules')
              }}
              onGoAiApps={() => setTab('ai-apps')}
              onLaunchAiClient={(appId) => handleLaunchAiClient(appId)}
            />
          )}

          {tab === 'pool' && (
            <LinesPoolView
              state={state}
              bi={bi}
              busy={busy}
              masked={privacyMasked}
              focusLineId={focusLineId}
              onConsumeFocusLine={() => setFocusLineId(null)}
              onUpsertLine={async (line: FixedLineConfig, expected?: FixedLineConfig) => {
                enterBusy('upsertLine')
                try {
                  const isEdit = Boolean(line.id)
                  await upsertLine(line, expected)
                  await reload()
                  notify(
                    'ok',
                    isEdit
                      ? line.standby
                        ? bi(`热备池代理「${line.name}」配置已更新`, `Standby IP "${line.name}" updated`)
                        : bi(`专线「${line.name}」配置已更新并生效`, `Line "${line.name}" updated`)
                      : line.standby
                        ? bi(`已存入热备池「${line.name}」（不占本地端口）`, `Saved "${line.name}" to Standby Pool`)
                        : bi('专线已保存并开始监听本地端口', 'Line saved and listening'),
                  )
                } catch (err) {
                  notify('error', String(err))
                  throw err
                } finally {
                  leaveBusy()
                }
              }}
              onCreateAndProbeLine={handleCreateAndProbeLine}
              onReplaceLineExit={async (params) => {
                await runAction(
                  `replace:${params.lineId}`,
                  async () => {
                    const [, report] = await replaceLineExit(params)
                    const ipStr = maskIpDisplay(report.exitIp, privacyMasked)
                    return bi(
                      `保端口平滑换 IP 成功！新出口 ${ipStr} (${report.grade} · ${report.score}分)，所有绑定关系未受影响`,
                      `Swapped exit cleanly to ${ipStr} (${report.grade}), local port & bindings kept`,
                    )
                  },
                  true,
                )
              }}
              onPromoteStandby={async (targetLineId, standbyLineId) => {
                await runAction(`promote:${targetLineId}`, async () => {
                  const [, report] = await promoteStandbyToLine(targetLineId, standbyLineId)
                  const ipStr = maskIpDisplay(report.exitIp, privacyMasked)
                  return bi(
                    `热备池顶替成功！新出口 ${ipStr} (${report.grade})，原本地端口与所有绑定零改动`,
                    `Promoted standby IP ${ipStr} (${report.grade}) while preserving local port & bindings`,
                  )
                })
              }}
              onBatchImport={async (
                raw: string,
                cm: ChainMode,
                opts?: { standby?: boolean; preverified?: PreverifiedBatchImportItem[] },
              ) => {
                enterBusy('batch')
                try {
                  const [count] = await batchImportLines(raw, cm, opts)
                  await reload()
                  notify(
                    'ok',
                    opts?.standby
                      ? bi(
                          `成功导入 ${count} 条代理至热备池（零端口占用，可随时一键保端口顶替）`,
                          `Imported ${count} proxy(ies) to Standby Pool`,
                        )
                      : bi(`成功导入 ${count} 条专线并分配本地端口`, `Imported ${count} line(s)`),
                  )
                } catch (err) {
                  notify('error', String(err))
                  throw err
                } finally {
                  leaveBusy()
                }
              }}
              onDeleteLine={async (lineId: string) => {
                await runAction('delLine', async () => {
                  await deleteLine(lineId)
                  return bi('已移除专线并释放本地端口', 'Line removed')
                })
              }}
              onProbeLine={handleProbeLine}
              onProbeAll={() =>
                void runAction('probeAll', async () => {
                  await probeAllLines()
                  return bi('批量体检与重复出口检测已完成', 'Batch check completed')
                })
              }
              onProbeLineSites={(lineId, suite, customUrl) =>
                void runAction(`sites:${lineId}`, async () => {
                  const res = await probeLineSites({
                    lineId,
                    suite,
                    customUrls: customUrl ? [customUrl] : null,
                  })
                  const okCount = res.filter((r) => r.status === 'reachable').length
                  return bi(
                    `目标业务站直通拨测完成：${okCount}/${res.length} 可直通`,
                    `Reachability check finished: ${okCount}/${res.length} reachable`,
                  )
                })
              }
              onBatchSetLock={async (protectionMode) => {
                await runAction('batchLock', async () => {
                  const [count] = await batchSetLinesLock(protectionMode)
                  return bi(
                    `已为 ${count} 条启用专线批量应用防漂移锁定策略`,
                    `Updated drift lock mode for ${count} active line(s)`,
                  )
                })
              }}
              onSetLock={async (
                lineId: string,
                protectionMode: ProtectionMode,
                lockedIp: string | null,
                lockedCountryCode: string | null,
              ) => {
                await runAction('lock', async () => {
                  await setLineLockBaseline({ lineId, protectionMode, lockedIp, lockedCountryCode })
                  return bi('保护模式已更新', 'Protection mode updated')
                })
              }}
              onConfirmSwap={(lineId) =>
                void runAction(`swap:${lineId}`, async () => {
                  const r = await confirmExitSwapAndResume(lineId)
                  const ipStr = maskIpDisplay(r.exitIp, privacyMasked)
                  return bi(`已确认新出口 ${ipStr} 并解除熔断`, `Accepted ${ipStr}`)
                })
              }
              onClearHealthHistory={async (lineId) => {
                await runAction(`clearHealth:${lineId}`, async () => {
                  await clearLineHealthHistory(lineId)
                  return bi('已清空该专线的历史健康巡检样本', 'Cleared line health history')
                })
              }}
              onTogglePause={(lineId, paused) =>
                void runAction('pause', async () => {
                  await toggleLinePause(lineId, paused)
                  return paused ? bi('已暂停该专线转发', 'Line paused') : bi('已恢复转发', 'Line resumed')
                })
              }
              onToggleLanShare={async (lineId, enabled, regeneratePassword) => {
                await runAction(`lan:${lineId}`, async () => {
                  await toggleLineLanShare({ lineId, enabled, regeneratePassword })
                  if (regeneratePassword) {
                    return bi('已重置局域网访问密码并立即生效', 'Rotated LAN proxy password')
                  }
                  return enabled
                    ? bi('已开启局域网安全共享（手机/副机需使用账密鉴权）', 'Enabled authenticated LAN sharing')
                    : bi('已关闭局域网共享，恢复仅本机 127.0.0.1 监听', 'Disabled LAN sharing (loopback only)')
                })
              }}
              onProbeAdhoc={probeAdhocProxy}
              onProbeAdhocSites={probeAdhocSites}
              onRefreshState={reload}
              onCopyText={copyTextWithToast}
              onNotify={notify}
            />
          )}

          {tab === 'providers' && (
            <ProvidersView
              state={state}
              catalog={catalog}
              bi={bi}
              masked={privacyMasked}
              onRefreshCatalog={() =>
                void runAction('catalog', async () => {
                  const fresh = await reloadCatalog(true, true)
                  return bi(
                    `服务商与推广目录已热更新至最新版本${fresh?.version ? ` (${fresh.version})` : ''}`,
                    `Catalog hot-reloaded${fresh?.version ? ` (${fresh.version})` : ''}`,
                  )
                })
              }
              onGoLines={(lineId?: string) => {
                if (lineId) setFocusLineId(lineId)
                setTab('pool')
              }}
            />
          )}

          {tab === 'settings' && (
            <SettingsView
              state={state}
              bi={bi}
              busy={busy}
              appVersion={liveAppVersion}
              latestRelease={latestRelease}
              hasUpdate={hasNewRelease}
              focusSection={settingsFocusSection}
              onConsumeFocusSection={() => setSettingsFocusSection(null)}
              onStartBrowserPairing={handleStartBrowserPairing}
              onInstallFromStore={handleInstallExtensionFromStore}
              onOpenUpdateModal={() => setUpdateModalOpen(true)}
              onCheckUpdate={() =>
                void runAction('checkUpdate', async () => {
                  const fresh = await reloadCatalog(true, true)
                  const rel = fresh?.latestRelease
                  if (rel && isNewerSemver(rel.version, liveAppVersion)) {
                    setUpdateModalOpen(true)
                    return bi(
                      `发现新版本 v${rel.version}，已为你打开升级向导`,
                      `New version v${rel.version} available`,
                    )
                  }
                  return bi(
                    `已连接官方更新源核验：当前已是最新版本 (v${liveAppVersion})`,
                    `Verified with official update server: up to date (v${liveAppVersion})`,
                  )
                })
              }
              onSaveSettings={async (patch: {
                language?: string
                theme?: string
                guardEnabled?: boolean
                guardIntervalSecs?: number
                sentinelIntervalSecs?: number
                minimizeToTray?: boolean
                launchAtLogin?: boolean
                startMinimized?: boolean
                reprobeOnWake?: boolean
                telemetryEnabled?: boolean
                bypassHeavyDomains?: boolean
                domainGuardEnabled?: boolean
                ruleSuggestionsEnabled?: boolean
                bypassDomains?: string[]
                proxycheckApiKey?: string | null
                ipqsApiKey?: string | null
                upstream?: UpstreamSettings
                alerts?: AlertSettings
              }) => {
                await runAction(
                  'settings',
                  async () => {
                    await saveStudioSettings(patch)
                    const nextLang = patch.language ?? lang
                    return nextLang === 'en' ? 'Settings saved' : '设置已保存并立即生效'
                  },
                  true,
                )
              }}
              onTestWebhook={(alertsCfg) =>
                void runAction('testWebhook', async () => {
                  const msg = await testAlertWebhook(alertsCfg)
                  return bi(msg, 'Test alert webhook sent successfully.')
                })
              }
              onExportBackup={async (passphrase) => {
                await runAction(
                  'exportBackup',
                  async () => {
                    const json = await exportBackupBundle(passphrase)
                    const blob = new Blob([json], { type: 'application/json' })
                    const url = URL.createObjectURL(blob)
                    const a = document.createElement('a')
                    a.href = url
                    a.download = `AnchorIP-Studio-Backup-${new Date().toISOString().slice(0, 10)}.anchorstudio.json`
                    a.click()
                    URL.revokeObjectURL(url)
                    return bi('已导出 AES-256-GCM 加密备份文件', 'Exported AES-256-GCM encrypted backup')
                  },
                  true,
                )
              }}
              onImportBackup={async (bundleJson, passphrase) => {
                await runAction(
                  'importBackup',
                  async () => {
                    await importBackupBundle(bundleJson, passphrase)
                    return bi('已解密恢复全部专线、工作空间与 PAC 规则', 'Decrypted and restored backup')
                  },
                  true,
                )
              }}
              onConfigSynced={(nextCfg) => {
                if (nextCfg) {
                  patchDashboard({ config: nextCfg })
                }
                void reload()
              }}
              onCopyDiagnostic={() =>
                void runAction('diag', async () => {
                  const report = await generateDiagnosticReport()
                  await navigator.clipboard.writeText(report)
                  return bi('已复制一键脱敏诊断报告（已自动剥离密码、令牌与完整 IP）', 'Copied redacted diagnostic report')
                })
              }
              onCopyText={copyTextWithToast}
              onNotify={notify}
              masked={privacyMasked}
            />
          )}
        </main>
      </div>

      {pendingAssocRisk && (
        <div className="modal-backdrop" onClick={() => setPendingAssocRisk(null)}>
          <div className="modal" style={{ width: 'min(520px, 92vw)' }} onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
              <AlertTriangle
                size={20}
                color={pendingAssocRisk.risk.riskLevel === 'high' ? 'var(--red)' : 'var(--amber)'}
              />
              <h3 style={{ margin: 0, fontSize: 15.5 }}>
                {pendingAssocRisk.risk.riskLevel === 'high'
                  ? bi('多账号防串号拦截 · 同 IP 24 小时冷却提醒', 'Anti-Association Lock · Same IP Cooldown Alert')
                  : bi('多账号防串号提醒 · 同 C 段 (/24) 冲突', 'Anti-Association Notice · Same /24 Subnet')}
              </h3>
            </div>
            <div
              style={{
                borderRadius: 8,
                padding: '10px 12px',
                fontSize: 12.5,
                lineHeight: 1.55,
                background:
                  pendingAssocRisk.risk.riskLevel === 'high'
                    ? 'var(--red-soft)'
                    : 'var(--amber-soft)',
                color:
                  pendingAssocRisk.risk.riskLevel === 'high' ? 'var(--red)' : 'var(--amber)',
              }}
            >
              {bi(
                maskFreeTextIpsAndPorts(pendingAssocRisk.risk.message, privacyMasked),
                pendingAssocRisk.risk.riskLevel === 'high'
                  ? `Workspace "${pendingAssocRisk.risk.conflictWorkspaceName ?? 'another workspace'}" used the same exit IP${pendingAssocRisk.risk.conflictExitIp ? ` (${maskIpDisplay(pendingAssocRisk.risk.conflictExitIp, privacyMasked)})` : ''}${pendingAssocRisk.risk.conflictMinutesAgo != null ? ` ${pendingAssocRisk.risk.conflictMinutesAgo} min(s) ago` : ''}.`
                  : `Workspace "${pendingAssocRisk.risk.conflictWorkspaceName ?? 'another workspace'}" used the same /24 subnet${pendingAssocRisk.risk.conflictMinutesAgo != null ? ` ${pendingAssocRisk.risk.conflictMinutesAgo} min(s) ago` : ''}.`,
              )}
            </div>
            <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
              {bi(
                `准备启动：${pendingAssocRisk.ws.name}。为降低 Amazon / TikTok / Claude 多账号同 IP 关联风控，推荐一键改绑到未冲突的空闲固定 IP，或等待冷却后再登录。`,
                `Launching "${pendingAssocRisk.ws.name}". Switch to an idle dedicated IP to minimize multi-account correlation risk.`,
              )}
            </div>
            <div className="row-actions" style={{ justifyContent: 'flex-end', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setPendingAssocRisk(null)}
              >
                {bi('取消启动', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  const wsId = pendingAssocRisk.ws.id
                  setPendingAssocRisk(null)
                  void runAction(`launch:${wsId}`, () => launchWorkspace(wsId))
                }}
              >
                {bi('已知风险，继续启动', 'Launch Anyway')}
              </button>
              {pendingAssocRisk.risk.suggestedLineId && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => {
                    const { ws, risk } = pendingAssocRisk
                    const nextLineId = risk.suggestedLineId!
                    setPendingAssocRisk(null)
                    void runAction(`switchLaunch:${ws.id}`, async () => {
                      await upsertWorkspace({ ...ws, lineId: nextLineId })
                      return launchWorkspace(ws.id)
                    })
                  }}
                >
                  {bi(
                    `一键切至空闲专线「${pendingAssocRisk.risk.suggestedLineName}」并启动`,
                    `Switch to "${pendingAssocRisk.risk.suggestedLineName}" & Launch`,
                  )}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {updateModalOpen && hasNewRelease && latestRelease && (
        <UpdatePromptModal
          currentVersion={liveAppVersion}
          release={latestRelease}
          lang={lang}
          bi={bi}
          onSnooze={handleSnoozeUpdate}
          onSkipVersion={handleSkipUpdateVersion}
          onNotify={notify}
        />
      )}

      <ExtensionPairApprovalModal
        prompts={state.pendingPairings}
        busy={busy}
        bi={bi}
        onApprove={(requestId) =>
          void runAction(`pairApprove:${requestId}`, async () => {
            await approveExtensionPairing(requestId)
            return bi('已允许浏览器扩展配对，正在自动同步分流规则', 'Approved browser extension pairing')
          })
        }
        onReject={(requestId) =>
          void runAction(`pairReject:${requestId}`, async () => {
            await rejectExtensionPairing(requestId)
            return bi('已拒绝该配对请求', 'Rejected pairing request')
          })
        }
      />

      <CommandPalette
        open={paletteOpen}
        state={state}
        masked={privacyMasked}
        bi={bi}
        onClose={() => setPaletteOpen(false)}
        onNavigate={(t) => setTab(t as NavTab)}
        onGoRoutingTab={(sub) => {
          setRoutingSubTab(sub)
          setTab(sub === 'pac' ? 'browser-rules' : 'workspaces')
        }}
        onStartBrowserPairing={handleStartBrowserPairing}
        onCopyPairingCode={() =>
          copyTextWithToast(
            `${state.config.localApiPort || 18199}:${state.config.apiToken}`,
            bi('已复制浏览器扩展手动配对码（端口:令牌）', 'Copied extension pairing code'),
          )
        }
        onLaunchAntigravity={() => handleLaunchAiClient('antigravity')}
        onGoSettingsSection={(section) => {
          setSettingsFocusSection(section)
          setTab('settings')
        }}
        onFocusLine={(lineId) => {
          setFocusLineId(lineId)
          setTab('pool')
        }}
        onLaunchWorkspace={(wsId) => {
          void handleSafeLaunchWorkspace(wsId)
        }}
        onLaunchSandbox={(lineId) => {
          void runAction(`sandbox:${lineId}`, async () => {
            await launchEphemeralSandbox({ lineId })
            const lineName = state.config.lines.find((l) => l.id === lineId)?.name ?? lineId
            return bi(
              `已启动阅后即焚临时沙盒（${lineName}），关闭浏览器后自动彻底抹除目录`,
              `Launched burn-after-use sandbox (${lineName}); profile auto-wipes on close`,
            )
          })
        }}
        onRunScene={(sceneId) => {
          void runAction(`scene:${sceneId}`, async () => {
            const res = await runSceneRoutine(sceneId)
            if (res.failed > 0) {
              const firstErrZh = res.errors?.[0] ? `（${res.errors[0]}）` : ''
              const firstErrEn = res.errors?.[0] ? ` (${res.errors[0]})` : ''
              notify(
                'error',
                bi(
                  `场景「${res.sceneName}」已启动 ${res.launched} 个，${res.failed} 个失败${firstErrZh}`,
                  `Scene "${res.sceneName}" launched ${res.launched}, ${res.failed} failed${firstErrEn}`,
                ),
              )
              return
            }
            return bi(
              `场景「${res.sceneName}」已启动 ${res.launched} 个工作空间`,
              `Scene "${res.sceneName}" launched ${res.launched} workspace(s)`,
            )
          })
        }}
        onPanicPauseAll={() => {
          void runAction('panicAll', async () => {
            await panicPauseAllLines()
            return bi('已紧急物理暂停全部固定专线与 AI 租借沙盒', 'Emergency paused all lines & agent leases')
          })
        }}
      />

      {toast && <div className={`toast ${toast.kind}`}>{toast.text}</div>}
    </div>
  )
}
