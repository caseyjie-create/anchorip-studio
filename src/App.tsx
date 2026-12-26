import {
  Activity,
  AlertTriangle,
  Anchor,
  Compass,
  Eye,
  EyeOff,
  Layers,
  LayoutDashboard,
  Moon,
  Network,
  Rocket,
  Settings,
  ShieldCheck,
  Store,
  Sun,
} from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  addBypassDomain,
  allowDomainGuardHost,
  batchDeletePacRules,
  batchImportLines,
  batchSetLinesLock,
  batchUpsertPacRules,
  checkUpstreamHealth,
  checkWorkspaceAssociationRisk,
  clearConnectionRecords,
  clearGuardEvents,
  clearWorkspaceCache,
  confirmExitSwapAndResume,
  createWorkspaceShortcut,
  deleteAppRoute,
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
  launchWorkspace,
  openLocalRoutingPresetsFile,
  openWorkspaceProfileDir,
  probeAdhocProxy,
  probeAdhocSites,
  probeAllLines,
  probeLine,
  probeLineSites,
  promoteStandbyToLine,
  removeBypassDomain,
  replaceLineExit,
  saveLocalRoutingPresets,
  saveStudioSettings,
  setLineLockBaseline,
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
} from './api'
import { DashboardView } from './components/DashboardView'
import { LinesPoolView } from './components/LinesPoolView'
import { ProvidersView } from './components/ProvidersView'
import { SettingsView } from './components/SettingsView'
import { StarPromptPopover } from './components/StarPromptPopover'
import { TrafficMonitorView } from './components/TrafficMonitorView'
import { UpdatePromptModal } from './components/UpdatePromptModal'
import { WorkspacesView, type RoutingSubTab } from './components/WorkspacesView'
import {
  DESKTOP_APP_PRESETS,
  mergeAppRoutingPresets,
  mergeSiteRoutingPresets,
  SITE_ROUTING_PRESETS,
} from './data/routing-presets'
import { maskIpDisplay } from './data/geo-places'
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

type NavTab = 'dashboard' | 'monitor' | 'workspaces' | 'pool' | 'providers' | 'settings'

const FALLBACK_APP_VERSION = '1.2.0'
const UPDATE_SKIP_STORAGE_KEY = 'anchorip_skipped_release_ver'
const UPDATE_SNOOZE_STORAGE_KEY = 'anchorip_snoozed_release_until'

function isNewerSemver(remoteVer?: string | null, localVer = FALLBACK_APP_VERSION): boolean {
  if (!remoteVer) return false
  const clean = (v: string) =>
    v
      .trim()
      .replace(/^v/i, '')
      .split('-')[0]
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
  const [showGuide, setShowGuide] = useState(false)
  const [privacyMasked, setPrivacyMasked] = useState(false)
  const [state, setState] = useState<DashboardState | null>(null)
  const [catalog, setCatalog] = useState<ProviderCatalog | null>(() => getInitialPreviewCatalog())
  const [localPresets, setLocalPresets] = useState<LocalRoutingPresetsResponse | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [toast, setToast] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null)
  const [pendingAssocRisk, setPendingAssocRisk] = useState<{
    ws: WorkspaceConfig
    risk: AssociationRiskCheck
  } | null>(null)
  const [updateModalOpen, setUpdateModalOpen] = useState(false)
  const [autoPromptedVersion, setAutoPromptedVersion] = useState<string | null>(null)

  const notify = useCallback((kind: 'ok' | 'error', text: string) => {
    setToast({ kind, text })
    window.setTimeout(() => {
      setToast((prev) => (prev?.text === text ? null : prev))
    }, 4000)
  }, [])

  const reload = useCallback(async () => {
    try {
      const next = await getDashboardState()
      setState(next)
    } catch (err) {
      notify('error', String(err))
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
    void reload()
    void reloadCatalog(false)
    void reloadLocalPresets()
    let unlisten: (() => void) | undefined
    let unlistenPresets: (() => void) | undefined
    let unlistenStar: (() => void) | undefined
    void subscribeCatalogUpdates((next) => {
      setCatalog(next)
    }).then((fn) => {
      unlisten = fn
    })
    void subscribeLocalRoutingPresetsUpdates((next) => {
      setLocalPresets(next)
    }).then((fn) => {
      unlistenPresets = fn
    })
    void subscribeStarPromptReady((starStatus) => {
      setState((prev) => (prev ? { ...prev, starPrompt: starStatus } : prev))
    }).then((fn) => {
      unlistenStar = fn
    })
    const onVisible = () => {
      if (document.visibilityState === 'visible') {
        void reloadCatalog(false)
        void reloadLocalPresets()
      }
    }
    document.addEventListener('visibilitychange', onVisible)
    const timer = window.setInterval(() => {
      void reload()
    }, 3000)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
      unlisten?.()
      unlistenPresets?.()
      unlistenStar?.()
    }
  }, [reload, reloadCatalog, reloadLocalPresets])

  useEffect(() => {
    if (tab === 'providers') {
      void reloadCatalog(false)
    }
    if (tab === 'workspaces') {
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

  const runAction = async (key: string, fn: () => Promise<string | void>) => {
    setBusy(key)
    try {
      const msg = await fn()
      await reload()
      if (msg) notify('ok', msg)
    } catch (err) {
      notify('error', String(err))
    } finally {
      setBusy(null)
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
    setBusy('createAndProbe')
    try {
      const cfg = await upsertLine(line)
      const saved =
        (line.id ? cfg.lines.find((l) => l.id === line.id) : undefined) ??
        cfg.lines.find(
          (l) =>
            l.name === line.name &&
            l.exit.host === line.exit.host &&
            l.exit.port === line.exit.port,
        ) ??
        cfg.lines[cfg.lines.length - 1]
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
              report.lockMessage ??
                bi(
                  `已保存「${saved.name}」(${portLabelZh})，但检出多源/双建连出口跳变（疑似动态轮换代理），已触发防漏拦截！`,
                  `Saved "${saved.name}" (${portLabelEn}), but rotating exit IPs detected — blocked by Drift Lock!`,
                ),
            )
          } else if (report.ok) {
            notify(
              'ok',
              bi(
                `已添加「${saved.name}」(${portLabelZh}) · 实测出口 ${shownIp} (${report.grade} · ${report.score}分)`,
                `Added "${saved.name}" (${portLabelEn}) · Verified ${shownIp} (${report.grade})`,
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
      return null
    } catch (err) {
      notify('error', String(err))
      return null
    } finally {
      setBusy(null)
    }
  }

  const handleCreateWorkspaceReturning = async (
    ws: WorkspaceConfig,
  ): Promise<WorkspaceConfig | null> => {
    setBusy('saveWs')
    try {
      const cfg = await upsertWorkspace(ws)
      await reload()
      const saved = cfg.workspaces[cfg.workspaces.length - 1] ?? null
      notify('ok', bi(`工作空间「${ws.name}」已创建，点击即可打开隔离浏览器`, `Workspace "${ws.name}" created`))
      return saved
    } catch (err) {
      notify('error', String(err))
      return null
    } finally {
      setBusy(null)
    }
  }

  const handleSafeLaunchWorkspace = async (workspaceId: string) => {
    const ws = state?.config.workspaces.find((w) => w.id === workspaceId)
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

  const pageTitle: Record<NavTab, string> = {
    dashboard: bi('总览守护', 'Guard Overview'),
    monitor: bi('流量与监控', 'Traffic & Monitor'),
    pool: bi('固定 IP 池', 'Fixed IP Pool'),
    workspaces: bi('分流与场景', 'Routing & Scenarios'),
    providers: bi('服务商与账本', 'Providers & Ledger'),
    settings: bi('设置', 'Settings'),
  }

  const pageSubtitle: Record<NavTab, string> = {
    dashboard: bi('全球固定 IP 航线态势与日常快捷入口', 'Global route radar & daily quick-launch'),
    monitor: bi('实时逐条走流核验 · 耗流 Top 5 · 平台直通矩阵', 'Live trace · Top-5 hogs · Platform health'),
    pool: bi('固定端口池 · 实时纯净度检视与售后举证', 'Fixed port pool · Purity inspector & evidence'),
    workspaces: bi('常用网站 / IP 分流 · 独立隔离浏览器 · 桌面软件', 'Site/IP rules · Isolated browsers · Desktop apps'),
    providers: bi('合规静态住宅 IP 与指纹生态 · 全网实测口碑', 'Verified static residential IPs & antidetect ecosystem'),
    settings: bi('守护策略 · 代理链与告警 · 风控密钥与备份', 'Guard daemon · Upstream & alerts · Risk keys & backup'),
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
    await runAction('saveLocalPresets', async () => {
      const resp = await saveLocalRoutingPresets(presets)
      setLocalPresets(resp)
      return bi(
        `已保存本地实时规则并立即生效（共 ${resp.presets?.sitePresets?.length ?? 0} 条自定义网站覆盖）`,
        `Saved local presets (${resp.presets?.sitePresets?.length ?? 0} site overrides active)`,
      )
    })
  }

  const copyTextWithToast = (text: string, label: string) => {
    void navigator.clipboard.writeText(text).then(
      () => notify('ok', label),
      () => notify('error', bi('复制失败', 'Copy failed')),
    )
  }

  const handleBatchUpsertPac = async (domains: string[], lineId: string, note?: string) => {
    await runAction('pacBatch', async () => {
      const [count] = await batchUpsertPacRules({ domains, lineId, note })
      return bi(
        `已勾选「${note ?? '网站套件'}」(${count} 个关联域名)，日常浏览器插件将自动同步`,
        `Enabled "${note ?? 'site bundle'}" (${count} domain(s))`,
      )
    })
  }

  const handleBatchDeletePac = async (domains: string[], label?: string) => {
    await runAction('pacBatchDel', async () => {
      await batchDeletePacRules(domains)
      return bi(`已取消勾选「${label ?? '网站套件'}」`, `Disabled "${label ?? 'site bundle'}"`)
    })
  }

  const listeningCount = state.snapshots.filter((s) => s.listening).length
  const liveConnCount = state.snapshots.reduce((sum, s) => sum + s.activeConnections, 0)
  const routingCount =
    state.config.pacRules.length + state.config.workspaces.length + state.config.appRoutes.length

  return (
    <div className="app-shell">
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

        <div className="gh-nav-group-label">{bi('工作台', 'WORKBENCH')}</div>
        <nav className="nav-list">
          <button
            type="button"
            className={`nav-item ${tab === 'dashboard' ? 'active' : ''}`}
            onClick={() => setTab('dashboard')}
          >
            <LayoutDashboard size={15} />
            <span>{bi('总览守护', 'Dashboard')}</span>
            {pausedCount > 0 && <span className="nav-badge danger">{pausedCount}</span>}
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'monitor' ? 'active' : ''}`}
            onClick={() => setTab('monitor')}
          >
            <Activity size={15} />
            <span>{bi('流量与监控', 'Traffic & Monitor')}</span>
            {liveConnCount > 0 && <span className="nav-badge">{liveConnCount}</span>}
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'pool' ? 'active' : ''}`}
            onClick={() => setTab('pool')}
          >
            <Network size={15} />
            <span>{bi('固定 IP 池', 'Fixed IP Pool')}</span>
            <span className="nav-badge">{state.config.lines.length}</span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'workspaces' ? 'active' : ''}`}
            onClick={() => setTab('workspaces')}
          >
            <Layers size={15} />
            <span>{bi('分流与场景', 'Routing & Apps')}</span>
            <span className="nav-badge">{routingCount}</span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'providers' ? 'active' : ''}`}
            onClick={() => setTab('providers')}
          >
            <Store size={15} />
            <span>{bi('服务商与账本', 'Providers')}</span>
          </button>
          <button
            type="button"
            className={`nav-item ${tab === 'settings' ? 'active' : ''}`}
            onClick={() => setTab('settings')}
          >
            <Settings size={15} />
            <span>{bi('设置', 'Settings')}</span>
          </button>
        </nav>

        <div className="sidebar-foot">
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
            {state.upstreamHealth?.reachable ? (
              <span className="gh-label">
                <span className="dot dot-ok" />
                {bi('本机通道就绪', 'Gateway OK')} · {state.upstreamHealth.countryCode ?? '—'} ·{' '}
                <span className="mono">{state.upstreamHealth.latencyMs ?? 0}ms</span>
              </span>
            ) : state.config.lines.length > 0 &&
              state.config.lines.every((l) => l.chainMode === 'direct') ? (
              <span className="gh-label">
                <span className="dot dot-ok" />
                {bi('直连模式运行中', 'Direct Mode')}
              </span>
            ) : state.config.lines.length === 0 ? (
              <span className="gh-label">
                <span className="dot dot-blue" />
                {bi('待添加第一条固定 IP', 'Ready for First IP')}
              </span>
            ) : (
              <span className="gh-label gh-label-warn">
                <span className="dot dot-warn" />
                {bi('本机上网通道未开启', 'Local Proxy Offline')}
              </span>
            )}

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
                  setState((prev) => (prev ? { ...prev, starPrompt: nextStatus } : prev))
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
                        `本机上网通道正常 (${h.country ?? h.exitIp}, ${h.latencyMs}ms)`,
                        `Local gateway OK (${h.latencyMs}ms)`,
                      )
                    : h.error ?? bi('未检测到本机上网通道，海外用户可直接使用直连模式', 'No local proxy detected')
                })
              }
              onProbeLine={(lineId) =>
                void runAction(`probe:${lineId}`, async () => {
                  const r = await probeLine(lineId)
                  return r.ok
                    ? bi(`实测出口 ${r.exitIp} · ${r.grade} (${r.verdict})`, `Verified ${r.exitIp} · ${r.grade}`)
                    : r.error ?? bi('探测失败', 'Probe failed')
                })
              }
              onCreateAndProbeLine={handleCreateAndProbeLine}
              onCreateWorkspace={handleCreateWorkspaceReturning}
              onLaunchWorkspace={(id) => void handleSafeLaunchWorkspace(id)}
              onBatchUpsertPacRules={handleBatchUpsertPac}
              onBatchDeletePacRules={handleBatchDeletePac}
              onCopyText={copyTextWithToast}
              onConfirmSwap={(lineId) =>
                void runAction(`swap:${lineId}`, async () => {
                  const r = await confirmExitSwapAndResume(lineId)
                  return bi(`已确认新出口 ${r.exitIp} 并恢复放行`, `Confirmed new exit ${r.exitIp}`)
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
                setTab('workspaces')
              }}
              onGoRoutingIsolated={() => {
                setRoutingSubTab('isolated')
                setTab('workspaces')
              }}
              onGoLines={(lineId?: string) => {
                if (lineId) setFocusLineId(lineId)
                setTab('pool')
              }}
            />
          )}

          {tab === 'workspaces' && (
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
              onSubTabChange={setRoutingSubTab}
              onSaveWorkspace={async (ws: WorkspaceConfig) => {
                await runAction('saveWs', async () => {
                  const isEdit = Boolean(ws.id)
                  await upsertWorkspace(ws)
                  return isEdit
                    ? bi(`工作空间「${ws.name}」已更新`, `Workspace "${ws.name}" updated`)
                    : bi(`工作空间「${ws.name}」已添加`, `Workspace "${ws.name}" added`)
                })
              }}
              onDeleteWorkspace={async (id: string) => {
                await runAction('delWs', async () => {
                  await deleteWorkspace(id)
                  return bi('已删除工作空间', 'Workspace deleted')
                })
              }}
              onLaunch={(id) => void handleSafeLaunchWorkspace(id)}
              onExportWorkspaceBundle={async (wsId, passphrase, wsName) => {
                await runAction(`expWs:${wsId}`, async () => {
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
                })
              }}
              onImportWorkspaceBundle={async (bundleJson, passphrase, targetLineId) => {
                await runAction('impWs', async () => {
                  const [ws, count] = await importWorkspaceBundle(
                    bundleJson,
                    passphrase,
                    targetLineId,
                  )
                  return bi(
                    `已解密并导入隔离环境「${ws.name}」（恢复 ${count} 个会话/Cookie 文件）`,
                    `Imported workspace "${ws.name}" (${count} session/cookie files restored)`,
                  )
                })
              }}
              onExportRulePack={async (name, description) => {
                await runAction('expRulePack', async () => {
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
                })
              }}
              onImportRulePack={async (packJson, targetLineId) => {
                await runAction('impRulePack', async () => {
                  const [domCount, appCount] = await importRulePack(packJson, targetLineId)
                  return bi(
                    `已导入分流规则包：新增/更新 ${domCount} 条域名规则与 ${appCount} 条桌面应用规则`,
                    `Imported rule pack: ${domCount} domain rule(s), ${appCount} app rule(s)`,
                  )
                })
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
                await runAction('addBypass', async () => {
                  await addBypassDomain(domain)
                  return bi(`已将 ${domain} 加入省流排除列表（直连不走住宅 IP）`, `Added ${domain} to data-saver bypass`)
                })
              }}
              onRemoveBypassDomain={async (domain) => {
                await runAction('rmBypass', async () => {
                  await removeBypassDomain(domain)
                  return bi(`已从省流排除移除 ${domain}`, `Removed ${domain} from bypass list`)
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
                await runAction('pacAdd', async () => {
                  await upsertPacRule(domain, lineId, note)
                  return bi(`已将 ${domain} 加入固定 IP 分流规则`, `Added ${domain} to fixed-IP routing`)
                })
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
                await runAction('appRouteAdd', async () => {
                  await upsertAppRoute(route)
                  return bi(`已绑定 ${route.executableName} 并同步进程路由配置`, `Bound ${route.executableName}`)
                })
              }}
              onDeleteAppRoute={async (routeId: string) => {
                await runAction('appRouteDel', async () => {
                  await deleteAppRoute(routeId)
                  return bi('已移除应用进程路由', 'App route removed')
                })
              }}
              onCopyText={copyTextWithToast}
            />
          )}

          {tab === 'monitor' && (
            <TrafficMonitorView
              state={state}
              bi={bi}
              busy={busy}
              masked={privacyMasked}
              onClearConnections={() =>
                void runAction('clearConns', async () => {
                  await clearConnectionRecords()
                  return bi('已清空已结束的连接历史记录', 'Cleared closed connection records')
                })
              }
              onBatchUpsertPacRules={handleBatchUpsertPac}
              onAddBypassDomain={async (domain) => {
                await runAction('addBypass', async () => {
                  await addBypassDomain(domain)
                  return bi(`已将 ${domain} 加入大文件省流排除列表（直连不走住宅 IP）`, `Added ${domain} to data-saver bypass`)
                })
              }}
              onAllowDomainGuardHost={async (lineId, host) => {
                await runAction('allowGuardHost', async () => {
                  await allowDomainGuardHost(lineId, host)
                  return bi(`已热更新专线域名防火墙，放行 ${host}`, `Hot-allowed ${host} in per-line Domain Guard`)
                })
              }}
              onProbeCoreSites={(lineId) =>
                void runAction(`sites:${lineId}`, async () => {
                  const res = await probeLineSites({ lineId, suite: 'core', customUrls: null })
                  const okCount = res.filter((r) => r.status === 'reachable').length
                  return bi(
                    `核心 6 站直通健康率复测完成：${okCount}/${res.length} 可直通`,
                    `Core 6 reachability re-test finished: ${okCount}/${res.length} reachable`,
                  )
                })
              }
              onCheckUpstream={() =>
                void runAction('upstream', async () => {
                  const h = await checkUpstreamHealth()
                  return h.reachable
                    ? bi(
                        `本机上网通道正常 (${h.country ?? h.exitIp}, ${h.latencyMs}ms)`,
                        `Local gateway OK (${h.latencyMs}ms)`,
                      )
                    : h.error ?? bi('未检测到本机上网通道', 'No local proxy detected')
                })
              }
              onCopyText={copyTextWithToast}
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
              onUpsertLine={async (line: FixedLineConfig) => {
                setBusy('upsertLine')
                try {
                  const isEdit = Boolean(line.id)
                  await upsertLine(line)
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
                  setBusy(null)
                }
              }}
              onCreateAndProbeLine={handleCreateAndProbeLine}
              onReplaceLineExit={async (params) => {
                await runAction(`replace:${params.lineId}`, async () => {
                  const [, report] = await replaceLineExit(params)
                  return bi(
                    `保端口平滑换 IP 成功！新出口 ${report.exitIp} (${report.grade} · ${report.score}分)，所有绑定关系未受影响`,
                    `Swapped exit cleanly to ${report.exitIp} (${report.grade}), local port & bindings kept`,
                  )
                })
              }}
              onPromoteStandby={async (targetLineId, standbyLineId) => {
                await runAction(`promote:${targetLineId}`, async () => {
                  const [, report] = await promoteStandbyToLine(targetLineId, standbyLineId)
                  return bi(
                    `热备池顶替成功！新出口 ${report.exitIp} (${report.grade})，原本地端口与所有绑定零改动`,
                    `Promoted standby IP ${report.exitIp} (${report.grade}) while preserving local port & bindings`,
                  )
                })
              }}
              onBatchImport={async (
                raw: string,
                cm: ChainMode,
                opts?: { standby?: boolean; preverified?: PreverifiedBatchImportItem[] },
              ) => {
                setBusy('batch')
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
                  setBusy(null)
                }
              }}
              onDeleteLine={async (lineId: string) => {
                await runAction('delLine', async () => {
                  await deleteLine(lineId)
                  return bi('已移除专线并释放本地端口', 'Line removed')
                })
              }}
              onProbeLine={(lineId) =>
                void runAction(`probe:${lineId}`, async () => {
                  const r = await probeLine(lineId)
                  return r.ok
                    ? bi(`实测出口 ${r.exitIp} · ${r.grade} (${r.verdict})`, `Verified ${r.exitIp} · ${r.grade}`)
                    : r.error ?? bi('探测失败', 'Probe failed')
                })
              }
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
                  return bi(`已确认新出口 ${r.exitIp} 并解除熔断`, `Accepted ${r.exitIp}`)
                })
              }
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
                await runAction('settings', async () => {
                  await saveStudioSettings(patch)
                  const nextLang = patch.language ?? lang
                  return nextLang === 'en' ? 'Settings saved' : '设置已保存并立即生效'
                })
              }}
              onTestWebhook={(alertsCfg) =>
                void runAction('testWebhook', () => testAlertWebhook(alertsCfg))
              }
              onExportBackup={async (passphrase) => {
                await runAction('exportBackup', async () => {
                  const json = await exportBackupBundle(passphrase)
                  const blob = new Blob([json], { type: 'application/json' })
                  const url = URL.createObjectURL(blob)
                  const a = document.createElement('a')
                  a.href = url
                  a.download = `AnchorIP-Studio-Backup-${new Date().toISOString().slice(0, 10)}.anchorstudio.json`
                  a.click()
                  URL.revokeObjectURL(url)
                  return bi('已导出 AES-256-GCM 加密备份文件', 'Exported AES-256-GCM encrypted backup')
                })
              }}
              onImportBackup={async (bundleJson, passphrase) => {
                await runAction('importBackup', async () => {
                  await importBackupBundle(bundleJson, passphrase)
                  return bi('已解密恢复全部专线、工作空间与 PAC 规则', 'Decrypted and restored backup')
                })
              }}
              onConfigSynced={(nextCfg) => {
                setState((prev) => (prev ? { ...prev, config: nextCfg } : prev))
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
              {pendingAssocRisk.risk.message}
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

      {toast && <div className={`toast ${toast.kind}`}>{toast.text}</div>}
    </div>
  )
}
