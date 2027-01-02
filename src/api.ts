import { invoke as tauriInvoke, type InvokeArgs, type InvokeOptions } from '@tauri-apps/api/core'
import { canInitializeBaseline } from './utils/line-verification'
import { listen } from '@tauri-apps/api/event'
import { openUrl } from '@tauri-apps/plugin-opener'
import type {
  AgentLeaseRecord,
  AiLaunchStrategy,
  AlertSettings,
  AntidetectAuditReport,
  CustomAiClientConfig,
  InspectedExecutableInfo,
  RunningProcessCandidate,
  AntidetectProfileBinding,
  AntidetectPushResult,
  AntidetectStatus,
  AntidetectUpdateResult,
  AppRouteBinding,
  AppRouterStatus,
  AsnRadarReport,
  AssociationRiskCheck,
  BatchVerifySummary,
  BrowserKind,
  ChainMode,
  ConnectionRecord,
  CookieExportResult,
  CookieImportResult,
  DashboardState,
  DeepDoctorReport,
  DetectedStickyTemplate,
  DualStackCheckResult,
  FixedLineConfig,
  HealthTimelineSlot,
  L2TelemetryPayload,
  LanFirewallStatus,
  LineBenchmarkReport,
  LineDiagnosisReport,
  LineHealthSummary,
  LineRuntimeSnapshot,
  LocalRoutingPresetsResponse,
  McpControlSettings,
  McpInstallResult,
  PortfolioRoiSummary,
  ProbeReport,
  ProcessBypassAudit,
  ProtectionMode,
  ProviderCatalog,
  ProviderRadarItem,
  ProxyEndpoint,
  RemotePanelPairInfo,
  RemoteRoutingPresets,
  RouteVerifyResult,
  RunningAppRadarItem,
  SceneRoutine,
  SiteCheckResult,
  SmartRouteRule,
  SmartRouterSettings,
  SmartRouterSnapshot,
  SshJumpConfig,
  SshJumpTestResult,
  StarPromptStatus,
  StickyRollResult,
  StudioConfig,
  SyncActionResult,
  SyncDirSettings,
  TrafficLedgerSnapshot,
  UpstreamHealth,
  UpstreamSettings,
  VpsDeployLogEvent,
  VpsDeployRequest,
  VpsDeployResult,
  WorkspaceConfig,
  WorkspaceSnapshotMeta,
  WslBridgeSnippet,
} from './types'

export const CHROME_STORE_URL =
  'https://chromewebstore.google.com/detail/kdpogkpgcchbcicaajdnbofbdhndmjph'
export const EDGE_STORE_URL =
  'https://microsoftedge.microsoft.com/addons/detail/lhnegbihpbapcfdmopedepihpfmchapl'
export const FIREFOX_STORE_URL =
  'https://addons.mozilla.org/firefox/addon/anchorip-container-router/'

export const isTauri = () =>
  typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window

let pendingActions = 0

export function getPendingActionCount() {
  return pendingActions
}

async function invoke<T>(cmd: string, args?: InvokeArgs, options?: InvokeOptions): Promise<T> {
  pendingActions += 1
  try {
    return await tauriInvoke<T>(cmd, args, options)
  } finally {
    pendingActions -= 1
  }
}

export async function openExternal(url: string) {
  if (isTauri()) {
    await openUrl(url)
  } else {
    window.open(url, '_blank', 'noopener,noreferrer')
  }
}

// Only snapshots received from the delta endpoint carry a revision. UI overlays,
// preview data and one-shot reads cannot accidentally become a patch base.
const dashboardRevisions = new WeakMap<DashboardState, string>()

interface DashboardDelta {
  revision: string
  full: boolean
  changes: Partial<DashboardState>
}

export async function getDashboardState(previous?: DashboardState | null): Promise<DashboardState> {
  if (!isTauri()) return previewState
  if (previous === undefined) return invoke<DashboardState>('get_dashboard_state')
  const revision = previous && dashboardRevisions.get(previous)
  const delta = await tauriInvoke<DashboardDelta>('get_dashboard_delta', { revision: revision ?? null })
  if (!delta.full && (!previous || !revision)) return getDashboardState()
  const next = delta.full
    ? delta.changes as DashboardState
    : Object.keys(delta.changes).length === 0
      ? previous!
      : { ...previous!, ...delta.changes }
  dashboardRevisions.set(next, delta.revision)
  return next
}

export async function saveStudioSettings(patch: {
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
  bypassDomains?: string[]
  domainGuardEnabled?: boolean
  ruleSuggestionsEnabled?: boolean
  proxycheckApiKey?: string | null
  ipqsApiKey?: string | null
  upstream?: UpstreamSettings
  alerts?: AlertSettings
}): Promise<StudioConfig> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        ...patch,
        proxycheckApiKey:
          patch.proxycheckApiKey !== undefined
            ? patch.proxycheckApiKey?.trim() || null
            : previewState.config.proxycheckApiKey,
        ipqsApiKey:
          patch.ipqsApiKey !== undefined
            ? patch.ipqsApiKey?.trim() || null
            : previewState.config.ipqsApiKey,
        upstream: patch.upstream ?? previewState.config.upstream,
        alerts: patch.alerts ?? previewState.config.alerts,
      },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('save_studio_settings', patch)
}

export async function checkUpstreamHealth(): Promise<UpstreamHealth> {
  if (!isTauri()) return previewState.upstreamHealth!
  return invoke<UpstreamHealth>('check_upstream_health')
}

export async function upsertLine(line: FixedLineConfig, expected?: FixedLineConfig): Promise<StudioConfig> {
  if (!isTauri()) {
    const idx = previewState.config.lines.findIndex((l) => l.id === line.id)
    const current = previewState.config.lines[idx]
    if (expected) {
      const route = (l: FixedLineConfig) => JSON.stringify([
        l.id, l.localPort, l.enabled, l.standby, l.chainMode, l.exit, l.jump, l.sshJump,
      ])
      if (!current || route(current) !== route(expected)) throw new Error('Line changed. Reopen the editor.')
    }
    let localPort = line.standby ? 0 : line.localPort
    if (!line.standby && !localPort) {
      const used = new Set(
        previewState.config.lines
          .filter((l) => !l.standby && l.id !== line.id)
          .map((l) => l.localPort),
      )
      localPort = 18101
      while (used.has(localPort)) localPort += 1
    }
    const next: FixedLineConfig = {
      ...line,
      id: line.id || `line_${Date.now().toString(36)}`,
      manualPaused: current?.manualPaused ?? line.manualPaused,
      protectionMode: current?.protectionMode ?? line.protectionMode,
      lockedIp: current ? current.lockedIp : line.lockedIp,
      lockedCountryCode: current ? current.lockedCountryCode : line.lockedCountryCode,
      localPort,
    }
    const lines = [...previewState.config.lines]
    if (idx >= 0) lines[idx] = next
    else lines.push(next)
    previewState = { ...previewState, config: { ...previewState.config, lines } }
    return previewState.config
  }
  return invoke<StudioConfig>('upsert_line', { line, expected })
}

export async function replaceLineExit(params: {
  lineId: string
  rawProxy?: string | null
  exit?: ProxyEndpoint | null
  chainMode?: ChainMode | null
  jump?: ProxyEndpoint | null
  providerName?: string | null
  expiresAt?: string | null
  monthlyCostUsd?: number | null
}): Promise<[StudioConfig, ProbeReport]> {
  if (!isTauri()) {
    const line = previewState.config.lines.find((l) => l.id === params.lineId)
    const report = previewState.probes[params.lineId] ?? previewState.probes.demo_us
    if (line && params.expiresAt) line.expiresAt = params.expiresAt
    if (line && params.providerName) line.providerName = params.providerName
    if (line && params.monthlyCostUsd != null) line.monthlyCostUsd = params.monthlyCostUsd
    return [previewState.config, report]
  }
  return invoke<[StudioConfig, ProbeReport]>('replace_line_exit', params)
}

export async function clearWorkspaceCache(workspaceId: string): Promise<number> {
  if (!isTauri()) {
    const rt = previewState.workspaceRuntime[workspaceId]
    if (rt) rt.profileSizeBytes = Math.round(rt.profileSizeBytes * 0.25)
    return 14_200_000
  }
  return invoke<number>('clear_workspace_cache', { workspaceId })
}

export async function openWorkspaceProfileDir(workspaceId: string): Promise<string> {
  if (!isTauri()) return `%APPDATA%\\AnchorIPStudio\\browser-profiles\\${workspaceId}`
  return invoke<string>('open_workspace_profile_dir', { workspaceId })
}

export async function batchImportLines(
  rawText: string,
  chainMode: ChainMode,
  options?: {
    standby?: boolean
    preverified?: import('./types').PreverifiedBatchImportItem[]
  },
): Promise<[number, StudioConfig]> {
  if (!isTauri()) {
    const entries = rawText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith('#'))
    if (entries.length === 0) return [0, previewState.config]
    const standby = Boolean(options?.standby)
    const used = new Set(
      previewState.config.lines.filter((l) => !l.standby).map((l) => l.localPort),
    )
    let nextPort = 18101
    const addedLines: FixedLineConfig[] = []
    const nextProbes = { ...previewState.probes }
    entries.forEach((entry, idx) => {
      let port = 0
      if (!standby) {
        while (used.has(nextPort)) nextPort += 1
        port = nextPort
        used.add(port)
      }
      const id = `line_batch_${Date.now().toString(36)}_${idx}`
      const pv = options?.preverified?.find((p) => p.rawProxy.trim() === entry)
      const rep = pv?.report
      addedLines.push({
        id,
        name: `导入专线 #${previewState.config.lines.length + idx + 1}`,
        regionTag: rep?.countryCode || 'US',
        localPort: port,
        enabled: true,
        standby,
        chainMode,
        exit: { protocol: 'socks5', host: '203.0.113.50', port: 1080 },
        lanShare: false,
        protectionMode: canInitializeBaseline(rep) ? 'exactIpLock' : 'alertOnly',
        lockedIp: canInitializeBaseline(rep) ? rep?.exitIp ?? null : null,
        lockedCountryCode: canInitializeBaseline(rep) ? rep?.countryCode ?? null : null,
        note: '',
      })
      if (rep) {
        nextProbes[id] = { ...rep, lineId: id }
      }
    })
    previewState = {
      ...previewState,
      probes: nextProbes,
      config: { ...previewState.config, lines: [...previewState.config.lines, ...addedLines] },
    }
    return [addedLines.length, previewState.config]
  }
  return invoke<[number, StudioConfig]>('batch_import_lines', {
    rawText,
    chainMode,
    standby: options?.standby ?? null,
    preverified: options?.preverified ?? null,
  })
}

export async function deleteLine(lineId: string): Promise<StudioConfig> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        lines: previewState.config.lines.filter((l) => l.id !== lineId),
        pacRules: previewState.config.pacRules.filter((r) => r.lineId !== lineId),
        appRoutes: previewState.config.appRoutes.filter((r) => r.lineId !== lineId),
      },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('delete_line', { lineId })
}

export async function probeLine(lineId: string): Promise<ProbeReport> {
  if (!isTauri()) {
    const line = previewState.config.lines.find((l) => l.id === lineId)
    const report: ProbeReport = previewState.probes[lineId] ?? {
      ...previewState.probes.demo_us,
      lineId,
      exitIp: line?.exit.host || '203.0.113.18',
      secondaryIp: line?.exit.host || '203.0.113.18',
      probedAt: new Date().toISOString(),
    }
    previewState = {
      ...previewState,
      probes: { ...previewState.probes, [lineId]: report },
      config: {
        ...previewState.config,
        lines: previewState.config.lines.map((l) =>
          l.id === lineId && l.protectionMode === 'exactIpLock' && !l.lockedIp && canInitializeBaseline(report)
            ? { ...l, lockedIp: report.exitIp ?? null, lockedCountryCode: report.countryCode ?? null }
            : l,
        ),
      },
    }
    return report
  }
  return invoke<ProbeReport>('probe_line', { lineId })
}

export async function probeAllLines(): Promise<Record<string, ProbeReport>> {
  if (!isTauri()) return previewState.probes
  return invoke<Record<string, ProbeReport>>('probe_all_lines')
}

export async function probeLineSites(params: {
  lineId: string
  suite: string
  customUrls?: string[] | null
}): Promise<SiteCheckResult[]> {
  if (!isTauri()) {
    const fresh = previewSiteProbesForSuite(params.suite, params.customUrls ?? [])
    const isSingle = params.suite.trim().toLowerCase().startsWith('single:')
    const merged = isSingle
      ? (() => {
          const existing = [...(previewState.siteProbes[params.lineId] ?? [])]
          for (const item of fresh) {
            const idx = existing.findIndex((x) => x.id === item.id)
            if (idx >= 0) existing[idx] = item
            else existing.push(item)
          }
          return existing
        })()
      : fresh
    previewState = {
      ...previewState,
      siteProbes: { ...previewState.siteProbes, [params.lineId]: merged },
    }
    return merged
  }
  return invoke<SiteCheckResult[]>('probe_line_sites', params)
}

export async function probeAdhocSites(params: {
  rawProxy: string
  chainMode: ChainMode
  suite: string
  customUrls?: string[] | null
}): Promise<SiteCheckResult[]> {
  if (!isTauri()) return previewSiteProbesForSuite(params.suite, params.customUrls ?? [])
  return invoke<SiteCheckResult[]>('probe_adhoc_sites', params)
}

export async function batchSetLinesLock(
  protectionMode: ProtectionMode,
): Promise<[number, StudioConfig]> {
  if (!isTauri()) {
    const lines = previewState.config.lines.map((l) => {
      const report = previewState.probes[l.id]
      const baseline = canInitializeBaseline(report) ? report : null
      return {
        ...l,
        protectionMode,
        lockedIp: l.lockedIp ?? baseline?.exitIp ?? null,
        lockedCountryCode: l.lockedCountryCode ?? baseline?.countryCode ?? null,
      }
    })
    previewState = { ...previewState, config: { ...previewState.config, lines } }
    return [lines.length, previewState.config]
  }
  return invoke<[number, StudioConfig]>('batch_set_lines_lock', { protectionMode })
}

function normalizePreviewTarget(raw: string): string {
  const trimmed = raw.trim().replace(/^https?:\/\//i, '').trim()
  if (!trimmed) return ''
  if (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(trimmed)) return trimmed
  return trimmed.split('/')[0].split(':')[0].replace(/^\*\./, '').replace(/^\.+/, '').toLowerCase()
}

export async function batchUpsertPacRules(params: {
  domains: string[]
  lineId: string
  note?: string | null
  onlyMissing?: boolean
  presetId?: string | null
}): Promise<[number, StudioConfig]> {
  if (!isTauri()) {
    const next = [...previewState.config.pacRules]
    const directSet = new Set(previewState.config.smartRouter?.directDomains ?? [])
    const bypassSet = new Set(previewState.config.bypassDomains ?? [])
    const isCustomGroup = Boolean(params.presetId && params.presetId.startsWith('site-custom-'))
    let added = 0
    for (const raw of params.domains) {
      const clean = normalizePreviewTarget(raw)
      if (!clean) continue
      const idx = next.findIndex((r) => r.domain.toLowerCase() === clean)
      if (idx >= 0 && params.onlyMissing) continue
      added += 1
      if (idx >= 0) {
        const keepManualOwnership = isCustomGroup && next[idx].presetId == null
        next[idx] = {
          ...next[idx],
          lineId: params.lineId,
          enabled: true,
          note: params.note ?? next[idx].note,
          presetId: keepManualOwnership ? next[idx].presetId : (params.presetId ?? next[idx].presetId),
        }
      } else {
        next.push({
          id: `pac_${Date.now().toString(36)}_${added}`,
          domain: clean,
          lineId: params.lineId,
          enabled: true,
          note: params.note ?? '',
          presetId: params.presetId ?? undefined,
        })
      }
      directSet.delete(clean)
      bypassSet.delete(clean)
    }
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        pacRules: next,
        bypassDomains: Array.from(bypassSet),
        smartRouter: previewState.config.smartRouter
          ? { ...previewState.config.smartRouter, directDomains: Array.from(directSet) }
          : previewState.config.smartRouter,
      },
    }
    return [added, previewState.config]
  }
  return invoke<[number, StudioConfig]>('batch_upsert_pac_rules', params)
}

export async function setLineLockBaseline(params: {
  lineId: string
  protectionMode: ProtectionMode
  lockedIp: string | null
  lockedCountryCode: string | null
}): Promise<StudioConfig> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        lines: previewState.config.lines.map((l) =>
          l.id === params.lineId
            ? {
                ...l,
                protectionMode: params.protectionMode,
                lockedIp: params.lockedIp,
                lockedCountryCode: params.lockedCountryCode,
              }
            : l,
        ),
      },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('set_line_lock_baseline', params)
}

export async function confirmExitSwapAndResume(lineId: string): Promise<ProbeReport> {
  if (!isTauri()) return previewState.probes[lineId] ?? previewState.probes.demo_us
  return invoke<ProbeReport>('confirm_exit_swap_and_resume', { lineId })
}

export async function toggleLineLanShare(params: {
  lineId: string
  enabled: boolean
  regeneratePassword?: boolean
}): Promise<StudioConfig> {
  if (!isTauri()) {
    const lines = previewState.config.lines.map((l) => {
      if (l.id !== params.lineId) return l
      const pass =
        params.enabled && (params.regeneratePassword || !l.lanPassword)
          ? `AnCh${Math.random().toString(36).slice(2, 10)}`
          : l.lanPassword
      return {
        ...l,
        lanShare: params.enabled,
        lanUsername: params.enabled ? l.lanUsername || 'anchor' : l.lanUsername,
        lanPassword: pass,
      }
    })
    previewState = { ...previewState, config: { ...previewState.config, lines } }
    return previewState.config
  }
  return invoke<StudioConfig>('toggle_line_lan_share', params)
}

export async function toggleLinePause(
  lineId: string,
  paused: boolean,
): Promise<LineRuntimeSnapshot[]> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        lines: previewState.config.lines.map((l) =>
          l.id === lineId ? { ...l, manualPaused: paused } : l,
        ),
      },
      snapshots: previewState.snapshots.map((s) =>
        s.lineId === lineId
          ? {
              ...s,
              gateState: paused ? 'pausedManual' : 'active',
              pauseReason: paused ? '已手动暂停该专线转发' : null,
            }
          : s,
      ),
    }
    return previewState.snapshots
  }
  return invoke<LineRuntimeSnapshot[]>('toggle_line_pause', { lineId, paused })
}

export async function upsertWorkspace(ws: WorkspaceConfig): Promise<StudioConfig> {
  if (!isTauri()) {
    const next = { ...ws, id: ws.id || `ws_${Date.now().toString(36)}` }
    const workspaces = [...previewState.config.workspaces]
    const idx = workspaces.findIndex((w) => w.id === next.id)
    if (idx >= 0) workspaces[idx] = next
    else workspaces.push(next)
    previewState = { ...previewState, config: { ...previewState.config, workspaces } }
    return previewState.config
  }
  return invoke<StudioConfig>('upsert_workspace', { ws })
}

export async function deleteWorkspace(workspaceId: string): Promise<StudioConfig> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        workspaces: previewState.config.workspaces.filter((w) => w.id !== workspaceId),
      },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('delete_workspace', { workspaceId })
}

export async function launchWorkspace(workspaceId: string): Promise<string> {
  if (!isTauri()) return '预览模式：桌面端将自动核验固定出口并拉起独立工作空间'
  return invoke<string>('launch_workspace', { workspaceId })
}

export async function createWorkspaceShortcut(workspaceId: string): Promise<string> {
  if (!isTauri()) return '预览模式：已在桌面生成快捷方式'
  return invoke<string>('create_workspace_shortcut', { workspaceId })
}

const DISALLOWED_CATALOG_TERMS = ['机场', 'airport', 'wgetcloud', 'tag-internet', 'tagss.pro']

function hasDisallowedTerm(text?: string | null): boolean {
  if (!text) return false
  const low = text.toLowerCase()
  return DISALLOWED_CATALOG_TERMS.some((t) => low.includes(t))
}

function isSafeHttps(url?: string | null): boolean {
  if (!url) return false
  const clean = url.trim()
  return clean.startsWith('https://') && clean.length > 8 && !/\s/.test(clean)
}

function sanitizePreviewCatalog(raw: ProviderCatalog): ProviderCatalog | null {
  if (!raw || !Array.isArray(raw.categories)) return null
  const categories = raw.categories
    .filter((c) => !c.hidden && c.id && c.title && !hasDisallowedTerm(c.id) && !hasDisallowedTerm(c.title))
    .map((c) => ({
      ...c,
      providers: (c.providers ?? []).filter(
        (p) =>
          !p.hidden &&
          p.id &&
          p.name &&
          isSafeHttps(p.url) &&
          !hasDisallowedTerm(p.id) &&
          !hasDisallowedTerm(p.name) &&
          !hasDisallowedTerm(p.url),
      ),
    }))
    .filter((c) => c.providers.length > 0)
  if (categories.length === 0) return null
  const banners = (raw.banners ?? [])
    .filter(
      (b) =>
        !b.hidden &&
        b.id &&
        b.title &&
        !hasDisallowedTerm(b.id) &&
        !hasDisallowedTerm(b.title) &&
        !hasDisallowedTerm(b.description),
    )
    .map((b) => ({
      ...b,
      url: isSafeHttps(b.url) && !hasDisallowedTerm(b.url) ? b.url!.trim() : null,
    }))
  return { ...raw, categories, banners }
}

export function getInitialPreviewCatalog(): ProviderCatalog | null {
  return isTauri() ? null : previewCatalog
}

export async function getProviderCatalog(force = false): Promise<ProviderCatalog> {
  if (!isTauri()) {
    try {
      const res = await fetch('https://api.anchor-ip.cc/api/v1/resources.json', {
        cache: force ? 'reload' : 'no-cache',
        signal:
          typeof AbortSignal !== 'undefined' && 'timeout' in AbortSignal
            ? AbortSignal.timeout(5000)
            : undefined,
      })
      if (res.ok) {
        const cleaned = sanitizePreviewCatalog((await res.json()) as ProviderCatalog)
        if (cleaned) return cleaned
      }
    } catch {
      // Fallback to embedded preview catalog when running offline/isolated
    }
    return previewCatalog
  }
  return invoke<ProviderCatalog>('get_provider_catalog', { force })
}

export async function subscribeCatalogUpdates(
  onUpdate: (catalog: ProviderCatalog) => void,
): Promise<() => void> {
  if (!isTauri()) return () => {}
  return listen<ProviderCatalog>('catalog-updated', (event) => {
    if (event.payload) onUpdate(event.payload)
  })
}

export async function subscribeStarPromptReady(
  onReady: (status: StarPromptStatus) => void,
): Promise<() => void> {
  if (!isTauri()) return () => {}
  return listen<StarPromptStatus>('anchorip://star-prompt-ready', (event) => {
    if (event.payload) onReady(event.payload)
  })
}

let previewLocalPresets: RemoteRoutingPresets | null = null

export async function getLocalRoutingPresets(): Promise<LocalRoutingPresetsResponse> {
  if (!isTauri()) {
    return {
      path: '%APPDATA%\\AnchorIPStudio\\routing_presets.local.json',
      exists: Boolean(previewLocalPresets),
      presets: previewLocalPresets,
    }
  }
  return invoke<LocalRoutingPresetsResponse>('get_local_routing_presets')
}

export async function saveLocalRoutingPresets(
  presets: RemoteRoutingPresets,
): Promise<LocalRoutingPresetsResponse> {
  if (!isTauri()) {
    previewLocalPresets = presets
    return {
      path: '%APPDATA%\\AnchorIPStudio\\routing_presets.local.json',
      exists: true,
      presets,
    }
  }
  return invoke<LocalRoutingPresetsResponse>('save_local_routing_presets', { presets })
}

export async function openLocalRoutingPresetsFile(): Promise<string> {
  if (!isTauri()) {
    return '%APPDATA%\\AnchorIPStudio\\routing_presets.local.json'
  }
  return invoke<string>('open_local_routing_presets_file')
}

export async function subscribeLocalRoutingPresetsUpdates(
  onUpdate: (resp: LocalRoutingPresetsResponse) => void,
): Promise<() => void> {
  if (!isTauri()) return () => {}
  return listen<LocalRoutingPresetsResponse>('routing-presets-updated', (event) => {
    if (event.payload) onUpdate(event.payload)
  })
}

export async function previewTelemetryPayload(): Promise<L2TelemetryPayload> {
  if (!isTauri()) {
    const cfg = previewState.config
    return {
      schemaVersion: 2,
      deviceHash: '9f84c2a17e0d5b31a6c8e412',
      installCohortDate: '2026-12-25',
      appVersion: '1.3.5',
      buildChannel: 'official',
      os: 'windows',
      arch: 'x86_64',
      uiLang: cfg.language === 'en' ? 'en' : 'zh',
      uiTheme: cfg.theme,
      activeUsageHours: 2.1,
      totalDriftBlocks: 0,
      features: {
        lineCount: cfg.lines.length,
        enabledLineCount: cfg.lines.filter((l) => l.enabled).length,
        workspaceCount: cfg.workspaces.length,
        pacRuleCount: cfg.pacRules.filter((r) => r.enabled).length,
        appRouteCount: cfg.appRoutes.filter((r) => r.enabled).length,
        hopMix: {
          direct: cfg.lines.filter((l) => l.chainMode === 'direct').length,
          twoHop: cfg.lines.filter((l) => l.chainMode === 'upstreamChain').length,
          threeHop: cfg.lines.filter((l) => l.chainMode === 'jumpChain').length,
        },
        exactLockCount: cfg.lines.filter((l) => l.protectionMode === 'exactIpLock').length,
        regionLockCount: cfg.lines.filter((l) => l.protectionMode === 'regionLock').length,
        lanShareCount: cfg.lines.filter((l) => l.lanShare).length,
        guardEnabled: cfg.guardEnabled,
        launchAtLogin: cfg.launchAtLogin,
        webhookAlertsEnabled: cfg.alerts.enabled,
        smartRouterEnabled: Boolean(cfg.smartRouter?.enabled),
        extensionPaired: Boolean(previewState.extensionStatus?.everConnected || previewState.extensionStatus?.online),
        customAiClientCount: (cfg.customAiClients ?? []).length,
        directDomainCount: (cfg.smartRouter?.directDomains ?? []).length,
      },
      exitCountries: { JP: 1, US: 1 },
      providerMix: { cliproxy: 1, ipdeep: 1 },
      partnerClicks: previewPartnerClicks,
    }
  }
  return invoke<L2TelemetryPayload>('preview_telemetry_payload')
}

export async function dismissStarPrompt(clickedStar: boolean): Promise<StarPromptStatus> {
  if (!isTauri()) {
    const snoozedUntil = new Date(Date.now() + 10 * 86_400_000).toISOString()
    if (clickedStar) {
      previewPartnerClicks = {
        ...previewPartnerClicks,
        github_star: (previewPartnerClicks.github_star ?? 0) + 1,
      }
    }
    const next: StarPromptStatus = {
      ...(previewState.starPrompt ?? {
        shouldShow: false,
        enabled: true,
        repoUrl: 'https://github.com/caseyjie-create/anchorip-studio',
        activeUsageSecs: 7560,
        minActiveSecs: 7200,
        intervalDays: 10,
      }),
      shouldShow: false,
      snoozedUntil,
    }
    previewState = { ...previewState, starPrompt: next }
    return next
  }
  return invoke<StarPromptStatus>('dismiss_star_prompt', { clickedStar })
}

export async function recordPartnerClick(targetId: string): Promise<void> {
  if (!isTauri()) {
    const clean = targetId.trim().toLowerCase()
    if (clean) {
      previewPartnerClicks = {
        ...previewPartnerClicks,
        [clean]: (previewPartnerClicks[clean] ?? 0) + 1,
      }
    }
    return
  }
  return invoke<void>('record_partner_click', { targetId })
}

export async function downloadAndInstallUpdate(params: {
  version: string
  downloadUrl: string
  expectedSha256?: string | null
}): Promise<string> {
  if (!isTauri()) {
    window.open(params.downloadUrl, '_blank', 'noopener,noreferrer')
    return `预览模式：已打开 v${params.version} 安装包下载链接`
  }
  return invoke<string>('download_and_install_update', {
    version: params.version,
    downloadUrl: params.downloadUrl,
    expectedSha256: params.expectedSha256 ?? null,
  })
}

export async function detectAntidetectBrowsers(
  adspowerPort?: number,
  bitbrowserPort?: number,
): Promise<AntidetectStatus> {
  if (!isTauri()) {
    return {
      adspowerOnline: false,
      adspowerPort: adspowerPort || 50325,
      bitbrowserOnline: false,
      bitbrowserPort: bitbrowserPort || 54345,
    }
  }
  return invoke<AntidetectStatus>('detect_antidetect_browsers', { adspowerPort, bitbrowserPort })
}

export async function pushLinesToAntidetectBrowser(params: {
  vendor: 'adspower' | 'bitbrowser'
  lineIds: string[]
  apiPort?: number | null
  apiKey?: string | null
}): Promise<AntidetectPushResult> {
  if (!isTauri()) {
    const lines = previewState.config.lines.filter(
      (l) => params.lineIds.length === 0 || params.lineIds.includes(l.id),
    )
    return {
      vendor: params.vendor,
      createdCount: lines.length,
      failedCount: 0,
      details: lines.map(
        (l) =>
          `✓ ${l.name} → ${params.vendor === 'adspower' ? 'AdsPower' : '比特浏览器'} 环境 (127.0.0.1:${l.localPort})`,
      ),
    }
  }
  return invoke<AntidetectPushResult>('push_lines_to_antidetect_browser', params)
}

export async function exportPortPoolTemplate(
  format: string,
  lineIds?: string[],
): Promise<string> {
  if (!isTauri()) {
    const lines = previewState.config.lines.filter(
      (l) => !lineIds || lineIds.length === 0 || lineIds.includes(l.id),
    )
    const verifyPort = previewState.config.localApiPort || 18199
    if (format === 'adspower_csv') {
      return [
        'name,proxytype,proxy,remark,open_urls',
        ...lines.map((l) => {
          const cc = previewState.probes[l.id]?.countryCode ?? 'IP'
          return `${l.name},socks5,127.0.0.1:${l.localPort},AnchorIP :${l.localPort} (${cc}),http://127.0.0.1:${verifyPort}/verify?port=${l.localPort}`
        }),
      ].join('\n')
    }
    if (format === 'bitbrowser_csv') {
      return [
        '名称,代理类型,代理主机,代理端口,备注,启动主页',
        ...lines.map((l) => {
          const cc = previewState.probes[l.id]?.countryCode ?? 'IP'
          return `${l.name},socks5,127.0.0.1,${l.localPort},AnchorIP ${cc},http://127.0.0.1:${verifyPort}/verify?port=${l.localPort}`
        }),
      ].join('\n')
    }
    if (format === 'hubstudio') {
      return lines
        .map((l) => `socks5://127.0.0.1:${l.localPort}#${l.name}`)
        .join('\n')
    }
    if (format === 'mapping_table') {
      return [
        '# 本地端口\t专线名称\t连接地址(HTTP/SOCKS5)\t实测出口国家\t纯净度',
        ...lines.map((l) => {
          const p = previewState.probes[l.id]
          return `:${l.localPort}\t${l.name}\t127.0.0.1:${l.localPort}\t${p?.countryCode ?? '-'}\t${p?.grade ?? '-'}`
        }),
      ].join('\n')
    }
    return lines.map((l) => `127.0.0.1:${l.localPort}`).join('\n')
  }
  return invoke<string>('export_port_pool_template', { format, lineIds })
}

export async function reassignPoolPorts(startPort: number): Promise<StudioConfig> {
  if (!isTauri()) {
    let cur = startPort
    const lines = previewState.config.lines.map((l) => {
      if (l.standby) return { ...l, localPort: 0 }
      const nextPort = cur
      cur += 1
      return { ...l, localPort: nextPort }
    })
    const snapshots = previewState.snapshots.map((s) => {
      const found = lines.find((l) => l.id === s.lineId && !l.standby)
      return found ? { ...s, localPort: found.localPort } : s
    })
    previewState = {
      ...previewState,
      config: { ...previewState.config, lines },
      snapshots,
    }
    return previewState.config
  }
  return invoke<StudioConfig>('reassign_pool_ports', { startPort })
}

export async function diagnoseLineConnectivity(lineId: string): Promise<LineDiagnosisReport> {
  if (!isTauri()) {
    const line = previewState.config.lines.find((l) => l.id === lineId) ?? previewState.config.lines[0]
    const probe = line ? previewState.probes[line.id] : undefined
    const exitIp = probe?.exitIp ?? '203.0.113.18'
    return {
      lineId,
      rootCause: 'ok',
      summary: `当前专线「${line?.name ?? ''}」连接正常（实测出口 ${exitIp}），若偶发卡顿可点击体检刷新。`,
      suggestedChainMode: null,
      steps: [
        { title: '1. 检查本机前置上网通道', ok: true, detail: '本机前置上网通道在线 (:7897 · 64ms)。' },
        { title: '2. 实测当前连接方式握手与出口', ok: true, detail: `已成功打通，返回固定出口 ${exitIp}。` },
      ],
      stages: [
        {
          id: 'local_port',
          title: '第 1 跳 · 本机混合监听口',
          titleEn: 'Hop 1 · Local Mixed Listener',
          status: 'ok',
          latencyMs: 1,
          detail: `127.0.0.1:${line?.localPort ?? 18101} 监听正常，闸门放行中`,
          detailEn: `127.0.0.1:${line?.localPort ?? 18101} listening & gate active`,
        },
        {
          id: 'upstream_hop',
          title: '第 2 跳 · 本机前置上网通道',
          titleEn: 'Hop 2 · Local Upstream Gateway',
          status: line?.chainMode === 'direct' ? 'skipped' : 'ok',
          latencyMs: line?.chainMode === 'direct' ? null : 64,
          detail:
            line?.chainMode === 'direct'
              ? '当前为直连模式，无需经过本机前置代理'
              : '本机前置代理 127.0.0.1:7897 握手成功',
          detailEn:
            line?.chainMode === 'direct'
              ? 'Skipped in Direct mode'
              : 'Local upstream 127.0.0.1:7897 reachable',
        },
        {
          id: 'jump_vps',
          title: '第 3 跳 · 海外跳板 VPS',
          titleEn: 'Hop 3 · Overseas Jump VPS',
          status: line?.chainMode === 'jumpChain' ? 'ok' : 'skipped',
          latencyMs: line?.chainMode === 'jumpChain' ? 118 : null,
          detail:
            line?.chainMode === 'jumpChain'
              ? `跳板机 ${line.jump?.host ?? 'VPS'}:${line.jump?.port ?? 1080} 认证通过`
              : '当前为免跳板模式，直接转发至静态住宅出口',
          detailEn:
            line?.chainMode === 'jumpChain'
              ? 'Jump VPS SOCKS5 authenticated'
              : 'Skipped (no Jump VPS required)',
        },
        {
          id: 'exit_purity',
          title: '终点 · 静态住宅出口与防轮换',
          titleEn: 'Exit · Static Residential IP',
          status: 'ok',
          latencyMs: probe?.latencyMs ?? 172,
          detail: `实测出口 ${exitIp} (${probe?.countryCode ?? 'US'})，多源一致`,
          detailEn: `Verified exit ${exitIp} (${probe?.countryCode ?? 'US'})`,
        },
      ],
    }
  }
  return invoke<LineDiagnosisReport>('diagnose_line_connectivity', { lineId })
}

export async function pollGatewayConnectionsSince(
  sinceMs: number,
  lineId?: string | null,
): Promise<ConnectionRecord[]> {
  if (!isTauri()) {
    const scoped = lineId && lineId !== 'all' ? lineId : null
    return previewState.connections.filter(
      (c) =>
        (c.active || new Date(c.startedAt).getTime() >= sinceMs) &&
        (!scoped || c.lineId === scoped),
    )
  }
  return tauriInvoke<ConnectionRecord[]>('poll_gateway_connections_since', {
    sinceMs,
    lineId: lineId ?? null,
  })
}

export async function clearLineHealthHistory(
  lineId: string,
): Promise<Record<string, LineHealthSummary>> {
  if (!isTauri()) {
    const next = { ...previewState.healthSummaries }
    delete next[lineId]
    previewState = { ...previewState, healthSummaries: next }
    return next
  }
  return invoke<Record<string, LineHealthSummary>>('clear_line_health_history', { lineId })
}

export async function checkLineIpFamilies(lineId: string): Promise<DualStackCheckResult> {
  if (!isTauri()) {
    const line = previewState.config.lines.find((l) => l.id === lineId)
    const probe = previewState.probes[lineId]
    const v4 = probe?.exitIp ?? line?.lockedIp ?? '203.0.113.18'
    return {
      lineId,
      ipv4Ok: true,
      ipv4Exit: v4,
      ipv4LatencyMs: probe?.latencyMs ?? 168,
      ipv4MatchesLock: true,
      ipv6Reachable: false,
      ipv6Exit: null,
      ipv6LatencyMs: null,
      verdictLevel: 'ok',
      summary: `纯净单栈 IPv4 出口 (${v4})，代理侧未透出 IPv6，无双栈分流串号风险。`,
      summaryEn: `Clean single-stack IPv4 exit (${v4}); IPv6 disabled on proxy exit (no dual-stack leak).`,
      checkedAt: new Date().toISOString(),
    }
  }
  return invoke<DualStackCheckResult>('check_line_ip_families', { lineId })
}

export async function deployVpsJumpGost(request: VpsDeployRequest): Promise<VpsDeployResult> {
  if (!isTauri()) {
    const demoFp = 'SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8'
    if (!request.expectedHostFingerprint) {
      throw new Error(
        `SSH_HOST_KEY_VERIFY_REQUIRED|host=${request.host}:${request.sshPort}|alg=ssh-ed25519|fingerprint=${demoFp}|预览模式首次连接服务器指纹核验`,
      )
    }
    return {
      host: request.host,
      port: request.socksPort,
      username: 'aip_demo01',
      password: 'PreviewGeneratedPass24',
      protocol: 'socks5',
    }
  }
  return invoke<VpsDeployResult>('deploy_vps_jump_gost', { request })
}

export async function subscribeVpsDeployLogs(
  onEvent: (ev: VpsDeployLogEvent) => void,
): Promise<() => void> {
  if (!isTauri()) return () => {}
  return listen<VpsDeployLogEvent>('anchorip://vps-deploy-log', (event) => {
    if (event.payload) onEvent(event.payload)
  })
}

export async function verifyTargetRoute(
  target: string,
  lineId?: string | null,
): Promise<RouteVerifyResult> {
  if (!isTauri()) {
    const host = normalizePreviewTarget(target)
    const defaultHeavy = [
      'gvt1.com',
      'update.googleapis.com',
      'dl.google.com',
      'windowsupdate.com',
      'swcdn.apple.com',
    ]
    const bypassPool = [
      ...((previewState.config.bypassHeavyDomains ?? true) ? defaultHeavy : []),
      ...(previewState.config.bypassDomains ?? []),
    ]
    const bypassedBy =
      bypassPool.find((d) => host === d || host.endsWith(`.${d}`)) ?? null
    const underlyingMatched = previewState.config.pacRules.find(
      (r) => r.enabled && (host === r.domain || host.endsWith(`.${r.domain}`)),
    )
    const matched = bypassedBy ? undefined : underlyingMatched
    const line =
      previewState.config.lines.find((l) => l.id === (lineId || underlyingMatched?.lineId)) ??
      previewState.config.lines[0]
    const probe = line ? previewState.probes[line.id] : undefined
    const exitIp = probe?.exitIp ?? '203.0.113.18'
    const pacMatched = Boolean(matched)
    const verdict = bypassedBy
      ? underlyingMatched
        ? `⚠️ 直连覆盖提醒：「${host}」虽在分流名单中，但已被省流排除规则（${bypassedBy}）置顶覆盖为直连（不走固定 IP）！若需走固定出口，请前往「分流与场景」将其从省流排除移除。`
        : `ℹ️ 「${host}」当前命中大文件省流排除规则（${bypassedBy}），日常浏览器将直连访问而不消耗住宅 IP 流量。`
      : pacMatched
        ? `✅ 核验通过：日常浏览器 PAC 已绑定「${host}」，实测经由 :${line?.localPort} 走出固定 IP ${exitIp}（目标站 HTTP 200）！`
        : `⚠️ 专线实测正常（经 :${line?.localPort} 走出固定 IP ${exitIp}），但「${host}」尚未勾选进日常浏览器分流名单！建议点右侧一键绑定，或通过隔离浏览器访问。`
    return {
      targetHost: host || 'chatgpt.com',
      pacMatched,
      matchedRuleDomain: matched?.domain ?? null,
      bypassed: Boolean(bypassedBy),
      matchedBypassDomain: bypassedBy,
      lineId: line?.id ?? null,
      lineName: line?.name ?? null,
      localPort: line?.localPort ?? null,
      gateState: 'active',
      expectedExitIp: exitIp,
      observedExitIp: exitIp,
      matchesExpectedExit: true,
      witnessConsistent: true,
      probeAgeSecs: 14,
      recentGatewayHits60s: 3,
      recentProcesses: ['chrome.exe'],
      bypassLeakCount: 0,
      bypassSummary: '🛡️ 0 旁路实证（1 个受监控进程全部严格走 :18101）',
      targetReachable: true,
      targetHttpStatus: 200,
      latencyMs: probe?.latencyMs ?? 172,
      verdict,
    }
  }
  return invoke<RouteVerifyResult>('verify_target_route', { target, lineId })
}

export async function auditProcessBypasses(): Promise<ProcessBypassAudit[]> {
  if (!isTauri()) {
    return previewState.bypassAudits ?? []
  }
  return invoke<ProcessBypassAudit[]>('audit_process_bypasses')
}

export async function checkLanFirewallStatus(port: number): Promise<LanFirewallStatus> {
  if (!isTauri()) {
    return {
      platform: 'windows',
      ruleDetected: false,
      allowCommand: `New-NetFirewallRule -DisplayName "AnchorIP Studio LAN (:${port})" -Direction Inbound -LocalPort ${port} -Protocol TCP -Profile Private -Action Allow`,
    }
  }
  return invoke<LanFirewallStatus>('check_lan_firewall_status', { port })
}

let previewPartnerClicks: Record<string, number> = {}

const previewCatalog: ProviderCatalog = {
  version: '2026-12-25.3',
  updatedAt: '2026-12-25T13:30:00+08:00',
  ttlSecs: 300,
  disclosure: '部分链接为推广链接。价格为套餐示例，购买前请核对地区、续费价格和支付方式。',
  disclosureEn:
    'Some links are partner links. Verify region, renewal pricing, and payment methods before purchase.',
  starPrompt: {
    enabled: true,
    repoUrl: 'https://github.com/caseyjie-create/anchorip-studio',
    minActiveSecs: 7200,
    intervalDays: 10,
  },
  scenarios: [
    {
      id: 'ai-dev',
      label: 'Claude / ChatGPT / Cursor 防封号',
      labelEn: 'Claude / ChatGPT / Cursor Anti-Ban',
      regions: '首选美西（俄勒冈 / 洛杉矶）或新加坡原生双 ISP 静态住宅',
      regionsEn: 'US West (Oregon / Los Angeles) or Singapore native Dual-ISP static residential',
      protocolTip: '购买「SOCKS5 + 带账号密码」套餐 → 直接选「常规两跳」，免买跳板 VPS',
      protocolTipEn: 'Pick SOCKS5 with username/password -> use 2-Hop mode without buying a Jump VPS',
      pitfall: '避开万人共用的廉价机房广播 IP，入库前先在「固定 IP 池 → 新购 IP 验货」确认 A/A+ 级且 Claude 直通 200',
      pitfallEn: 'Avoid shared datacenter IPs; run the Pre-Test IP purity & Claude reachability check first',
      recommendedIds: ['ipdeep', 'cliproxy'],
    },
    {
      id: 'tiktok-shop',
      label: 'TikTok 美区 / 东南亚小店与直播',
      labelEn: 'TikTok Shop US / SEA & Live',
      regions: '按目标站点一一对应（美区选洛杉矶/达拉斯本土运营商，东南亚选新加坡/马来/泰国原生 ISP）',
      regionsEn: 'Match target market 1:1 (US local ISP for US Shop; SG/MY/TH native ISP for SEA)',
      protocolTip: '一店一独立静态 IP + 开启「精确 IP 防漂移锁定」，手机养号可在详情页开「手机局域网扫码共享」',
      protocolTipEn: '1 dedicated static IP per store + Exact IP Lock; use Mobile QR LAN Share for phones',
      pitfall: '多店铺严禁混用同一个 /24 C 段 IP（固定 IP 池会自动标黄预警同 C 段碰撞）',
      pitfallEn: 'Keep multiple stores on distinct /24 subnets (Pool auto-warns on /24 overlap)',
      recommendedIds: ['ipdeep', 'ipfoxy'],
    },
    {
      id: 'ecommerce-pay',
      label: 'Amazon 卖家 / Stripe / PayPal 收款',
      labelEn: 'Amazon Seller / Stripe / PayPal',
      regions: '必须与注册主体/账单州一致（如美国注册选对应州或邻近静态住宅，英国选伦敦原生 ISP）',
      regionsEn: 'Align strictly with account billing country/state (e.g. US state or London native ISP)',
      protocolTip: '强烈建议搭配本软件「独立隔离浏览器」锁定 WebRTC 与出口时区语言，全年固定同一 IP 不跳变',
      protocolTipEn: 'Launch via Isolated Workspace Browser with WebRTC lock & timezone alignment enabled',
      pitfall: '切勿频繁更换登录 IP；续费前在账本设置到期日，提前 7 天提醒续期保号',
      pitfallEn: 'Never rotate login IPs arbitrarily; set expiry date in Ledger for 7-day renewal alerts',
      recommendedIds: ['ipdeep', 'marsproxies'],
    },
    {
      id: 'matrix-antidetect',
      label: '10+ 账号矩阵（搭配指纹浏览器）',
      labelEn: '10+ Multi-Account Antidetect Matrix',
      regions: '按账号分组批量采购多条不同网段静态 ISP，批量导入自动分配 :18101 ~ :18150 连续本地端口',
      regionsEn: 'Batch-import static ISPs across distinct subnets into sequential :18101+ local ports',
      protocolTip: '用「固定 IP 池 → 指纹浏览器中心」一键把端口池推送到 AdsPower / 比特浏览器，防漂移断网由 AnchorIP 底层统一兜底',
      protocolTipEn: 'Push local port pool to AdsPower / BitBrowser in 1 click while AnchorIP enforces Fail-Closed drift lock',
      pitfall: '指纹浏览器只隔离硬件指纹，不防上游代理偷偷换 IP；把 AnchorIP 放在底层才能物理阻断 IP 漂移串号',
      pitfallEn: 'Antidetect browsers do not block silent proxy IP rotation — AnchorIP adds physical drift Kill-Switch underneath',
      recommendedIds: ['ipdeep', 'cliproxy', 'adspower'],
    },
  ],
  banners: [],
  categories: [
    {
      id: 'residential',
      title: '静态住宅 IP',
      titleEn: 'Static Residential IP',
      tabLabel: '静态住宅 IP',
      tabLabelEn: 'Static IP',
      subtitle: '作为工作空间与专线的固定出口。先选目标地区，再核对协议与续费周期。',
      subtitleEn: 'Dedicated residential exit IPs for workspaces and port pools.',
      badge: '合规首选',
      badgeEn: 'Primary',
      order: 10,
      visibleCount: 2,
      providers: [
        {
          id: 'ipdeep',
          name: 'IPDeep',
          order: 10,
          highlight: 'green',
          badge: '重点推荐',
          badgeEn: 'Top Pick',
          positionTag: '独享静态 ISP',
          positionTagEn: 'Dedicated Static ISP',
          price: '$3.20 / 月起',
          priceEn: 'From $3.20 / mo',
          summary:
            '多地区独享原生静态住宅 ISP，支持 HTTP 与 SOCKS5，适配免 VPS 两跳与端口池批量管理。',
          summaryEn:
            'Multi-region native static residential ISP with HTTP/SOCKS5, ready for 2-hop and port pools.',
          highlights: [
            '支持 HTTP 和 SOCKS5 协议，多月订阅享阶梯折扣',
            '中文后台，支持支付宝与微信支付按汇率结算',
          ],
          highlightsEn: [
            'HTTP & SOCKS5 supported with multi-month tiered discounts',
            'Alipay & WeChat Pay supported with clear region selection',
          ],
          tags: ['稳定', '国内友好'],
          tagsEn: ['Stable', 'Alipay/WeChat'],
          payments: ['支付宝', '微信支付'],
          paymentsEn: ['Alipay', 'WeChat Pay'],
          ctaText: '查看 IPDeep',
          ctaTextEn: 'Visit IPDeep',
          url: 'https://api.anchor-ip.cc/go/ipdeep',
          communityMetrics: {
            uptimePct: 99.6,
            avgLatencyMs: 168,
            aiPassPct: 98.4,
            sampleDays: 7,
          },
        },
        {
          id: 'cliproxy',
          name: 'Cliproxy',
          order: 20,
          highlight: 'green',
          badge: '推荐',
          badgeEn: 'Pick',
          positionTag: '长效静态 ISP',
          positionTagEn: 'Long-Term Static ISP',
          price: '$1.80 / IP 起',
          priceEn: 'From $1.80 / IP',
          summary: '按地区和运营商选购长期使用的静态 IP。',
          summaryEn: 'Select long-term static ISP proxies by region and carrier.',
          highlights: ['可选不同租期', '部分地区可细选运营商'],
          highlightsEn: ['Flexible lease terms', 'Carrier-level selection in key regions'],
          tags: ['便宜'],
          tagsEn: ['Budget'],
          payments: ['支付宝', '信用卡'],
          paymentsEn: ['Alipay', 'Credit Card'],
          ctaText: '查看 Cliproxy',
          ctaTextEn: 'Visit Cliproxy',
          url: 'https://api.anchor-ip.cc/go/cliproxy',
          communityMetrics: {
            uptimePct: 99.1,
            avgLatencyMs: 142,
            aiPassPct: 95.8,
            sampleDays: 7,
          },
        },
        {
          id: 'marsproxies',
          name: 'MarsProxies',
          order: 30,
          highlight: 'none',
          positionTag: '单 IP 起购',
          positionTagEn: 'Single-IP Starter',
          price: '$2.99 / 单 IP',
          priceEn: '$2.99 / IP',
          summary: '可先买一个地址测试，再按使用量增加数量。',
          summaryEn: 'Test with a single dedicated static IP first and scale on demand.',
          highlights: ['支持 HTTP 和 SOCKS5'],
          highlightsEn: ['HTTP & SOCKS5 supported'],
          tags: ['便宜', '国内友好'],
          tagsEn: ['Budget', 'Alipay'],
          payments: ['支付宝', 'PayPal', '信用卡'],
          paymentsEn: ['Alipay', 'PayPal', 'Credit Card'],
          ctaText: '查看 MarsProxies',
          ctaTextEn: 'Visit MarsProxies',
          url: 'https://api.anchor-ip.cc/go/marsproxies',
        },
        {
          id: 'iproyal',
          name: 'IPRoyal',
          order: 40,
          highlight: 'none',
          positionTag: '多种租期',
          positionTagEn: 'Multi-Duration Plans',
          price: '$15 / 5 IP · 30 天',
          priceEn: '$15 / 5 IPs · 30d',
          summary: '多个工作空间需要独立地址时，可按数量和期限选购。',
          summaryEn: 'Bundle multiple static ISP addresses across flexible lease periods.',
          highlights: ['不限流量，支持 SOCKS5'],
          highlightsEn: ['Unmetered bandwidth with SOCKS5'],
          tags: ['国内友好', '稳定'],
          tagsEn: ['Alipay/WeChat', 'Stable'],
          payments: ['支付宝', '微信支付', 'PayPal'],
          paymentsEn: ['Alipay', 'WeChat Pay', 'PayPal'],
          ctaText: '查看 IPRoyal',
          ctaTextEn: 'Visit IPRoyal',
          url: 'https://api.anchor-ip.cc/go/iproyal',
        },
        {
          id: 'ipfoxy',
          name: 'IPFoxy',
          order: 50,
          highlight: 'none',
          positionTag: '独享静态出口',
          positionTagEn: 'Dedicated Static Exit',
          price: '$7.99 / 月起',
          priceEn: 'From $7.99 / mo',
          summary: '可按目标国家选择独享住宅代理，支持 HTTP 和 SOCKS5。',
          summaryEn: 'Dedicated country-specific residential proxies with HTTP and SOCKS5.',
          highlights: ['支持 HTTP 和 SOCKS5'],
          highlightsEn: ['HTTP & SOCKS5 supported'],
          tags: ['国内友好'],
          tagsEn: ['Alipay/WeChat'],
          payments: ['支付宝', '微信支付', 'USDT'],
          paymentsEn: ['Alipay', 'WeChat Pay', 'USDT'],
          ctaText: '查看 IPFoxy',
          ctaTextEn: 'Visit IPFoxy',
          url: 'https://api.anchor-ip.cc/go/ipfoxy',
        },
      ],
    },
    {
      id: 'vps',
      title: '跳板 VPS',
      titleEn: 'Jump VPS',
      tabLabel: '跳板 VPS',
      tabLabelEn: 'Jump VPS',
      subtitle: '仅白名单三跳场景按需选购，账密型免 VPS 两跳可直接跳过。',
      subtitleEn: 'Only needed for IP-whitelist 3-hop mode; skip for username/password 2-hop.',
      order: 20,
      visibleCount: 2,
      providers: [
        {
          id: 'racknerd',
          name: 'RackNerd',
          order: 10,
          highlight: 'blue',
          badge: '推荐',
          badgeEn: 'Pick',
          positionTag: '年付 KVM',
          positionTagEn: 'Annual KVM VPS',
          price: '$21.99 / 年起',
          priceEn: 'From $21.99 / yr',
          summary: '年付入门套餐可作轻量跳板，购买前确认机房库存。',
          summaryEn: 'Entry-level annual KVM VPS suitable as a lightweight 3-hop jump host.',
          highlights: ['1 GB 内存，20 GB SSD'],
          highlightsEn: ['1 GB RAM, 20 GB SSD'],
          tags: ['便宜', '国内友好'],
          tagsEn: ['Budget', 'Alipay'],
          payments: ['支付宝', 'PayPal', 'USDT'],
          paymentsEn: ['Alipay', 'PayPal', 'USDT'],
          ctaText: '查看 RackNerd',
          ctaTextEn: 'Visit RackNerd',
          url: 'https://api.anchor-ip.cc/go/racknerd',
        },
        {
          id: 'bandwagonhost',
          name: '搬瓦工 BandwagonHost',
          nameEn: 'BandwagonHost',
          order: 20,
          highlight: 'blue',
          badge: '推荐',
          badgeEn: 'Pick',
          positionTag: '多机房 KVM',
          positionTagEn: 'Multi-DC KVM VPS',
          price: '$99.99 / 年 · 40 GB',
          priceEn: '$99.99 / yr · 40 GB',
          summary: '可用 KiwiVM 管理服务器，部分套餐支持迁移机房。',
          summaryEn: 'Managed via KiwiVM with datacenter migration on eligible plans.',
          highlights: ['含独立 IPv4'],
          highlightsEn: ['Dedicated IPv4 included'],
          tags: ['稳定'],
          tagsEn: ['Stable'],
          payments: ['PayPal', '信用卡'],
          paymentsEn: ['PayPal', 'Credit Card'],
          ctaText: '查看搬瓦工',
          ctaTextEn: 'Visit BandwagonHost',
          url: 'https://api.anchor-ip.cc/go/bandwagonhost',
        },
      ],
    },
    {
      id: 'fingerprint',
      title: '指纹浏览器',
      titleEn: 'Antidetect Browsers',
      tabLabel: '指纹浏览器',
      tabLabelEn: 'Browsers',
      subtitle: '多账号矩阵与跨境店铺环境隔离，原生适配 AnchorIP 端口池批量导入。',
      subtitleEn: 'Browser profile isolation with native AnchorIP local port-pool import.',
      order: 30,
      visibleCount: 2,
      providers: [
        {
          id: 'adspower',
          name: 'AdsPower',
          order: 10,
          highlight: 'blue',
          badge: '推荐',
          badgeEn: 'Pick',
          positionTag: '多账号指纹浏览器',
          positionTagEn: 'Multi-Account Antidetect',
          price: '含免费环境 / 按环境数计费',
          priceEn: 'Free tier + per-profile plans',
          summary: '支持批量导入本地端口池代理，为跨境店铺与社媒矩阵提供独立浏览器指纹环境。',
          summaryEn: 'Batch-imports AnchorIP local port pools for isolated multi-store browser profiles.',
          highlights: ['原生适配 AnchorIP 端口池格式', '支持 Windows / macOS'],
          highlightsEn: ['Native AnchorIP port-pool CSV/API support', 'Windows & macOS'],
          tags: ['稳定', '国内友好'],
          tagsEn: ['Stable', 'Alipay/WeChat'],
          payments: ['支付宝', '微信支付', 'PayPal'],
          paymentsEn: ['Alipay', 'WeChat Pay', 'PayPal'],
          ctaText: '查看 AdsPower',
          ctaTextEn: 'Visit AdsPower',
          url: 'https://api.anchor-ip.cc/go/adspower',
        },
      ],
    },
  ],
}

export async function clearGuardEvents(): Promise<void> {
  if (!isTauri()) {
    previewState = { ...previewState, events: [] }
    return
  }
  return invoke<void>('clear_guard_events')
}

export async function clearConnectionRecords(): Promise<void> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      connections: previewState.connections.filter((c) => c.active),
    }
    return
  }
  return invoke<void>('clear_connection_records')
}

export async function closeActiveConnection(connId: string): Promise<boolean> {
  if (!isTauri()) {
    let closed = false
    const nowIso = new Date().toISOString()
    previewState = {
      ...previewState,
      connections: previewState.connections.map((c) => {
        if (c.id === connId && c.active) {
          closed = true
          return { ...c, active: false, upBps: 0, downBps: 0, closedAt: nowIso }
        }
        return c
      }),
    }
    return closed
  }
  return invoke<boolean>('close_active_connection', { connId })
}

export async function closeAllActiveConnections(lineId?: string | null): Promise<number> {
  if (!isTauri()) {
    let count = 0
    const nowIso = new Date().toISOString()
    const scoped = lineId && lineId !== 'all' ? lineId : null
    previewState = {
      ...previewState,
      connections: previewState.connections.map((c) => {
        if (c.active && (!scoped || c.lineId === scoped)) {
          count += 1
          return { ...c, active: false, upBps: 0, downBps: 0, closedAt: nowIso }
        }
        return c
      }),
    }
    return count
  }
  return invoke<number>('close_all_active_connections', { lineId: lineId ?? null })
}

export async function resetTrafficLedger(
  scope: 'daily' | 'all',
): Promise<TrafficLedgerSnapshot> {
  if (!isTauri()) {
    const emptyPeriod = (key: string) => ({
      periodKey: key,
      bytesUp: 0,
      bytesDown: 0,
      totalBytes: 0,
      totalConnections: 0,
      blockedCount: 0,
      topDomains: [],
      topProcesses: [],
      byLine: [],
    })
    const prev = previewState.trafficLedger
    const next: TrafficLedgerSnapshot = {
      daily: emptyPeriod(prev?.daily.periodKey ?? '2026-12-26'),
      monthly:
        scope === 'all'
          ? emptyPeriod(prev?.monthly.periodKey ?? '2026-12')
          : (prev?.monthly ?? emptyPeriod('2026-12')),
      updatedAt: new Date().toISOString(),
    }
    previewState = { ...previewState, trafficLedger: next }
    return next
  }
  return invoke<TrafficLedgerSnapshot>('reset_traffic_ledger', { scope })
}

export async function checkWorkspaceAssociationRisk(
  workspaceId: string,
): Promise<AssociationRiskCheck> {
  if (!isTauri()) {
    const ws = previewState.config.workspaces.find((w) => w.id === workspaceId)
    if (ws && ws.kind === 'browser') {
      const peer = previewState.config.workspaces.find(
        (w) => w.id !== ws.id && w.kind === 'browser' && w.lineId === ws.lineId,
      )
      if (peer) {
        const exitIp = previewState.probes[ws.lineId]?.exitIp ?? '203.0.113.18'
        const idleLine = previewState.config.lines.find((l) => l.id !== ws.lineId)
        return {
          hasRisk: true,
          riskLevel: 'high',
          conflictWorkspaceName: peer.name,
          conflictMinutesAgo: 14,
          conflictExitIp: exitIp,
          message: `高危串号提醒：14 分钟前「${peer.name}」刚使用同一固定出口 ${exitIp}！为防平台关联封号，建议切换其他空闲专线或等待冷却。`,
          suggestedLineId: idleLine?.id ?? null,
          suggestedLineName: idleLine?.name ?? null,
        }
      }
    }
    return {
      hasRisk: false,
      riskLevel: 'none',
      conflictWorkspaceName: null,
      conflictMinutesAgo: null,
      conflictExitIp: null,
      message: '未检测到 24 小时内多账号同 IP / 同 C 段冲突，可放心启动。',
      suggestedLineId: null,
      suggestedLineName: null,
    }
  }
  return invoke<AssociationRiskCheck>('check_workspace_association_risk', { workspaceId })
}

export async function exportWorkspaceBundle(
  workspaceId: string,
  passphrase: string,
): Promise<string> {
  if (!isTauri()) {
    const ws = previewState.config.workspaces.find((w) => w.id === workspaceId)
    return JSON.stringify(
      {
        format: 'anchorip-workspace-bundle',
        version: 1,
        preview: true,
        workspaceName: ws?.name ?? workspaceId,
        note: `AES-256-GCM encrypted in desktop app (passphrase length ${passphrase.length})`,
      },
      null,
      2,
    )
  }
  return invoke<string>('export_workspace_bundle', { workspaceId, passphrase })
}

export async function importWorkspaceBundle(
  bundleJson: string,
  passphrase: string,
  targetLineId?: string | null,
): Promise<[WorkspaceConfig, number, StudioConfig]> {
  if (!isTauri()) {
    const lineId = targetLineId || previewState.config.lines[0]?.id || 'demo_us'
    const ws: WorkspaceConfig = {
      id: `ws_imp_${Date.now().toString(36)}`,
      name: `导入环境 (${passphrase ? '已解密' : '预览'})`,
      kind: 'browser',
      lineId,
      browser: 'chrome',
      startupUrls: ['https://anchor-ip.cc/check/'],
      preflightCheck: true,
      blockWebrtcLeak: true,
      alignTimezoneLang: true,
      createdAt: new Date().toISOString(),
    }
    previewState = {
      ...previewState,
      config: { ...previewState.config, workspaces: [...previewState.config.workspaces, ws] },
    }
    return [ws, 4, previewState.config]
  }
  return invoke<[WorkspaceConfig, number, StudioConfig]>('import_workspace_bundle', {
    bundleJson,
    passphrase,
    targetLineId: targetLineId ?? null,
  })
}

export async function exportRulePack(name: string, description: string): Promise<string> {
  if (!isTauri()) {
    const domains = Array.from(
      new Set(previewState.config.pacRules.filter((r) => r.enabled).map((r) => r.domain)),
    )
    const apps = previewState.config.appRoutes
      .filter((a) => a.enabled)
      .map((a) => ({
        appName: a.appName,
        executableName: a.executableName,
        includeChildren: a.includeChildren,
      }))
    return JSON.stringify(
      {
        format: 'anchorip-rule-pack',
        version: 1,
        name: name.trim() || 'AnchorIP Rule Pack',
        description: description.trim(),
        createdAt: new Date().toISOString(),
        domains,
        apps,
        bypassDomains: previewState.config.bypassDomains ?? [],
      },
      null,
      2,
    )
  }
  return invoke<string>('export_rule_pack', { name, description })
}

export async function importRulePack(
  packJson: string,
  targetLineId: string,
): Promise<[number, number, StudioConfig]> {
  if (!isTauri()) {
    const parsed = JSON.parse(packJson) as {
      name?: string
      domains?: string[]
      bypassDomains?: string[]
    }
    const domains = parsed.domains ?? []
    if (domains.length > 0) {
      await batchUpsertPacRules({
        domains,
        lineId: targetLineId,
        note: parsed.name || 'Imported Pack',
      })
    }
    const existingBypass = new Set(previewState.config.bypassDomains ?? [])
    for (const bd of parsed.bypassDomains ?? []) {
      const clean = normalizePreviewTarget(bd)
      if (clean) existingBypass.add(clean)
    }
    previewState = {
      ...previewState,
      config: { ...previewState.config, bypassDomains: Array.from(existingBypass) },
    }
    return [domains.length, 0, previewState.config]
  }
  return invoke<[number, number, StudioConfig]>('import_rule_pack', { packJson, targetLineId })
}

export async function addBypassDomain(domain: string): Promise<StudioConfig> {
  if (!isTauri()) {
    const clean = normalizePreviewTarget(domain)
    if (!clean) throw new Error('请输入有效域名')
    const list = previewState.config.bypassDomains ?? []
    if (!list.includes(clean)) {
      previewState = {
        ...previewState,
        config: { ...previewState.config, bypassDomains: [...list, clean] },
      }
    }
    return previewState.config
  }
  return invoke<StudioConfig>('add_bypass_domain', { domain })
}

export async function removeBypassDomain(domain: string): Promise<StudioConfig> {
  if (!isTauri()) {
    const clean = normalizePreviewTarget(domain)
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        bypassDomains: (previewState.config.bypassDomains ?? []).filter((d) => d !== clean),
      },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('remove_bypass_domain', { domain })
}

export async function upsertPacRule(
  domain: string,
  lineId: string,
  note?: string,
): Promise<StudioConfig> {
  if (!isTauri()) {
    const clean = normalizePreviewTarget(domain)
    if (!clean) throw new Error('请输入有效域名、单个 IP 或 IPv4 网段')
    const next = [...previewState.config.pacRules]
    const idx = next.findIndex((r) => r.domain.toLowerCase() === clean)
    if (idx >= 0) next[idx] = { ...next[idx], lineId, enabled: true, note: note ?? next[idx].note }
    else next.push({ id: `pac_${Date.now().toString(36)}`, domain: clean, lineId, enabled: true, note: note ?? '' })
    previewState = { ...previewState, config: { ...previewState.config, pacRules: next } }
    return previewState.config
  }
  return invoke<StudioConfig>('upsert_pac_rule', { domain, lineId, note: note ?? null })
}

export async function batchDeletePacRules(
  domains: string[],
  sourcePresetId?: string | null,
): Promise<[number, StudioConfig]> {
  if (!isTauri()) {
    const targets = new Set(domains.map((d) => d.trim().toLowerCase()))
    const isCustomGroup = Boolean(sourcePresetId && sourcePresetId.startsWith('site-custom-'))
    const before = previewState.config.pacRules.length
    const next = previewState.config.pacRules.filter((r) => {
      if (!targets.has(r.domain.trim().toLowerCase())) return true
      if (isCustomGroup) return r.presetId !== sourcePresetId
      return false
    })
    previewState = { ...previewState, config: { ...previewState.config, pacRules: next } }
    return [before - next.length, previewState.config]
  }
  return invoke<[number, StudioConfig]>('batch_delete_pac_rules', {
    domains,
    sourcePresetId: sourcePresetId ?? null,
  })
}

export async function deletePacRule(ruleId: string): Promise<StudioConfig> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        pacRules: previewState.config.pacRules.filter((r) => r.id !== ruleId),
      },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('delete_pac_rule', { ruleId })
}

export async function getPacScript(): Promise<string> {
  if (!isTauri()) {
    const rules = previewState.config.pacRules
      .map((r) => {
        const line = previewState.config.lines.find((l) => l.id === r.lineId)
        return line
          ? `  if (host === '${r.domain}' || dnsDomainIs(host, '.${r.domain}')) return 'PROXY 127.0.0.1:${line.localPort}';`
          : ''
      })
      .filter(Boolean)
      .join('\n')
    return `function FindProxyForURL(url, host) {\n${rules}\n  return 'DIRECT';\n}\n`
  }
  return invoke<string>('get_pac_script')
}

export async function writeProjectEnv(
  projectDir: string,
  lineId: string,
): Promise<string> {
  if (!isTauri()) return `${projectDir}\\.anchor-ip.yaml`
  return invoke<string>('write_project_env', { projectDir, lineId })
}

export async function probeAdhocProxy(
  rawProxy: string,
  chainMode: ChainMode,
): Promise<ProbeReport> {
  if (!isTauri()) return previewState.probes.demo_us
  return invoke<ProbeReport>('probe_adhoc_proxy', { rawProxy, chainMode })
}

export async function testAlertWebhook(alertsCfg: AlertSettings): Promise<string> {
  if (!isTauri()) return '预览模式：测试通知已发送（飞书/钉钉/企业微信 Webhook）'
  return invoke<string>('test_alert_webhook', { alertsCfg })
}

export async function exportBackupBundle(passphrase: string): Promise<string> {
  if (!isTauri()) {
    return JSON.stringify({ format: 'anchorip-studio-backup', version: 1, preview: true, note: passphrase.length }, null, 2)
  }
  return invoke<string>('export_backup_bundle', { passphrase })
}

export async function importBackupBundle(bundleJson: string, passphrase: string): Promise<StudioConfig> {
  if (!isTauri()) return previewState.config
  return invoke<StudioConfig>('import_backup_bundle', { bundleJson, passphrase })
}

export async function generateDiagnosticReport(): Promise<string> {
  if (!isTauri()) {
    return JSON.stringify(
      {
        app: 'AnchorIP Studio',
        version: '1.3.4',
        privacyNote: 'Redacted: zero passwords, tokens, webhook URLs, or full IPs included.',
        lines: previewState.config.lines.length,
        workspaces: previewState.config.workspaces.length,
      },
      null,
      2,
    )
  }
  return invoke<string>('generate_diagnostic_report')
}

export async function upsertAppRoute(
  route: AppRouteBinding,
): Promise<[StudioConfig, AppRouterStatus]> {
  if (!isTauri()) {
    const next = { ...route, id: route.id || `app_${Date.now().toString(36)}` }
    const routes = [...previewState.config.appRoutes]
    const idx = routes.findIndex((r) => r.id === next.id)
    if (idx >= 0) routes[idx] = next
    else routes.push(next)
    previewState = {
      ...previewState,
      config: { ...previewState.config, appRoutes: routes },
      appRouterStatus: {
        addonInstalled: false,
        addonDir: '%APPDATA%\\AnchorIPStudio\\addons\\proxifyre',
        configPath: '%APPDATA%\\AnchorIPStudio\\addons\\proxifyre\\app-config.json',
        activeRules: routes.filter((r) => r.enabled).length,
      },
    }
    return [previewState.config, previewState.appRouterStatus!]
  }
  return invoke<[StudioConfig, AppRouterStatus]>('upsert_app_route', { route })
}

export async function deleteAppRoute(
  routeId: string,
): Promise<[StudioConfig, AppRouterStatus]> {
  if (!isTauri()) {
    const routes = previewState.config.appRoutes.filter((r) => r.id !== routeId)
    previewState = {
      ...previewState,
      config: { ...previewState.config, appRoutes: routes },
    }
    return [previewState.config, previewState.appRouterStatus!]
  }
  return invoke<[StudioConfig, AppRouterStatus]>('delete_app_route', { routeId })
}

function previewSiteProbesForSuite(suite: string, customUrls: string[]): SiteCheckResult[] {
  const now = new Date().toISOString()
  const sets: Record<string, SiteCheckResult[]> = {
    ai: [
      { id: 'claude', name: 'Claude', url: 'https://claude.ai/', category: 'ai', status: 'reachable', httpStatus: 200, latencyMs: 182, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'anthropic-api', name: 'Anthropic API', url: 'https://api.anthropic.com/', category: 'ai', status: 'reachable', httpStatus: 404, latencyMs: 146, detail: 'HTTP 404 · API 网关直通', checkedAt: now },
      { id: 'chatgpt', name: 'ChatGPT', url: 'https://chatgpt.com/', category: 'ai', status: 'reachable', httpStatus: 200, latencyMs: 204, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'openai-api', name: 'OpenAI API', url: 'https://api.openai.com/', category: 'ai', status: 'reachable', httpStatus: 401, latencyMs: 162, detail: 'HTTP 401 · API 网关直通', checkedAt: now },
      { id: 'gemini', name: 'Gemini', url: 'https://gemini.google.com/', category: 'ai', status: 'reachable', httpStatus: 200, latencyMs: 158, detail: 'HTTP 200 · 可直通', checkedAt: now },
    ],
    social: [
      { id: 'x-twitter', name: 'X (Twitter)', url: 'https://x.com/', category: 'social', status: 'reachable', httpStatus: 200, latencyMs: 188, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'tiktok', name: 'TikTok', url: 'https://www.tiktok.com/', category: 'social', status: 'reachable', httpStatus: 200, latencyMs: 214, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'instagram', name: 'Instagram', url: 'https://www.instagram.com/', category: 'social', status: 'reachable', httpStatus: 200, latencyMs: 196, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'reddit', name: 'Reddit', url: 'https://www.reddit.com/', category: 'social', status: 'reachable', httpStatus: 200, latencyMs: 209, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'discord', name: 'Discord', url: 'https://discord.com/', category: 'social', status: 'reachable', httpStatus: 200, latencyMs: 173, detail: 'HTTP 200 · 可直通', checkedAt: now },
    ],
    ecommerce: [
      { id: 'amazon', name: 'Amazon Seller', url: 'https://sellercentral.amazon.com/', category: 'ecommerce', status: 'reachable', httpStatus: 200, latencyMs: 245, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'tiktok-shop', name: 'TikTok Shop', url: 'https://seller-us.tiktok.com/', category: 'ecommerce', status: 'reachable', httpStatus: 200, latencyMs: 230, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'shopify', name: 'Shopify', url: 'https://www.shopify.com/', category: 'ecommerce', status: 'reachable', httpStatus: 200, latencyMs: 194, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'ebay', name: 'eBay', url: 'https://www.ebay.com/', category: 'ecommerce', status: 'reachable', httpStatus: 200, latencyMs: 268, detail: 'HTTP 200 · 可直通', checkedAt: now },
    ],
    finance: [
      { id: 'stripe', name: 'Stripe', url: 'https://stripe.com/', category: 'finance', status: 'reachable', httpStatus: 200, latencyMs: 171, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'paypal', name: 'PayPal', url: 'https://www.paypal.com/', category: 'finance', status: 'reachable', httpStatus: 200, latencyMs: 218, detail: 'HTTP 200 · 可直通', checkedAt: now },
      { id: 'wise', name: 'Wise', url: 'https://wise.com/', category: 'finance', status: 'reachable', httpStatus: 200, latencyMs: 205, detail: 'HTTP 200 · 可直通', checkedAt: now },
    ],
    streaming: [
      { id: 'netflix', name: 'Netflix', url: 'https://www.netflix.com/title/81280792', category: 'streaming', status: 'reachable', httpStatus: 200, latencyMs: 226, detail: 'HTTP 200 · 全量非自制剧解锁 (US)', region: 'US', unlockTier: 'full', checkedAt: now },
      { id: 'youtube-premium', name: 'YouTube Premium', url: 'https://www.youtube.com/premium', category: 'streaming', status: 'reachable', httpStatus: 200, latencyMs: 164, detail: 'HTTP 200 · 可开通区域 (US)', region: 'US', unlockTier: 'full', checkedAt: now },
      { id: 'disney-plus', name: 'Disney+', url: 'https://www.disneyplus.com/', category: 'streaming', status: 'reachable', httpStatus: 200, latencyMs: 241, detail: 'HTTP 200 · 可直通 (US)', region: 'US', unlockTier: 'full', checkedAt: now },
      { id: 'spotify', name: 'Spotify', url: 'https://www.spotify.com/', category: 'streaming', status: 'reachable', httpStatus: 200, latencyMs: 179, detail: 'HTTP 200 · 可直通 (US)', region: 'US', unlockTier: 'full', checkedAt: now },
      { id: 'openai-region', name: 'OpenAI Edge Region', url: 'https://chatgpt.com/cdn-cgi/trace', category: 'streaming', status: 'reachable', httpStatus: 200, latencyMs: 148, detail: 'HTTP 200 · 边缘识别地区 US', region: 'US', unlockTier: 'full', checkedAt: now },
    ],
  }
  const allBuiltin = [
    ...sets.ai,
    ...sets.social,
    ...sets.streaming,
    ...sets.ecommerce,
    ...sets.finance,
  ]
  const lowSuite = suite.trim().toLowerCase()
  const base = lowSuite.startsWith('single:')
    ? allBuiltin.filter((x) => x.id === lowSuite.slice('single:'.length).trim())
    : lowSuite === 'all_deep'
      ? allBuiltin
      : (sets[lowSuite] ?? [
          sets.ai[0],
          sets.ai[2],
          sets.ai[4],
          sets.ecommerce[0],
          sets.ecommerce[1],
          sets.finance[0],
        ])
  const extras: SiteCheckResult[] = customUrls
    .map((u) => u.trim())
    .filter(Boolean)
    .map((u) => {
      const host = u.replace(/^https?:\/\//i, '').split('/')[0]
      return {
        id: `custom_${host}`,
        name: host,
        url: /^https?:\/\//i.test(u) ? u : `https://${u}`,
        category: 'custom',
        status: 'reachable',
        httpStatus: 200,
        latencyMs: 195,
        detail: 'HTTP 200 · 可直通',
        checkedAt: now,
      }
    })
  return [...base, ...extras]
}

function buildPreviewSlots(baseLatency: number, driftedIdx?: number): HealthTimelineSlot[] {
  const now = Date.now()
  return Array.from({ length: 36 }, (_, idx) => ({
    ts: new Date(now - (35 - idx) * 300_000).toISOString(),
    status: idx === driftedIdx ? 'drifted' : 'ok',
    latencyMs: baseLatency + ((idx * 7) % 19),
  }))
}

  const previewParams =
    typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null

const isPreviewEn = previewParams?.get('lang') === 'en'

let previewState: DashboardState = {
  config: {
    version: 1,
    language: isPreviewEn ? 'en' : 'zh',
    theme: previewParams?.get('theme') === 'dark' ? 'dark' : 'light',
    guardEnabled: true,
    guardIntervalSecs: 300,
    minimizeToTray: true,
    launchAtLogin: false,
    startMinimized: false,
    reprobeOnWake: true,
    telemetryEnabled: true,
    bypassHeavyDomains: true,
    bypassDomains: ['cdn.steamstatic.com'],
    domainGuardEnabled: false,
    ruleSuggestionsEnabled: true,
    syncDir: {
      enabled: false,
      folderPath: '',
      passphrase: null,
      autoPush: false,
      autoPullOnStartup: false,
      lastSyncedHash: null,
      lastSyncedAt: null,
    },
    proxycheckApiKey: null,
    ipqsApiKey: null,
    upstream: {
      autoDetect: true,
      primary: { protocol: 'http', host: '127.0.0.1', port: 7897 },
      backup: null,
      alertOnRegionChange: true,
      expectedCountryCode: 'JP',
    },
    alerts: {
      enabled: false,
      channel: 'feishu',
      webhookUrl: '',
      telegramChatId: '',
      useUpstreamFallback: true,
      onLockPause: true,
      onUpstreamDown: true,
      onUpstreamDrift: true,
      onExpirySoon: true,
      quietHoursEnabled: false,
      quietStartHour: 23,
      quietEndHour: 8,
      quietAllowLockPause: true,
      dailyDigestEnabled: false,
      dailyDigestHour: 9,
    },
    lines: [
      {
        id: 'demo_us',
        name: isPreviewEn ? 'US Los Angeles ISP 01' : '美国洛杉矶住宅 01',
        regionTag: 'US',
        localPort: 18101,
        enabled: true,
        chainMode: 'upstreamChain',
        exit: { protocol: 'socks5', host: '203.0.113.18', port: 12321, username: 'demo', password: '***' },
        lanShare: false,
        lanUsername: null,
        lanPassword: null,
        protectionMode: 'exactIpLock',
        lockedIp: '203.0.113.18',
        lockedCountryCode: 'US',
        providerName: 'IPDeep',
        expiresAt: '2027-01-15',
        monthlyCostUsd: 3.5,
        dailyTrafficLimitMb: 2048,
        pauseOnTrafficLimit: true,
        note: 'Claude Code & US Chrome',
      },
      {
        id: 'demo_jp',
        name: isPreviewEn ? 'JP Tokyo ISP 02' : '日本东京住宅 02',
        regionTag: 'JP',
        localPort: 18102,
        enabled: true,
        chainMode: 'upstreamChain',
        exit: { protocol: 'socks5', host: '198.51.100.42', port: 12322, username: 'demo', password: '***' },
        lanShare: false,
        lanUsername: null,
        lanPassword: null,
        protectionMode: 'regionLock',
        lockedIp: '198.51.100.42',
        lockedCountryCode: 'JP',
        providerName: 'Cliproxy',
        expiresAt: '2027-01-03',
        monthlyCostUsd: 2.2,
        note: isPreviewEn ? 'Japan store workspace' : '日本店铺工作空间',
      },
    ],
    workspaces: [
      {
        id: 'ws_claude_web',
        name: isPreviewEn ? 'Claude Web Workspace' : 'Claude 网页工作空间',
        kind: 'browser',
        lineId: 'demo_us',
        presetId: 'claude-web',
        category: 'ai',
        browser: 'chrome',
        startupUrls: ['https://claude.ai'],
        preflightCheck: true,
        blockWebrtcLeak: true,
        alignTimezoneLang: true,
        cdpEnabled: true,
        cdpPort: 19222,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'ws_claude',
        name: isPreviewEn ? 'Claude Code Terminal' : 'Claude Code 终端',
        kind: 'terminal',
        lineId: 'demo_us',
        presetId: 'claude-code',
        category: 'ai',
        startupUrls: [],
        projectDir: 'D:\\Projects',
        preflightCheck: true,
        blockWebrtcLeak: true,
        alignTimezoneLang: false,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'ws_tiktok',
        name: isPreviewEn ? 'TikTok Shop US Store 01' : 'TikTok Shop 美区小店 01（独立防关联环境）',
        kind: 'browser',
        lineId: 'demo_jp',
        presetId: 'tiktok',
        category: 'ecommerce',
        browser: 'chrome',
        startupUrls: ['https://seller.tiktok.com'],
        preflightCheck: true,
        blockWebrtcLeak: true,
        alignTimezoneLang: true,
        cdpEnabled: true,
        cdpPort: 19223,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'ws_amazon',
        name: isPreviewEn ? 'Amazon NA Seller Central' : 'Amazon 北美卖家中心主力号',
        kind: 'browser',
        lineId: 'demo_us',
        presetId: 'amazon',
        category: 'ecommerce',
        browser: 'chrome',
        startupUrls: ['https://sellercentral.amazon.com'],
        preflightCheck: true,
        blockWebrtcLeak: true,
        alignTimezoneLang: true,
        cdpEnabled: true,
        cdpPort: 19224,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'ws_stripe',
        name: isPreviewEn ? 'Stripe & PayPal Finance' : 'Stripe & PayPal 财务结算专用窗口',
        kind: 'browser',
        lineId: 'demo_us',
        presetId: 'stripe',
        category: 'finance',
        browser: 'edge',
        startupUrls: ['https://dashboard.stripe.com'],
        preflightCheck: true,
        blockWebrtcLeak: true,
        alignTimezoneLang: true,
        cdpEnabled: true,
        cdpPort: 19225,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'ws_gemini',
        name: isPreviewEn ? 'Gemini AI Studio Lab' : 'Gemini AI Studio 独立研发环境',
        kind: 'browser',
        lineId: 'demo_us',
        presetId: 'gemini',
        category: 'ai',
        browser: 'chrome',
        startupUrls: ['https://aistudio.google.com'],
        preflightCheck: true,
        blockWebrtcLeak: true,
        alignTimezoneLang: true,
        cdpEnabled: true,
        cdpPort: 19226,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'ws_x_ops',
        name: isPreviewEn ? 'X / Twitter Brand Matrix 02' : 'X / Twitter 品牌运营矩阵 02',
        kind: 'browser',
        lineId: 'demo_jp',
        presetId: 'x',
        category: 'social',
        browser: 'chrome',
        startupUrls: ['https://x.com'],
        preflightCheck: true,
        blockWebrtcLeak: true,
        alignTimezoneLang: true,
        cdpEnabled: true,
        cdpPort: 19227,
        createdAt: new Date().toISOString(),
      },
    ],
    pacRules: [
      { id: 'pac_1', domain: 'chatgpt.com', lineId: 'demo_us', enabled: true, note: 'ChatGPT' },
      { id: 'pac_2', domain: 'claude.ai', lineId: 'demo_us', enabled: true, note: 'Claude' },
      { id: 'pac_3', domain: 'claude.com', lineId: 'demo_us', enabled: true, note: 'Claude' },
      { id: 'pac_4', domain: 'anthropic.com', lineId: 'demo_us', enabled: true, note: 'Claude' },
      { id: 'pac_5', domain: 'claudeusercontent.com', lineId: 'demo_us', enabled: true, note: 'Claude' },
      { id: 'pac_6', domain: '160.79.104.0/23', lineId: 'demo_us', enabled: true, note: 'Claude CIDR' },
    ],
    appRoutes: [
      { id: 'app_1', appName: 'Telegram Desktop', executableName: 'Telegram.exe', lineId: 'demo_jp', includeChildren: true, enabled: true },
    ],
    smartRouter: {
      enabled: true,
      listenPort: 18100,
      fallbackMode: 'upstreamOrDirect',
      allowWslDockerBridge: true,
      lanShare: false,
      lanUsername: 'anchor',
      lanPassword: null,
      bypassDomesticDirect: true,
      tunBypassDirect: true,
      directDomains: [],
    },
    aiClientPaths: {},
    customAiClients: [],
    mcpControl: {
      allowBrowserOrchestration: true,
      allowedWorkspaceIds: ['ws_claude_web', 'ws_gemini'],
      defaultBudgetMb: 200,
      defaultTtlMins: 60,
      requirePreflightPass: true,
    },
    scenes: [
      {
        id: 'sc_ai_morning',
        name: isPreviewEn ? 'Morning AI Coding' : '早间 AI 编程开工',
        icon: 'sparkles',
        workspaceIds: ['ws_claude_web', 'ws_claude'],
        staggerSecs: 2,
        preflightAllLines: true,
        closeAction: 'keep_lines',
      },
      {
        id: 'sc_ecom_ops',
        name: isPreviewEn ? 'Store Patrol Routine' : '跨境店铺日常巡检',
        icon: 'sparkles',
        workspaceIds: ['ws_tiktok', 'ws_stripe'],
        staggerSecs: 3,
        preflightAllLines: true,
        closeAction: 'pause_non_bg',
      },
    ],
    remotePanel: {
      enabled: true,
      listenPort: 18198,
    },
    panicHotkey: 'Ctrl+Shift+Alt+X',
    localApiPort: 18199,
    apiToken: 'ast_preview_token',
  },
  snapshots: [
    {
      lineId: 'demo_us',
      lineName: isPreviewEn ? 'US Los Angeles ISP 01' : '美国洛杉矶住宅 01',
      localPort: 18101,
      listening: true,
      gateState: 'active',
      activeConnections: 3,
      totalConnections: 42,
      blockedConnections: 0,
      bytesUp: 1_240_000,
      bytesDown: 18_500_000,
      activeUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      lineId: 'demo_jp',
      lineName: isPreviewEn ? 'JP Tokyo ISP 02' : '日本东京住宅 02',
      localPort: 18102,
      listening: true,
      gateState: 'active',
      activeConnections: 1,
      totalConnections: 11,
      blockedConnections: 0,
      bytesUp: 310_000,
      bytesDown: 4_120_000,
      activeUpstream: 'primary:http://127.0.0.1:7897',
    },
  ],
  upstreamHealth: {
    detectedOsProxy: {
      enabled: true,
      endpoint: { protocol: 'http', host: '127.0.0.1', port: 7897 },
      raw: '127.0.0.1:7897',
      source: 'windows-registry-readonly',
    },
    effectivePrimary: { protocol: 'http', host: '127.0.0.1', port: 7897 },
    activeSlot: 'primary',
    reachable: true,
    exitIp: '192.0.2.77',
    country: 'Japan',
    countryCode: 'JP',
    city: 'Tokyo',
    latencyMs: 64,
    regionDrifted: false,
    checkedAt: new Date().toISOString(),
  },
  probes: {
    demo_us: {
      lineId: 'demo_us',
      ok: true,
      exitIp: '203.0.113.18',
      secondaryIp: '203.0.113.18',
      dualSourceMatch: true,
      latencyMs: 178,
      country: 'United States',
      countryCode: 'US',
      city: 'Los Angeles',
      timezone: 'America/Los_Angeles',
      asn: 'AS214483',
      asnType: 'isp',
      org: 'FiberPower LLC',
      companyType: 'isp',
      isDualIsp: true,
      isDatacenter: false,
      isProxy: false,
      isVpn: false,
      isTor: false,
      isAbuser: false,
      degradedRiskSignals: false,
      score: 100,
      grade: 'A+',
      verdict: '纯净静态住宅出口',
      intelProvider: 'api.ipapi.is',
      fraudScore: 4,
      secondaryIntelSource: 'ProxyCheck.io',
      lockTriggered: false,
      probedAt: new Date().toISOString(),
    },
    demo_jp: {
      lineId: 'demo_jp',
      ok: true,
      exitIp: '198.51.100.42',
      secondaryIp: '198.51.100.42',
      dualSourceMatch: true,
      latencyMs: 92,
      country: 'Japan',
      countryCode: 'JP',
      city: 'Tokyo',
      timezone: 'Asia/Tokyo',
      asn: 'AS4713',
      asnType: 'isp',
      org: 'NTT Communications',
      companyType: 'isp',
      isDualIsp: true,
      isDatacenter: false,
      isProxy: false,
      isVpn: false,
      isTor: false,
      isAbuser: false,
      degradedRiskSignals: false,
      score: 100,
      grade: 'A+',
      verdict: '纯净静态住宅出口',
      intelProvider: 'api.ipapi.is',
      fraudScore: 4,
      secondaryIntelSource: 'ProxyCheck.io',
      lockTriggered: false,
      probedAt: new Date().toISOString(),
    },
  },
  siteProbes: {
    demo_us: [
      { id: 'claude', name: 'Claude', url: 'https://claude.ai/', category: 'ai', status: 'reachable', httpStatus: 200, latencyMs: 176, detail: 'HTTP 200 · 可直通', checkedAt: new Date().toISOString() },
      { id: 'chatgpt', name: 'ChatGPT', url: 'https://chatgpt.com/', category: 'ai', status: 'reachable', httpStatus: 200, latencyMs: 198, detail: 'HTTP 200 · 可直通', checkedAt: new Date().toISOString() },
      { id: 'gemini', name: 'Gemini', url: 'https://gemini.google.com/', category: 'ai', status: 'reachable', httpStatus: 200, latencyMs: 152, detail: 'HTTP 200 · 可直通', checkedAt: new Date().toISOString() },
      { id: 'amazon', name: 'Amazon Seller', url: 'https://sellercentral.amazon.com/', category: 'ecommerce', status: 'reachable', httpStatus: 200, latencyMs: 238, detail: 'HTTP 200 · 可直通', checkedAt: new Date().toISOString() },
      { id: 'tiktok-shop', name: 'TikTok Shop', url: 'https://seller-us.tiktok.com/', category: 'ecommerce', status: 'reachable', httpStatus: 200, latencyMs: 224, detail: 'HTTP 200 · 可直通', checkedAt: new Date().toISOString() },
      { id: 'stripe', name: 'Stripe', url: 'https://stripe.com/', category: 'finance', status: 'reachable', httpStatus: 200, latencyMs: 165, detail: 'HTTP 200 · 可直通', checkedAt: new Date().toISOString() },
    ],
  },
  healthSummaries: {
    demo_us: {
      lineId: 'demo_us',
      h24: { sampleCount: 120, okCount: 120, uptimePct: 100, avgLatencyMs: 176, incidentCount: 0, driftCount: 0, longestOutageSecs: 0, observedSecs: 36000 },
      d7: { sampleCount: 840, okCount: 836, uptimePct: 99.5, avgLatencyMs: 182, incidentCount: 1, driftCount: 0, longestOutageSecs: 300, observedSecs: 252000 },
      d30: { sampleCount: 1920, okCount: 1906, uptimePct: 99.3, avgLatencyMs: 185, incidentCount: 2, driftCount: 0, longestOutageSecs: 600, observedSecs: 576000 },
      consecutiveFailures: 0,
      lastSampleAt: new Date().toISOString(),
      recentSlots: buildPreviewSlots(170),
    },
    demo_jp: {
      lineId: 'demo_jp',
      h24: { sampleCount: 120, okCount: 119, uptimePct: 99.2, avgLatencyMs: 91, incidentCount: 0, driftCount: 0, longestOutageSecs: 0, observedSecs: 36000 },
      d7: { sampleCount: 840, okCount: 835, uptimePct: 99.4, avgLatencyMs: 95, incidentCount: 1, driftCount: 0, longestOutageSecs: 300, observedSecs: 252000 },
      d30: { sampleCount: 1800, okCount: 1788, uptimePct: 99.3, avgLatencyMs: 96, incidentCount: 2, driftCount: 1, longestOutageSecs: 300, observedSecs: 540000 },
      consecutiveFailures: 0,
      lastSampleAt: new Date().toISOString(),
      recentSlots: buildPreviewSlots(88, 12),
    },
  },
  workspaceRuntime: {
    ws_claude_web: {
      workspaceId: 'ws_claude_web',
      profileExists: true,
      profileSizeBytes: 24_800_000,
      profileDir: '%APPDATA%\\AnchorIPStudio\\browser-profiles\\ws_claude_web',
      effectiveTimezone: 'America/Los_Angeles',
      effectiveLang: 'en-US',
    },
    ws_claude: {
      workspaceId: 'ws_claude',
      profileExists: false,
      profileSizeBytes: 0,
      profileDir: null,
      effectiveTimezone: null,
      effectiveLang: null,
    },
    ws_tiktok: {
      workspaceId: 'ws_tiktok',
      profileExists: true,
      profileSizeBytes: 18_300_000,
      profileDir: '%APPDATA%\\AnchorIPStudio\\browser-profiles\\ws_tiktok',
      effectiveTimezone: 'Asia/Tokyo',
      effectiveLang: 'ja-JP',
    },
  },
  appRouterStatus: {
    addonInstalled: false,
    addonDir: '%APPDATA%\\AnchorIPStudio\\addons\\proxifyre',
    configPath: '%APPDATA%\\AnchorIPStudio\\addons\\proxifyre\\app-config.json',
    activeRules: 1,
  },
  lanIp: '192.168.1.108',
  runtimePaths: {
    mcpServerPath: 'packages/anchorip-studio-mcp/bin/mcp-server.mjs',
    cliBinPath: 'packages/anchorip-cli/bin/anchor.mjs',
    secretStorageMode: 'windows-dpapi',
  },
  events: [
    {
      id: 'ev1',
      ts: new Date().toISOString(),
      lineId: 'demo_us',
      lineName: '美国洛杉矶住宅 01',
      kind: 'verified',
      severity: 'ok',
      message: '双源核验通过 · 203.0.113.18 (A+ 纯净静态住宅)',
    },
  ],
  connections: [
    {
      id: 'c1',
      lineId: 'demo_us',
      lineName: '美国洛杉矶住宅 01',
      targetHost: 'api.anthropic.com',
      targetPort: 443,
      inboundProtocol: 'https-connect',
      clientPid: 14220,
      clientProcess: 'node.exe',
      bytesUp: 42_100,
      bytesDown: 312_000,
      startedAt: new Date(Date.now() - 8_000).toISOString(),
      active: true,
      viaUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      id: 'c2',
      lineId: 'demo_us',
      lineName: '美国洛杉矶住宅 01',
      targetHost: 'chatgpt.com',
      targetPort: 443,
      inboundProtocol: 'https-connect',
      clientPid: 9812,
      clientProcess: 'chrome.exe',
      bytesUp: 18_400,
      bytesDown: 194_200,
      startedAt: new Date(Date.now() - 19_000).toISOString(),
      active: true,
      viaUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      id: 'c3',
      lineId: 'demo_jp',
      lineName: '日本东京住宅 02',
      targetHost: 'seller-us.tiktok.com',
      targetPort: 443,
      inboundProtocol: 'socks5',
      clientPid: 18412,
      clientProcess: 'AdsPower.exe',
      bytesUp: 64_200,
      bytesDown: 842_000,
      startedAt: new Date(Date.now() - 34_000).toISOString(),
      active: true,
      viaUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      id: 'c4',
      lineId: 'demo_us',
      lineName: '美国洛杉矶住宅 01',
      targetHost: 'generativelanguage.googleapis.com',
      targetPort: 443,
      inboundProtocol: 'https-connect',
      clientPid: 16204,
      clientProcess: 'Cursor.exe',
      bytesUp: 95_800,
      bytesDown: 1_240_000,
      startedAt: new Date(Date.now() - 55_000).toISOString(),
      closedAt: new Date(Date.now() - 12_000).toISOString(),
      active: false,
      viaUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      id: 'c5',
      lineId: 'demo_us',
      lineName: '美国洛杉矶住宅 01',
      targetHost: 'sellercentral-europe.amazon.com',
      targetPort: 443,
      inboundProtocol: 'https-connect',
      clientPid: 9812,
      clientProcess: 'chrome.exe',
      bytesUp: 31_500,
      bytesDown: 418_600,
      startedAt: new Date(Date.now() - 88_000).toISOString(),
      closedAt: new Date(Date.now() - 40_000).toISOString(),
      active: false,
      viaUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      id: 'c6',
      lineId: 'demo_us',
      lineName: '美国洛杉矶住宅 01',
      targetHost: 'dashboard.stripe.com',
      targetPort: 443,
      inboundProtocol: 'https-connect',
      clientPid: 11208,
      clientProcess: 'msedge.exe',
      bytesUp: 14_200,
      bytesDown: 128_900,
      startedAt: new Date(Date.now() - 125_000).toISOString(),
      closedAt: new Date(Date.now() - 95_000).toISOString(),
      active: false,
      viaUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      id: 'c7',
      lineId: 'demo_jp',
      lineName: '日本东京住宅 02',
      targetHost: 'api.telegram.org',
      targetPort: 443,
      inboundProtocol: 'socks5',
      clientPid: 7340,
      clientProcess: 'Telegram.exe',
      bytesUp: 9_800,
      bytesDown: 56_400,
      startedAt: new Date(Date.now() - 170_000).toISOString(),
      closedAt: new Date(Date.now() - 140_000).toISOString(),
      active: false,
      viaUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      id: 'c8',
      lineId: 'demo_us',
      lineName: '美国洛杉矶住宅 01',
      targetHost: 'claude.ai',
      targetPort: 443,
      inboundProtocol: 'https-connect',
      clientPid: 9812,
      clientProcess: 'chrome.exe',
      bytesUp: 22_400,
      bytesDown: 389_100,
      startedAt: new Date(Date.now() - 210_000).toISOString(),
      closedAt: new Date(Date.now() - 180_000).toISOString(),
      active: false,
      viaUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      id: 'c9',
      lineId: 'demo_jp',
      lineName: '日本东京住宅 02',
      targetHost: 'x.com',
      targetPort: 443,
      inboundProtocol: 'https-connect',
      clientPid: 18412,
      clientProcess: 'AdsPower.exe',
      bytesUp: 16_300,
      bytesDown: 274_500,
      startedAt: new Date(Date.now() - 260_000).toISOString(),
      closedAt: new Date(Date.now() - 225_000).toISOString(),
      active: false,
      viaUpstream: 'primary:http://127.0.0.1:7897',
    },
    {
      id: 'c10',
      lineId: 'demo_jp',
      lineName: '日本东京住宅 02',
      targetHost: '(blocked-by-lock)',
      targetPort: 0,
      inboundProtocol: 'blocked',
      clientPid: 9812,
      clientProcess: 'chrome.exe',
      bytesUp: 0,
      bytesDown: 0,
      startedAt: new Date(Date.now() - 320_000).toISOString(),
      closedAt: new Date(Date.now() - 320_000).toISOString(),
      active: false,
      error: '历史演练：检测到 IP 跨区漂移，已物理阻断连接防漏真实 IP',
    },
  ],
  browsers: [
    { kind: 'chrome', name: 'Google Chrome', executable: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' },
    { kind: 'edge', name: 'Microsoft Edge', executable: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' },
  ],
  starPrompt: {
    shouldShow: false,
    enabled: true,
    repoUrl: 'https://github.com/caseyjie-create/anchorip-studio',
    activeUsageSecs: 7560,
    minActiveSecs: 7200,
    intervalDays: 10,
  },
  smartRouterStatus: {
    enabled: true,
    listening: true,
    listenPort: 18100,
    fallbackMode: 'upstreamOrDirect',
    allowWslDockerBridge: true,
    lanShare: false,
    activeConnections: 4,
    totalConnections: 1622,
    routedToLineCount: 418,
    routedToFallbackCount: 1204,
    routedToDirectCount: 12,
    blockedCount: 3,
    wslSubnets: ['172.24.160.0/20'],
  },
  remotePanelListening: true,
  agentLeases: [
    {
      leaseId: 'lease_demo_01',
      workspaceId: 'ws_claude_web',
      workspaceName: 'Claude 网页工作空间',
      lineId: 'demo_us',
      lineName: '美国洛杉矶住宅 01',
      leaseProxyPort: 18501,
      cdpPort: 19222,
      cdpUrl: 'http://127.0.0.1:19222',
      pid: 9812,
      purpose: 'Claude Code MCP · Docs Research',
      budgetBytes: 209_715_200,
      usedBytes: 18_450_000,
      allowedDomains: ['claude.ai', 'anthropic.com', 'docs.anthropic.com'],
      state: 'active',
      handoffReason: null,
      exitCountry: 'US',
      timezone: 'America/Los_Angeles',
      createdAt: new Date(Date.now() - 420_000).toISOString(),
      expiresAt: new Date(Date.now() + 3_180_000).toISOString(),
    },
  ],
  bypassAudits: [
    {
      targetId: 'ws_claude_web',
      label: 'Claude 网页工作空间',
      source: 'workspace',
      pid: 9812,
      processName: 'chrome.exe',
      lineId: 'demo_us',
      lineName: '美国洛杉矶住宅 01',
      expectedPort: 18101,
      viaGatewayCount: 14,
      directBypassCount: 0,
      leaks: [],
      status: 'verified_zero_bypass',
      auditedAt: new Date().toISOString(),
    },
    {
      targetId: 'app_1',
      label: 'Telegram Desktop',
      source: 'app_route',
      pid: 7340,
      processName: 'Telegram.exe',
      lineId: 'demo_jp',
      lineName: '日本东京住宅 02',
      expectedPort: 18102,
      viaGatewayCount: 5,
      directBypassCount: 0,
      leaks: [],
      status: 'verified_zero_bypass',
      auditedAt: new Date().toISOString(),
    },
  ],
  roiSummary: {
    totalMonthlyCostUsd: 5.7,
    zombieCount: 0,
    zombieMonthlyWasteUsd: 0,
    items: [
      {
        lineId: 'demo_us',
        lineName: '美国洛杉矶住宅 01',
        providerName: 'IPDeep',
        standby: false,
        enabled: true,
        ageDays: 42,
        bytes30d: 1_555_000_000,
        uptime30dPct: 99.6,
        monthlyCostUsd: 3.5,
        costPerGbUsd: 2.41,
        isZombie: false,
        recommendation: 'keep',
        reason: '高活跃核心专线（本月 1.45 GB，可用率 99.6%）',
      },
      {
        lineId: 'demo_jp',
        lineName: '日本东京住宅 02',
        providerName: 'Cliproxy',
        standby: false,
        enabled: true,
        ageDays: 28,
        bytes30d: 295_000_000,
        uptime30dPct: 99.3,
        monthlyCostUsd: 2.2,
        costPerGbUsd: 7.99,
        isZombie: false,
        recommendation: 'keep',
        reason: '稳定店铺专线（本月 281 MB，可用率 99.3%）',
      },
    ],
    computedAt: new Date().toISOString(),
  },
  dailyTrafficBytes: {
    demo_us: 19_740_000,
    demo_jp: 4_430_000,
  },
  cycleTrafficByLine: {
    demo_us: {
      cycleKey: '2026-12-01',
      cycleStartDate: '2026-12-01',
      accumulatedBytes: 1_850_000_000,
      limitBytes: 10_737_418_240,
      daysElapsed: 26,
      estimatedDaysRemaining: 124.8,
    },
  },
  trafficLedger: {
    daily: {
      periodKey: '2026-12-26',
      bytesUp: 2_840_000,
      bytesDown: 21_330_000,
      totalBytes: 24_170_000,
      totalConnections: 148,
      blockedCount: 1,
      topDomains: [
        { key: 'claude.ai', label: 'claude.ai', bytesUp: 920_000, bytesDown: 8_450_000, totalBytes: 9_370_000, connections: 42 },
        { key: 'chatgpt.com', label: 'chatgpt.com', bytesUp: 610_000, bytesDown: 6_180_000, totalBytes: 6_790_000, connections: 38 },
        { key: 'x.com', label: 'x.com', bytesUp: 430_000, bytesDown: 4_120_000, totalBytes: 4_550_000, connections: 29 },
        { key: 'pbs.twimg.com', label: 'pbs.twimg.com', bytesUp: 180_000, bytesDown: 2_580_000, totalBytes: 2_760_000, connections: 24 },
      ],
      topProcesses: [
        { key: 'chrome.exe', label: 'chrome.exe', bytesUp: 1_820_000, bytesDown: 14_900_000, totalBytes: 16_720_000, connections: 96 },
        { key: 'AdsPower.exe', label: 'AdsPower.exe', bytesUp: 610_000, bytesDown: 4_310_000, totalBytes: 4_920_000, connections: 34 },
        { key: 'node.exe', label: 'node.exe', bytesUp: 410_000, bytesDown: 2_120_000, totalBytes: 2_530_000, connections: 18 },
      ],
      byLine: [
        { key: 'demo_us', label: '美国洛杉矶独享 01', bytesUp: 2_210_000, bytesDown: 17_530_000, totalBytes: 19_740_000, connections: 109 },
        { key: 'demo_jp', label: '日本东京住宅 02', bytesUp: 630_000, bytesDown: 3_800_000, totalBytes: 4_430_000, connections: 39 },
      ],
    },
    monthly: {
      periodKey: '2026-12',
      bytesUp: 214_000_000,
      bytesDown: 1_636_000_000,
      totalBytes: 1_850_000_000,
      totalConnections: 8420,
      blockedCount: 6,
      topDomains: [
        { key: 'claude.ai', label: 'claude.ai', bytesUp: 82_000_000, bytesDown: 640_000_000, totalBytes: 722_000_000, connections: 3120 },
        { key: 'chatgpt.com', label: 'chatgpt.com', bytesUp: 54_000_000, bytesDown: 498_000_000, totalBytes: 552_000_000, connections: 2450 },
        { key: 'x.com', label: 'x.com', bytesUp: 41_000_000, bytesDown: 312_000_000, totalBytes: 353_000_000, connections: 1760 },
      ],
      topProcesses: [
        { key: 'chrome.exe', label: 'chrome.exe', bytesUp: 145_000_000, bytesDown: 1_180_000_000, totalBytes: 1_325_000_000, connections: 5890 },
        { key: 'AdsPower.exe', label: 'AdsPower.exe', bytesUp: 69_000_000, bytesDown: 456_000_000, totalBytes: 525_000_000, connections: 2530 },
      ],
      byLine: [
        { key: 'demo_us', label: '美国洛杉矶独享 01', bytesUp: 175_000_000, bytesDown: 1_380_000_000, totalBytes: 1_555_000_000, connections: 6710 },
        { key: 'demo_jp', label: '日本东京住宅 02', bytesUp: 39_000_000, bytesDown: 256_000_000, totalBytes: 295_000_000, connections: 1710 },
      ],
    },
    updatedAt: new Date().toISOString(),
  },
  runningAppRadar: [
    {
      appId: 'antigravity',
      displayName: 'Google Antigravity',
      category: 'ai_client',
      rootPid: 19412,
      processCount: 4,
      viaAnchorCount: 0,
      bypassCount: 3,
      anchorPorts: [],
      status: 'bypassing',
    },
    {
      appId: 'chrome',
      displayName: 'Google Chrome',
      category: 'browser',
      rootPid: 9812,
      processCount: 6,
      viaAnchorCount: 5,
      bypassCount: 0,
      anchorPorts: [18101],
      status: 'routed',
    },
    {
      appId: 'cursor',
      displayName: 'Cursor IDE',
      category: 'ai_client',
      rootPid: 16204,
      processCount: 3,
      viaAnchorCount: 2,
      bypassCount: 0,
      anchorPorts: [18101],
      status: 'routed',
    },
  ],
  installedAiApps: [
    {
      appId: 'antigravity',
      name: 'Google Antigravity',
      executable: 'C:\\Users\\demo\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe',
      displayPath: 'Antigravity\\Antigravity.exe',
      supportsIdeSettings: true,
      ideProxyConfigured: false,
      ideProxyValue: null,
      category: 'ide',
      launchStrategy: 'electronChromium',
      detected: true,
      isCustom: false,
      isPathOverridden: false,
      processNames: ['Antigravity.exe'],
      associatedDomains: ['antigravity.google', 'cloudcode-pa.googleapis.com'],
      extraArgs: [],
    },
    {
      appId: 'cursor',
      name: 'Cursor IDE',
      executable: 'C:\\Users\\demo\\AppData\\Local\\Programs\\Cursor\\Cursor.exe',
      displayPath: 'Cursor\\Cursor.exe',
      supportsIdeSettings: true,
      ideProxyConfigured: true,
      ideProxyValue: 'http://127.0.0.1:18100',
      category: 'ide',
      launchStrategy: 'electronChromium',
      detected: true,
      isCustom: false,
      isPathOverridden: false,
      processNames: ['Cursor.exe'],
      associatedDomains: ['cursor.com', 'cursor.sh'],
      extraArgs: [],
    },
    {
      appId: 'codex',
      name: 'OpenAI Codex Desktop',
      executable: 'C:\\Users\\demo\\AppData\\Local\\Programs\\Codex\\Codex.exe',
      displayPath: 'Codex\\Codex.exe',
      supportsIdeSettings: false,
      ideProxyConfigured: false,
      ideProxyValue: null,
      category: 'desktopApp',
      launchStrategy: 'electronChromium',
      detected: true,
      isCustom: false,
      isPathOverridden: false,
      processNames: ['Codex.exe'],
      associatedDomains: ['openai.com', 'chatgpt.com'],
      extraArgs: [],
      sandboxHint: null,
    },
    {
      appId: 'claude-desktop',
      name: 'Claude Desktop',
      executable: 'C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\Claude.exe',
      displayPath: 'AnthropicClaude\\Claude.exe',
      supportsIdeSettings: false,
      ideProxyConfigured: false,
      ideProxyValue: null,
      category: 'desktopApp',
      launchStrategy: 'electronChromium',
      detected: true,
      isCustom: false,
      isPathOverridden: false,
      processNames: ['Claude.exe'],
      associatedDomains: ['claude.ai', 'anthropic.com'],
      extraArgs: [],
    },
    {
      appId: 'vscode',
      name: 'VS Code',
      executable: 'C:\\Users\\demo\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe',
      displayPath: 'Microsoft VS Code\\Code.exe',
      supportsIdeSettings: true,
      ideProxyConfigured: false,
      ideProxyValue: null,
      category: 'ide',
      launchStrategy: 'electronChromium',
      detected: true,
      isCustom: false,
      isPathOverridden: false,
      processNames: ['Code.exe'],
      associatedDomains: ['github.com', 'githubcopilot.com'],
      extraArgs: [],
    },
    {
      appId: 'zed',
      name: 'Zed Editor',
      executable: '',
      displayPath: 'zed',
      supportsIdeSettings: true,
      ideProxyConfigured: false,
      ideProxyValue: null,
      category: 'ide',
      launchStrategy: 'nativeEnvOnly',
      detected: false,
      isCustom: false,
      isPathOverridden: false,
      processNames: ['Zed.exe', 'zed'],
      associatedDomains: ['zed.dev'],
      extraArgs: [],
    },
    {
      appId: 'claude-code',
      name: 'Claude Code CLI',
      executable: 'claude',
      displayPath: 'claude',
      supportsIdeSettings: false,
      ideProxyConfigured: false,
      ideProxyValue: null,
      category: 'cliAgent',
      launchStrategy: 'terminalCli',
      detected: true,
      isCustom: false,
      isPathOverridden: false,
      processNames: ['claude'],
      associatedDomains: ['anthropic.com', 'claude.ai'],
      extraArgs: [],
    },
    {
      appId: 'opencode-cli',
      name: 'OpenCode CLI',
      executable: 'opencode',
      displayPath: 'opencode',
      supportsIdeSettings: false,
      ideProxyConfigured: false,
      ideProxyValue: null,
      category: 'cliAgent',
      launchStrategy: 'terminalCli',
      detected: false,
      isCustom: false,
      isPathOverridden: false,
      processNames: ['opencode'],
      associatedDomains: ['openrouter.ai'],
      extraArgs: ['--standalone'],
    },
    {
      appId: 'pi-cli',
      name: 'Pi Agent CLI',
      executable: 'pi',
      displayPath: 'pi',
      supportsIdeSettings: false,
      ideProxyConfigured: false,
      ideProxyValue: null,
      category: 'cliAgent',
      launchStrategy: 'terminalCli',
      detected: false,
      isCustom: false,
      isPathOverridden: false,
      processNames: ['pi'],
      associatedDomains: ['openrouter.ai'],
      extraArgs: [],
    },
  ],
  extensionStatus: {
    everConnected: true,
    online: true,
    connectedBrowsers: ['chrome-mv3'],
  },
  pendingPairings: [],
}

export async function allowDomainGuardHost(
  lineId: string,
  host: string,
): Promise<StudioConfig> {
  if (!isTauri()) {
    const clean = host.trim().toLowerCase()
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        lines: previewState.config.lines.map((l) => {
          if (l.id !== lineId) return l
          const guard = l.domainGuard ?? { mode: 'off', rules: [], blockHeavyUpdates: false }
          if (guard.mode === 'strictWhitelist') {
            return {
              ...l,
              domainGuard: {
                ...guard,
                rules: guard.rules.includes(clean) ? guard.rules : [...guard.rules, clean],
              },
            }
          }
          return {
            ...l,
            domainGuard: {
              ...guard,
              rules: guard.rules.filter((r) => r.trim().toLowerCase() !== clean),
            },
          }
        }),
      },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('allow_domain_guard_host', { lineId, host })
}

export async function blockDomainGuardHost(
  lineId: string,
  host: string,
): Promise<StudioConfig> {
  if (!isTauri()) {
    const clean = host.trim().toLowerCase()
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        domainGuardEnabled: true,
        lines: previewState.config.lines.map((l) => {
          if (l.id !== lineId) return l
          const guard = l.domainGuard ?? { mode: 'off', rules: [], blockHeavyUpdates: false }
          const nextMode = guard.mode === 'off' ? 'blacklist' : guard.mode
          const nextRules =
            nextMode === 'strictWhitelist'
              ? guard.rules.filter((r) => r.trim().toLowerCase() !== clean)
              : guard.rules.includes(clean)
                ? guard.rules
                : [...guard.rules, clean]
          return {
            ...l,
            domainGuard: { ...guard, mode: nextMode, rules: nextRules },
          }
        }),
      },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('block_domain_guard_host', { lineId, host })
}

export async function panicPauseAllLines(): Promise<StudioConfig> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        lines: previewState.config.lines.map((l) =>
          l.enabled && !l.standby ? { ...l, manualPaused: true } : l,
        ),
      },
      snapshots: previewState.snapshots.map((s) => ({
        ...s,
        gateState: 'pausedManual',
        pauseReason: '已触发全局紧急物理熔断',
      })),
    }
    return previewState.config
  }
  return invoke<StudioConfig>('panic_pause_all_lines')
}

export async function batchVerifyProxies(
  rawText: string,
  chainMode: ChainMode,
): Promise<BatchVerifySummary> {
  if (!isTauri()) {
    const entries = rawText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith('#'))
      .slice(0, 50)
    const results = entries.map((rawProxy, index) => {
      const ip = `198.51.100.${10 + index}`
      const report: ProbeReport = {
        ...previewState.probes.demo_us,
        lineId: `batch_${index}`,
        exitIp: ip,
        secondaryIp: ip,
        probedAt: new Date().toISOString(),
      }
      return {
        index,
        rawProxy,
        label: `候选 #${String(index + 1).padStart(2, '0')}`,
        redactedEndpoint: `socks5://198.51.100.${10 + index}:1080`,
        report,
        subnet24: '198.51.100.0/24',
        duplicateInBatch: false,
        collidesWithPoolIp: false,
        collidesWithPoolSubnet: index > 0,
        recommendedImport: index === 0,
      }
    })
    return {
      total: results.length,
      passedCount: results.length,
      recommendedCount: results.filter((r) => r.recommendedImport).length,
      failedCount: 0,
      collisionCount: results.filter((r) => r.collidesWithPoolSubnet).length,
      results,
    }
  }
  return invoke<BatchVerifySummary>('batch_verify_proxies', { rawText, chainMode })
}

export async function promoteStandbyToLine(
  targetLineId: string,
  standbyLineId: string,
): Promise<[StudioConfig, ProbeReport]> {
  if (!isTauri()) return [previewState.config, previewState.probes.demo_us]
  return invoke<[StudioConfig, ProbeReport]>('promote_standby_to_line', {
    targetLineId,
    standbyLineId,
  })
}

export async function auditAntidetectBrowserProfiles(params: {
  vendor: string
  apiPort?: number | null
  apiKey?: string | null
}): Promise<AntidetectAuditReport> {
  if (!isTauri()) {
    return {
      vendor: params.vendor,
      totalProfiles: 0,
      protectedCount: 0,
      unprotectedCount: 0,
      collisionCount: 0,
      profiles: [],
      warnings: ['浏览器预览模式不支持连接本机指纹浏览器 API'],
    }
  }
  return invoke<AntidetectAuditReport>('audit_antidetect_browser_profiles', params)
}

export async function updateAntidetectBrowserProxies(params: {
  vendor: string
  apiPort?: number | null
  apiKey?: string | null
  bindings: AntidetectProfileBinding[]
}): Promise<AntidetectUpdateResult> {
  if (!isTauri()) {
    return {
      vendor: params.vendor,
      updatedCount: 0,
      failedCount: 0,
      backupPath: null,
      details: [],
    }
  }
  return invoke<AntidetectUpdateResult>('update_antidetect_browser_proxies', params)
}

export async function saveSyncDirSettings(syncDir: SyncDirSettings): Promise<StudioConfig> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: { ...previewState.config, syncDir },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('save_sync_dir_settings', { syncDir })
}

export async function pushConfigToSyncDir(
  passphraseOverride?: string | null,
): Promise<SyncActionResult> {
  if (!isTauri()) {
    return {
      status: 'pushed',
      contentHash: 'demo',
      updatedAt: new Date().toISOString(),
      lineCount: previewState.config.lines.length,
      pacRuleCount: previewState.config.pacRules.length,
      message: '预览模式已模拟加密写入同步目录',
      conflictBackupPath: null,
    }
  }
  return invoke<SyncActionResult>('push_config_to_sync_dir', {
    passphraseOverride: passphraseOverride ?? null,
  })
}

export async function pullConfigFromSyncDir(params: {
  passphraseOverride?: string | null
  forceOverwrite?: boolean
}): Promise<[StudioConfig, SyncActionResult]> {
  if (!isTauri()) {
    return [
      previewState.config,
      {
        status: 'up_to_date',
        contentHash: 'demo',
        updatedAt: new Date().toISOString(),
        lineCount: previewState.config.lines.length,
        pacRuleCount: previewState.config.pacRules.length,
        message: '预览模式配置已最新',
        conflictBackupPath: null,
      },
    ]
  }
  return invoke<[StudioConfig, SyncActionResult]>('pull_config_from_sync_dir', {
    passphraseOverride: params.passphraseOverride ?? null,
    forceOverwrite: Boolean(params.forceOverwrite),
  })
}

export async function installIdeMcpConfig(target: 'claude' | 'cursor'): Promise<McpInstallResult> {
  if (!isTauri()) {
    return {
      target,
      configPath: target === 'claude' ? '~/.claude.json' : '~/.cursor/mcp.json',
      backupPath: null,
      message: `预览模式已模拟写入 ${target} MCP 配置`,
    }
  }
  return invoke<McpInstallResult>('install_ide_mcp_config', { target })
}

export async function saveSmartRouterSettings(
  settings: SmartRouterSettings,
): Promise<SmartRouterSnapshot> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: { ...previewState.config, smartRouter: settings },
      smartRouterStatus: {
        enabled: settings.enabled,
        listening: settings.enabled,
        listenPort: settings.listenPort || 18100,
        fallbackMode: settings.fallbackMode,
        allowWslDockerBridge: settings.allowWslDockerBridge,
        lanShare: settings.lanShare,
        activeConnections: settings.enabled ? 2 : 0,
        totalConnections: settings.enabled ? 18 : 0,
        routedToLineCount: settings.enabled ? 12 : 0,
        routedToFallbackCount: settings.enabled ? 6 : 0,
        blockedCount: 0,
        wslSubnets: settings.allowWslDockerBridge ? ['172.24.160.0/20'] : [],
        lastError: null,
      },
    }
    return previewState.smartRouterStatus!
  }
  return invoke<SmartRouterSnapshot>('save_smart_router_settings', { settings })
}

export async function getSmartRouterStatus(): Promise<SmartRouterSnapshot> {
  if (!isTauri()) {
    return (
      previewState.smartRouterStatus ?? {
        enabled: false,
        listening: false,
        listenPort: 18100,
        fallbackMode: 'upstreamOrDirect',
        allowWslDockerBridge: false,
        lanShare: false,
        activeConnections: 0,
        totalConnections: 0,
        routedToLineCount: 0,
        routedToFallbackCount: 0,
        blockedCount: 0,
        wslSubnets: [],
        lastError: null,
      }
    )
  }
  return invoke<SmartRouterSnapshot>('get_smart_router_status')
}

export async function getWslBridgeSnippet(): Promise<WslBridgeSnippet> {
  if (!isTauri()) {
    const port = previewState.config.smartRouter?.listenPort || 18100
    return {
      port,
      enabled: Boolean(previewState.config.smartRouter?.enabled),
      listening: Boolean(previewState.config.smartRouter?.enabled),
      allowWslDockerBridge: Boolean(previewState.config.smartRouter?.allowWslDockerBridge),
      wslSubnets: previewState.smartRouterStatus?.wslSubnets ?? [],
      lanIp: previewState.lanIp ?? '192.168.1.88',
      loopbackHttp: `http://127.0.0.1:${port}`,
      loopbackSocks5: `socks5h://127.0.0.1:${port}`,
      wslBash: `export HTTP_PROXY="http://127.0.0.1:${port}"\nexport HTTPS_PROXY="http://127.0.0.1:${port}"\nexport NODE_USE_ENV_PROXY=1`,
      powershell: `$env:HTTP_PROXY="http://127.0.0.1:${port}"\n$env:HTTPS_PROXY="http://127.0.0.1:${port}"\n$env:NODE_USE_ENV_PROXY="1"`,
      dockerEnv: `HTTP_PROXY=http://host.docker.internal:${port}\nHTTPS_PROXY=http://host.docker.internal:${port}\nNODE_USE_ENV_PROXY=1`,
    }
  }
  return invoke<WslBridgeSnippet>('get_wsl_bridge_snippet')
}

export async function testSshJumpConnection(
  sshJump: SshJumpConfig,
): Promise<SshJumpTestResult> {
  if (!isTauri()) {
    return {
      ok: true,
      host: sshJump.host,
      port: sshJump.port || 22,
      latencyMs: 64,
      viaUpstream: sshJump.viaLocalProxy ? 'primary:http://127.0.0.1:7897' : null,
      message: '预览模式：OpenSSH 跳板校验通过 (64ms)',
    }
  }
  return invoke<SshJumpTestResult>('test_ssh_jump_connection', { sshJump })
}

export async function benchmarkLineQuality(params: {
  lineId: string
  targetHost?: string | null
  streamFrames?: number | null
  streamIntervalMs?: number | null
}): Promise<LineBenchmarkReport> {
  if (!isTauri()) {
    const line = previewState.config.lines.find((l) => l.id === params.lineId)
    return {
      lineId: params.lineId,
      lineName: line?.name ?? 'US Residential',
      targetHost: params.targetHost || 'api.anthropic.com',
      segments: [
        { role: 'upstream', label: 'http://127.0.0.1:7897', connectMs: 1, handshakeMs: 36, totalMs: 37 },
        { role: 'exit', label: 'socks5://203.0.113.10:12321', connectMs: 0, handshakeMs: 112, totalMs: 112 },
      ],
      targetTtfbMs: 74,
      totalWaterfallMs: 223,
      bottleneckRole: 'exit',
      bottleneckAdvice: '各跳耗时分布较均衡（总耗时 223ms）',
      samplesMs: [215, 223, 219, 241, 228, 220],
      p50Ms: 223,
      p95Ms: 241,
      jitterMs: 10,
      lossPct: 0,
      stream: {
        mode: 'sse',
        targetFrames: 10,
        receivedFrames: 10,
        durationMs: 27420,
        maxGapMs: 3040,
        droppedEarly: false,
        stable: true,
        verdict: 'SSE 流式保活优秀（10/10 帧零断流），适合 Claude Code / Cursor 长时间输出',
        error: null,
      },
      testedAt: new Date().toISOString(),
    }
  }
  return invoke<LineBenchmarkReport>('benchmark_line_quality', {
    lineId: params.lineId,
    targetHost: params.targetHost ?? null,
    streamFrames: params.streamFrames ?? null,
    streamIntervalMs: params.streamIntervalMs ?? null,
  })
}

let previewSnapshots: Record<string, WorkspaceSnapshotMeta[]> = {}

export async function saveMcpControlSettings(
  settings: McpControlSettings,
): Promise<StudioConfig> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: { ...previewState.config, mcpControl: settings },
    }
    return previewState.config
  }
  return invoke<StudioConfig>('save_mcp_control_settings', { settings })
}

export async function listWorkspaceSnapshots(
  workspaceId: string,
): Promise<WorkspaceSnapshotMeta[]> {
  if (!isTauri()) {
    return previewSnapshots[workspaceId] ?? []
  }
  return invoke<WorkspaceSnapshotMeta[]>('list_workspace_snapshots', { workspaceId })
}

export async function createWorkspaceSnapshot(
  workspaceId: string,
  label?: string | null,
): Promise<WorkspaceSnapshotMeta> {
  if (!isTauri()) {
    const meta: WorkspaceSnapshotMeta = {
      id: `snap_${Math.random().toString(16).slice(2, 10)}`,
      workspaceId,
      label: label?.trim() || '纯净快照 (预览)',
      autoCreated: false,
      fileCount: 4,
      payloadBytes: 420_000,
      createdAt: new Date().toISOString(),
    }
    previewSnapshots[workspaceId] = [meta, ...(previewSnapshots[workspaceId] ?? [])]
    return meta
  }
  return invoke<WorkspaceSnapshotMeta>('create_workspace_snapshot', {
    workspaceId,
    label: label ?? null,
  })
}

export async function restoreWorkspaceSnapshot(
  workspaceId: string,
  snapshotId: string,
): Promise<number> {
  if (!isTauri()) return 4
  return invoke<number>('restore_workspace_snapshot', { workspaceId, snapshotId })
}

export async function deleteWorkspaceSnapshot(
  workspaceId: string,
  snapshotId: string,
): Promise<void> {
  if (!isTauri()) {
    previewSnapshots[workspaceId] = (previewSnapshots[workspaceId] ?? []).filter(
      (s) => s.id !== snapshotId,
    )
    return
  }
  return invoke<void>('delete_workspace_snapshot', { workspaceId, snapshotId })
}

export async function launchEphemeralSandbox(params: {
  lineId: string
  browser?: BrowserKind | null
  startupUrl?: string | null
}): Promise<string> {
  if (!isTauri()) {
    return '预览模式：已模拟启动阅后即焚临时沙盒（关闭后自动销毁全部 Cookie）'
  }
  return invoke<string>('launch_ephemeral_sandbox', {
    lineId: params.lineId,
    browser: params.browser ?? null,
    startupUrl: params.startupUrl ?? null,
  })
}

export async function exportWorkspaceCookies(
  workspaceId: string,
  format: 'playwright' | 'json' | 'netscape',
): Promise<CookieExportResult> {
  if (!isTauri()) {
    const sample =
      format === 'playwright'
        ? JSON.stringify(
            {
              cookies: [
                {
                  name: 'sessionKey',
                  value: 'demo_preview_cookie',
                  domain: '.claude.ai',
                  path: '/',
                  expires: Math.floor(Date.now() / 1000) + 86400 * 30,
                  httpOnly: true,
                  secure: true,
                  sameSite: 'Lax',
                },
              ],
              origins: [],
            },
            null,
            2,
          )
        : format === 'netscape'
          ? '# Netscape HTTP Cookie File\n.claude.ai\tTRUE\t/\tTRUE\t1893456000\tsessionKey\tdemo_preview_cookie\n'
          : JSON.stringify(
              [{ name: 'sessionKey', value: 'demo_preview_cookie', domain: '.claude.ai', path: '/' }],
              null,
              2,
            )
    return {
      format,
      cookieCount: 1,
      content: sample,
      health: [
        {
          domain: 'claude.ai',
          totalCookies: 1,
          expiringSoon: 0,
          expired: 0,
          earliestExpiry: new Date(Date.now() + 86400 * 30 * 1000).toISOString(),
          status: 'healthy',
        },
      ],
    }
  }
  return invoke<CookieExportResult>('export_workspace_cookies', { workspaceId, format })
}

export async function importWorkspaceCookies(
  workspaceId: string,
  rawContent: string,
): Promise<CookieImportResult> {
  if (!isTauri()) {
    return {
      importedCount: 1,
      skippedCount: 0,
      message: '预览模式：已模拟导入 Cookie',
    }
  }
  return invoke<CookieImportResult>('import_workspace_cookies', { workspaceId, rawContent })
}

export async function listAgentLeases(): Promise<AgentLeaseRecord[]> {
  if (!isTauri()) return previewState.agentLeases ?? []
  return invoke<AgentLeaseRecord[]>('list_agent_leases')
}

export async function completeAgentHandoff(leaseId: string): Promise<AgentLeaseRecord> {
  if (!isTauri()) {
    const list = (previewState.agentLeases ?? []).map((l) =>
      l.leaseId === leaseId ? { ...l, state: 'resumed' as const, handoffReason: null } : l,
    )
    previewState = { ...previewState, agentLeases: list }
    return list.find((l) => l.leaseId === leaseId)!
  }
  return invoke<AgentLeaseRecord>('complete_agent_handoff', { leaseId })
}

export async function releaseAgentLease(leaseId: string): Promise<AgentLeaseRecord> {
  if (!isTauri()) {
    const list = (previewState.agentLeases ?? []).map((l) =>
      l.leaseId === leaseId ? { ...l, state: 'released' as const } : l,
    )
    previewState = { ...previewState, agentLeases: list }
    return list.find((l) => l.leaseId === leaseId)!
  }
  return invoke<AgentLeaseRecord>('release_agent_lease', { leaseId })
}

export async function upsertSceneRoutine(scene: SceneRoutine): Promise<StudioConfig> {
  if (!isTauri()) {
    const scenes = [...(previewState.config.scenes ?? [])]
    const id = scene.id || `scene_${Math.random().toString(16).slice(2, 8)}`
    const next = { ...scene, id }
    const idx = scenes.findIndex((s) => s.id === id)
    if (idx >= 0) scenes[idx] = next
    else scenes.push(next)
    previewState = { ...previewState, config: { ...previewState.config, scenes } }
    return previewState.config
  }
  return invoke<StudioConfig>('upsert_scene_routine', { scene })
}

export async function deleteSceneRoutine(sceneId: string): Promise<StudioConfig> {
  if (!isTauri()) {
    const scenes = (previewState.config.scenes ?? []).filter((s) => s.id !== sceneId)
    previewState = { ...previewState, config: { ...previewState.config, scenes } }
    return previewState.config
  }
  return invoke<StudioConfig>('delete_scene_routine', { sceneId })
}

export async function runSceneRoutine(
  sceneId: string,
): Promise<{ sceneName: string; launched: number; failed: number; errors: string[] }> {
  if (!isTauri()) {
    return { sceneName: '预览场景', launched: 1, failed: 0, errors: [] }
  }
  return invoke('run_scene_routine', { sceneId })
}

export async function tidySceneRoutine(
  sceneId: string,
): Promise<{ sceneName: string; pausedLines: number; cleanedEphemeral: number }> {
  if (!isTauri()) {
    return { sceneName: '预览场景', pausedLines: 1, cleanedEphemeral: 0 }
  }
  return invoke('tidy_scene_routine', { sceneId })
}

export async function detectStickyTemplate(
  username: string,
): Promise<DetectedStickyTemplate | null> {
  if (!isTauri()) {
    const m = /(-session-|_session-|-sid-|-sessid-)([A-Za-z0-9]+)/i.exec(username)
    if (!m) return null
    return {
      templateUsername: username.replace(m[0], `${m[1]}{session}`),
      currentSessionId: m[2],
      matchedPattern: m[1],
    }
  }
  return invoke<DetectedStickyTemplate | null>('detect_sticky_template_cmd', { username })
}

export async function rollStickySession(lineId: string): Promise<StickyRollResult> {
  if (!isTauri()) {
    return {
      lineId,
      matched: true,
      cancelled: false,
      appliedSessionId: 'demo789abc',
      appliedExitIp: '198.51.100.42',
      appliedGrade: 'A+',
      attempts: [
        {
          attempt: 1,
          sessionId: 'demo123xyz',
          ok: true,
          exitIp: '198.51.100.11',
          countryCode: 'US',
          asn: 'AS7922',
          score: 72,
          grade: 'B+',
          collisionReason: null,
          radarWarning: null,
          accepted: false,
          reason: '纯净度 B+ (72分) 低于目标门槛 A',
        },
        {
          attempt: 2,
          sessionId: 'demo789abc',
          ok: true,
          exitIp: '198.51.100.42',
          countryCode: 'US',
          asn: 'AS7922',
          score: 97,
          grade: 'A+',
          collisionReason: null,
          radarWarning: null,
          accepted: true,
          reason: '命中纯净出口 198.51.100.42 (A+ · 97分)',
        },
      ],
      summary: '第 2 次淘金命中 198.51.100.42 (A+级)，已原子落锁并热切',
    }
  }
  return invoke<StickyRollResult>('roll_sticky_session', { lineId })
}

export async function cancelStickyRoll(lineId: string): Promise<boolean> {
  if (!isTauri()) return true
  return invoke<boolean>('cancel_sticky_roll', { lineId })
}

export async function queryAsnRadar(asn: string): Promise<AsnRadarReport> {
  if (!isTauri()) {
    return {
      asn,
      status: 'ok',
      samples: 42,
      dualIspPct: 88,
      aGradePct: 91,
      claudePassPct: 93,
      chatgptPassPct: 95,
      amazonPassPct: 90,
      tiktokPassPct: 84,
      stripePassPct: 92,
      ssePassPct: 96,
      riskLevel: 'good',
      warning: null,
    }
  }
  return invoke<AsnRadarReport>('query_asn_radar_cmd', { asn })
}

export async function queryProviderRadar(): Promise<ProviderRadarItem[]> {
  if (!isTauri()) {
    return [
      {
        providerBucket: 'ipdeep',
        samples: 128,
        aGradePct: 94,
        dualIspPct: 91,
        claudePassPct: 95,
        amazonPassPct: 92,
      },
      {
        providerBucket: 'cliproxy',
        samples: 86,
        aGradePct: 89,
        dualIspPct: 84,
        claudePassPct: 90,
        amazonPassPct: 88,
      },
    ]
  }
  return invoke<ProviderRadarItem[]>('query_provider_radar_cmd')
}

export async function getPortfolioRoi(): Promise<PortfolioRoiSummary> {
  if (!isTauri()) {
    return (
      previewState.roiSummary ?? {
        totalMonthlyCostUsd: 7,
        zombieCount: 0,
        zombieMonthlyWasteUsd: 0,
        items: [],
        computedAt: new Date().toISOString(),
      }
    )
  }
  return invoke<PortfolioRoiSummary>('get_portfolio_roi')
}

export async function runDeepDoctor(): Promise<DeepDoctorReport> {
  if (!isTauri()) {
    return {
      smartRouterListening: Boolean(previewState.smartRouterStatus?.listening),
      smartRouterPort: previewState.config.smartRouter?.listenPort || 18100,
      wslBridgeEnabled: Boolean(previewState.config.smartRouter?.allowWslDockerBridge),
      wslSubnets: [],
      activeLineCount: previewState.config.lines.length,
      pausedLineCount: 0,
      bypassLeakProcessCount: 0,
      envIssues: [],
      checkedAt: new Date().toISOString(),
    }
  }
  return invoke<DeepDoctorReport>('run_deep_doctor')
}

export async function saveRemotePanelSettings(
  enabled: boolean,
  listenPort = 18198,
): Promise<RemotePanelPairInfo> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      remotePanelListening: enabled,
      config: {
        ...previewState.config,
        remotePanel: { enabled, listenPort },
      },
    }
    return {
      enabled,
      listening: enabled,
      listenPort,
      lanIp: '192.168.1.88',
      pairUrl: null,
      expiresAt: null,
    }
  }
  return invoke<RemotePanelPairInfo>('save_remote_panel_settings', { enabled, listenPort })
}

export async function generateRemotePanelPair(): Promise<RemotePanelPairInfo> {
  if (!isTauri()) {
    const port = previewState.config.remotePanel?.listenPort || 18198
    return {
      enabled: true,
      listening: true,
      listenPort: port,
      lanIp: '192.168.1.88',
      pairUrl: `http://192.168.1.88:${port}/panel?pair=preview_single_use_nonce`,
      expiresAt: new Date(Date.now() + 120_000).toISOString(),
    }
  }
  return invoke<RemotePanelPairInfo>('generate_remote_panel_pair')
}

export async function revokeRemotePanelSessions(): Promise<string> {
  if (!isTauri()) return '预览模式：已轮换会话密钥并踢出全部已配对手机'
  return invoke<string>('revoke_remote_panel_sessions')
}

export async function setTempRoute(
  domain: string,
  lineId: string,
  ttlMins = 15,
): Promise<SmartRouteRule[]> {
  if (!isTauri()) return []
  return invoke<SmartRouteRule[]>('set_temp_route', { domain, lineId, ttlMins })
}

export async function removeTempRoute(domain: string): Promise<SmartRouteRule[]> {
  if (!isTauri()) return []
  return invoke<SmartRouteRule[]>('remove_temp_route', { domain })
}

export async function savePanicHotkey(hotkey: string | null): Promise<string | null> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: { ...previewState.config, panicHotkey: hotkey },
    }
    return hotkey
  }
  return invoke<string | null>('save_panic_hotkey', { hotkey })
}

export async function createBrowserPairingUrl(): Promise<string> {
  if (!isTauri()) {
    const port = previewState.config.localApiPort || 18199
    return `http://127.0.0.1:${port}/pair#ticket=preview_ticket`
  }
  return invoke<string>('create_browser_pairing_url')
}

export async function startOneClickBrowserPairing(): Promise<string> {
  const url = await createBrowserPairingUrl()
  if (isTauri()) {
    await openExternal(url)
  }
  return url
}

export async function approveExtensionPairing(requestId: string): Promise<void> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      extensionStatus: {
        everConnected: true,
        online: true,
        connectedBrowsers: ['chrome-mv3'],
      },
      pendingPairings: (previewState.pendingPairings ?? []).filter((p) => p.requestId !== requestId),
    }
    return
  }
  return invoke<void>('approve_extension_pairing', { requestId })
}

export async function rejectExtensionPairing(requestId: string): Promise<void> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      pendingPairings: (previewState.pendingPairings ?? []).filter((p) => p.requestId !== requestId),
    }
    return
  }
  return invoke<void>('reject_extension_pairing', { requestId })
}

export async function launchAiClientFixedIp(params: {
  appId: string
  lineId?: string | null
  useSmartRouter?: boolean
}): Promise<string> {
  if (!isTauri()) {
    const port = params.useSmartRouter
      ? previewState.config.smartRouter?.listenPort || 18100
      : previewState.config.lines.find((l) => l.id === params.lineId)?.localPort || 18101
    return `预览模式：已模拟通过 127.0.0.1:${port} 启动 ${params.appId}`
  }
  return invoke<string>('launch_ai_client_fixed_ip', {
    appId: params.appId,
    lineId: params.lineId ?? null,
    useSmartRouter: params.useSmartRouter ?? true,
  })
}

export async function configureIdeProxySettings(params: {
  appId: string
  proxyUrl?: string | null
}): Promise<string> {
  if (!isTauri()) {
    const url = params.proxyUrl?.trim() || null
    previewState = {
      ...previewState,
      installedAiApps: (previewState.installedAiApps ?? []).map((a) =>
        a.appId === params.appId
          ? { ...a, ideProxyConfigured: Boolean(url), ideProxyValue: url }
          : a,
      ),
    }
    return url
      ? `预览模式：已写入 http.proxy = ${url}`
      : '预览模式：已清除 http.proxy 配置'
  }
  return invoke<string>('configure_ide_proxy_settings', {
    appId: params.appId,
    proxyUrl: params.proxyUrl ?? null,
  })
}

export async function refreshRunningAppRadar(): Promise<RunningAppRadarItem[]> {
  if (!isTauri()) {
    return previewState.runningAppRadar ?? []
  }
  return invoke<RunningAppRadarItem[]>('refresh_running_app_radar')
}

export async function pickAiClientExecutable(): Promise<InspectedExecutableInfo | null> {
  if (!isTauri()) {
    return {
      inputPath: 'C:\\Program Files\\CustomAI\\CustomAI.exe',
      resolvedExecutable: 'C:\\Program Files\\CustomAI\\CustomAI.exe',
      displayName: 'CustomAI',
      processNames: ['CustomAI.exe'],
      detectedStrategy: 'electronChromium',
      exists: true,
    }
  }
  return invoke<InspectedExecutableInfo | null>('pick_ai_client_executable')
}

export async function inspectAiClientExecutable(path: string): Promise<InspectedExecutableInfo> {
  if (!isTauri()) {
    const base = path.split(/[\\/]/).pop() || 'custom'
    const stem = base.replace(/\.(exe|app|cmd|bat)$/i, '') || base
    const strategy: AiLaunchStrategy = /code|cursor|electron|codex|trae|kiro/i.test(base)
      ? 'electronChromium'
      : 'nativeEnvOnly'
    return {
      inputPath: path,
      resolvedExecutable: path,
      displayName: stem,
      processNames: [base],
      detectedStrategy: strategy,
      exists: true,
    }
  }
  return invoke<InspectedExecutableInfo>('inspect_ai_client_executable', { path })
}

export async function listRunningProcessCandidates(): Promise<RunningProcessCandidate[]> {
  if (!isTauri()) {
    return [
      { pid: 4120, processName: 'Codex.exe' },
      { pid: 6320, processName: 'Cursor.exe' },
      { pid: 8184, processName: 'TradingView.exe' },
    ]
  }
  return invoke<RunningProcessCandidate[]>('list_running_process_candidates')
}

export async function saveCustomAiClient(
  client: CustomAiClientConfig,
): Promise<CustomAiClientConfig> {
  if (!isTauri()) {
    const id = client.id.trim() || `custom-${Date.now().toString(36)}`
    const saved: CustomAiClientConfig = { ...client, id }
    const existing = previewState.config.customAiClients ?? []
    const nextCustom = existing.some((c) => c.id === id)
      ? existing.map((c) => (c.id === id ? saved : c))
      : [...existing, saved]
    const appEntry = {
      appId: saved.id,
      name: saved.name,
      executable: saved.executablePath,
      displayPath: saved.executablePath.split(/[\\/]/).pop() || saved.executablePath,
      supportsIdeSettings: saved.ideProxyKind.kind !== 'none',
      ideProxyConfigured: false,
      ideProxyValue: null,
      category: saved.category,
      launchStrategy: saved.launchStrategy,
      detected: true,
      isCustom: true,
      isPathOverridden: false,
      processNames: saved.processNames,
      associatedDomains: saved.associatedDomains,
      extraArgs: saved.extraArgs,
      workingDir: saved.workingDir ?? null,
    }
    const existingApps = previewState.installedAiApps ?? []
    previewState = {
      ...previewState,
      config: { ...previewState.config, customAiClients: nextCustom },
      installedAiApps: existingApps.some((a) => a.appId === id)
        ? existingApps.map((a) => (a.appId === id ? appEntry : a))
        : [...existingApps, appEntry],
    }
    return saved
  }
  return invoke<CustomAiClientConfig>('save_custom_ai_client', { client })
}

export async function deleteCustomAiClient(id: string): Promise<void> {
  if (!isTauri()) {
    previewState = {
      ...previewState,
      config: {
        ...previewState.config,
        customAiClients: (previewState.config.customAiClients ?? []).filter((c) => c.id !== id),
      },
      installedAiApps: (previewState.installedAiApps ?? []).filter((a) => a.appId !== id),
    }
    return
  }
  return invoke<void>('delete_custom_ai_client', { id })
}

export async function setBuiltinAiClientPath(
  appId: string,
  path: string | null,
): Promise<void> {
  if (!isTauri()) {
    const nextPaths = { ...(previewState.config.aiClientPaths ?? {}) }
    if (path && path.trim()) nextPaths[appId] = path.trim()
    else delete nextPaths[appId]
    previewState = {
      ...previewState,
      config: { ...previewState.config, aiClientPaths: nextPaths },
      installedAiApps: (previewState.installedAiApps ?? []).map((a) =>
        a.appId === appId
          ? {
              ...a,
              executable: path?.trim() || '',
              displayPath: path?.trim() ? path.split(/[\\/]/).pop() || path : a.displayPath,
              detected: Boolean(path?.trim()),
              isPathOverridden: Boolean(path?.trim()),
            }
          : a,
      ),
    }
    return
  }
  return invoke<void>('set_builtin_ai_client_path', { appId, path })
}

export async function addDirectDomains(domains: string[]): Promise<SmartRouterSettings> {
  if (!isTauri()) {
    const cur = previewState.config.smartRouter ?? {
      enabled: true,
      listenPort: 18100,
      fallbackMode: 'upstreamOrDirect',
      allowWslDockerBridge: false,
      lanShare: false,
      bypassDomesticDirect: true,
      tunBypassDirect: true,
      directDomains: [],
    }
    const existing = cur.directDomains ?? []
    const merged = Array.from(
      new Set([
        ...existing,
        ...domains.map((d) => d.trim().toLowerCase()).filter(Boolean),
      ]),
    )
    const next: SmartRouterSettings = { ...cur, directDomains: merged }
    previewState = {
      ...previewState,
      config: { ...previewState.config, smartRouter: next },
    }
    return next
  }
  return invoke<SmartRouterSettings>('add_direct_domains', { domains })
}

export async function removeDirectDomain(domain: string): Promise<SmartRouterSettings> {
  if (!isTauri()) {
    const norm = domain.trim().toLowerCase()
    const cur = previewState.config.smartRouter!
    const next: SmartRouterSettings = {
      ...cur,
      directDomains: (cur.directDomains ?? []).filter((d) => d.toLowerCase() !== norm),
    }
    previewState = {
      ...previewState,
      config: { ...previewState.config, smartRouter: next },
    }
    return next
  }
  return invoke<SmartRouterSettings>('remove_direct_domain', { domain })
}

export async function openBrowserExtensionStore(
  browserKind: 'edge' | 'firefox' | 'chrome',
  viaFixedLine = false,
): Promise<string> {
  if (!isTauri()) {
    const url =
      browserKind === 'edge'
        ? EDGE_STORE_URL
        : browserKind === 'firefox'
          ? FIREFOX_STORE_URL
          : CHROME_STORE_URL
    await openExternal(url)
    return `预览模式：已打开 ${browserKind} 官方商店${viaFixedLine ? '（固定专线）' : ''}`
  }
  return invoke<string>('open_browser_extension_store', {
    browserKind,
    viaFixedLine,
  })
}

export async function removeDirectDomains(domains: string[]): Promise<SmartRouterSettings> {
  if (!isTauri()) {
    const removeSet = new Set(domains.map((d) => d.trim().toLowerCase()).filter(Boolean))
    const cur = previewState.config.smartRouter ?? {
      enabled: true,
      listenPort: 18100,
      fallbackMode: 'upstreamOrDirect',
      allowWslDockerBridge: false,
      lanShare: false,
      bypassDomesticDirect: true,
      tunBypassDirect: true,
      directDomains: [],
    }
    const next: SmartRouterSettings = {
      ...cur,
      directDomains: (cur.directDomains ?? []).filter((d) => !removeSet.has(d.toLowerCase())),
    }
    previewState = {
      ...previewState,
      config: { ...previewState.config, smartRouter: next },
    }
    return next
  }
  return invoke<SmartRouterSettings>('remove_direct_domains', { domains })
}

export async function clearDirectDomains(): Promise<SmartRouterSettings> {
  if (!isTauri()) {
    const cur = previewState.config.smartRouter!
    const next: SmartRouterSettings = { ...cur, directDomains: [] }
    previewState = {
      ...previewState,
      config: { ...previewState.config, smartRouter: next },
    }
    return next
  }
  return invoke<SmartRouterSettings>('clear_direct_domains')
}
