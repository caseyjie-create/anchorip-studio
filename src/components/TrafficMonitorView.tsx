import {
  AlertTriangle,
  Activity,
  AppWindow,
  ArrowUpDown,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Disc,
  ExternalLink,
  Flame,
  Globe,
  Layers,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Stethoscope,
  Trash2,
  XCircle,
} from 'lucide-react'
import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import { CHROME_STORE_URL, EDGE_STORE_URL, FIREFOX_STORE_URL, auditProcessBypasses, openExternal, runDeepDoctor, verifyTargetRoute } from '../api'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from '../data/geo-places'
import { SITE_ROUTING_PRESETS, type SiteRoutingPreset } from '../data/routing-presets'
import { computeSafeParentDomain } from '../utils/rule-recorder'
import type {
  ConnectionRecord,
  DashboardState,
  DeepDoctorReport,
  FixedLineConfig,
  ProcessBypassAudit,
  RouteVerifyResult,
  StudioConfig,
  TrafficLedgerEntry,
} from '../types'
import { RuleRecorderModal } from './RuleRecorderModal'

type MonitorTab = 'trace' | 'bypass' | 'hogs' | 'matrix'
type TraceViewMode = 'list' | 'sites' | 'apps'
type TraceStatusFilter = 'all' | 'active' | 'closed' | 'issue'
type TraceSortKey = 'newest' | 'downSpeed' | 'upSpeed' | 'totalBytes'

const DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS = [
  'gvt1.com',
  'update.googleapis.com',
  'dl.google.com',
  'windowsupdate.com',
  'download.windowsupdate.com',
  'swcdn.apple.com',
  'updates-http.cdn-apple.com',
  'steamcontent.com',
]

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.au',
  'com.br',
  'com.hk',
  'com.sg',
  'com.tw',
  'com.my',
  'co.kr',
  'co.in',
  'com.mx',
])

const DEFAULT_PAC_HEAVY_BYPASS_DOMAINS = [
  'gvt1.com',
  'update.googleapis.com',
  'dl.google.com',
  'windowsupdate.com',
  'swcdn.apple.com',
]

const ALIAS_STOP_WORDS = new Set([
  'com',
  'net',
  'org',
  'app',
  'dev',
  'web',
  'api',
  'cdn',
  'ide',
  'shop',
  'seller',
  'admin',
  'studio',
  'cloud',
  'local',
  'chrome',
  'msedge',
  'firefox',
  'brave',
])

const BINARY_FILE_SUFFIX_RE = /\.(exe|dll|bat|cmd|ps1|msi|dmg|pkg|bin|sys|scr|vbs|appimage)$/i

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let acc = 0
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null
    const n = Number(p)
    if (n < 0 || n > 255) return null
    acc = ((acc << 8) | n) >>> 0
  }
  return acc
}

function isIpLiteralHost(rawHost: string): boolean {
  const clean = rawHost.trim().replace(/^\[|\]$/g, '')
  return ipv4ToUint32(clean) !== null || (clean.match(/:/g)?.length ?? 0) >= 2
}

function maskHostIfIp(rawHost: string, masked: boolean): string {
  if (!masked || !rawHost) return rawHost
  return isIpLiteralHost(rawHost) ? maskIpDisplay(rawHost, true) : rawHost
}

function maskViaUpstreamLabel(rawVia: string | null | undefined, masked: boolean): string {
  if (!rawVia) return ''
  if (!masked) return rawVia
  return maskTextIps(rawVia, true).replace(/:(\d{2,5})\b/g, ':••••')
}

function normalizeGuardHost(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ''
  let unbracketed = trimmed
  if (trimmed.startsWith('[')) {
    unbracketed = trimmed.slice(1).split(']')[0] ?? ''
  } else if (ipv4ToUint32(trimmed) !== null || (trimmed.match(/:/g)?.length ?? 0) >= 2) {
    unbracketed = trimmed
  } else {
    unbracketed = trimmed.split(':')[0] ?? trimmed
  }
  const lower = unbracketed.trim().replace(/\.+$/, '').toLowerCase()
  if (lower.startsWith('::ffff:')) {
    const tail = lower.slice(7)
    if (ipv4ToUint32(tail) !== null) return tail
  }
  return lower
}

function extractRootDomain(rawHost: string): string {
  const clean = normalizeGuardHost(rawHost)
  if (!clean || clean.startsWith('(') || ipv4ToUint32(clean) !== null || clean.includes(':')) {
    return clean
  }
  const parts = clean.split('.').filter(Boolean)
  if (parts.length <= 2) return clean
  const lastTwo = parts.slice(-2).join('.')
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.')
  }
  return lastTwo
}

function extractCandidateSearchDomain(rawQuery: string): string | null {
  const cleaned = rawQuery
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split(/[/?#\s]/)[0]
    ?.split(':')[0]
    ?.replace(/^\*\./, '')
    ?.replace(/^\.+|\.+$/g, '')
  if (!cleaned || !cleaned.includes('.') || cleaned.length > 253) return null
  if (!/^[a-z0-9.-]+$/.test(cleaned)) return null
  if (BINARY_FILE_SUFFIX_RE.test(cleaned)) return null
  const labels = cleaned.split('.')
  if (labels.some((l) => !l || l.length > 63 || l.startsWith('-') || l.endsWith('-'))) {
    return null
  }
  const lastLabel = labels[labels.length - 1] ?? ''
  if (/^\d+$/.test(lastLabel)) {
    return ipv4ToUint32(cleaned) !== null ? cleaned : null
  }
  if (lastLabel.length < 2) return null
  return cleaned
}

function normalizeGuardRule(raw: string): string {
  const trimmed = raw
    .trim()
    .replace(/^https?:\/\//i, '')
    .trim()
  if (!trimmed) return ''
  const slashIdx = trimmed.indexOf('/')
  if (slashIdx > 0) {
    const ipPart = trimmed.slice(0, slashIdx).trim()
    const prefixPart = trimmed.slice(slashIdx + 1).trim()
    if (!prefixPart.includes('/') && ipv4ToUint32(ipPart) !== null && /^\d+$/.test(prefixPart)) {
      const prefix = Number(prefixPart)
      if (prefix >= 0 && prefix <= 32) {
        return `${ipPart}/${prefix}`
      }
    }
  }
  const hostPart = trimmed.split('/')[0] ?? ''
  return normalizeGuardHost(hostPart)
    .replace(/^\*\./, '')
    .replace(/^\.+/, '')
}

function guardRuleMatchesHost(host: string, rule: string): boolean {
  if (!host || !rule) return false
  if (rule.includes('/')) {
    const [netStr, prefixStr] = rule.split('/')
    const netIp = ipv4ToUint32(netStr)
    const hostIp = ipv4ToUint32(host)
    const prefix = Number(prefixStr)
    if (netIp !== null && hostIp !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0
      return ((hostIp & mask) >>> 0) === ((netIp & mask) >>> 0)
    }
    return false
  }
  if (ipv4ToUint32(rule) !== null || rule.includes(':')) {
    return host === rule
  }
  return host === rule || host.endsWith(`.${rule}`)
}

function isLoopbackGuardHost(host: string): boolean {
  return (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === '::1' ||
    host.startsWith('127.')
  )
}

function isHostAllowedByDomainGuard(
  config: StudioConfig,
  line: FixedLineConfig | undefined,
  rawTargetHost: string,
): boolean {
  if (!config.domainGuardEnabled) return true
  const host = normalizeGuardHost(rawTargetHost)
  if (!host || isLoopbackGuardHost(host)) return true
  const guard = line?.domainGuard
  if (!guard) return true

  const cleanRules = (guard.rules ?? []).map(normalizeGuardRule).filter(Boolean)
  const matchesHeavy = () =>
    DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS.some((d) => guardRuleMatchesHost(host, d))

  if (guard.mode === 'off') {
    return !(guard.blockHeavyUpdates && matchesHeavy())
  }
  if (guard.mode === 'blacklist') {
    if (guard.blockHeavyUpdates && matchesHeavy()) return false
    return !cleanRules.some((r) => guardRuleMatchesHost(host, r))
  }
  if (cleanRules.length === 0) {
    return !(guard.blockHeavyUpdates && matchesHeavy())
  }
  if (cleanRules.some((r) => guardRuleMatchesHost(host, r))) {
    return true
  }
  return false
}

function formatBytes(n: number) {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

function formatDuration(startedAt: string, closedAt?: string | null): string {
  const start = new Date(startedAt).getTime()
  const end = closedAt ? new Date(closedAt).getTime() : Date.now()
  const ms = Math.max(0, end - start)
  if (ms < 1000) return `${ms}ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`
  return `${Math.round(ms / 60_000)}m`
}

function formatHopLabel(
  conn: ConnectionRecord,
  chainMode: string | undefined,
  localPort: number | undefined,
  masked: boolean,
  bi: (zh: string, en: string) => string,
): string {
  const portText = localPort ? `:${masked ? '••••' : localPort}` : ''
  if (conn.lineId === '__smart_direct_cn__' || conn.viaUpstream === 'direct-domestic') {
    return bi('🏠 本机宽带 · 国内直连', '🏠 Local Broadband · CN Direct')
  }
  if (conn.inboundProtocol === 'blocked') {
    return bi(`${portText} → 已熔断截断`, `${portText} → Blocked`)
  }
  if (conn.inboundProtocol === 'guard-blocked') {
    return bi(`${portText} → 域名防火墙拦截`, `${portText} → Guard Blocked`)
  }
  if (chainMode === 'direct') {
    return bi(`${portText} → 直连固定出口`, `${portText} → Direct`)
  }
  if (chainMode === 'jumpChain') {
    return bi(`${portText} → 跳板三跳`, `${portText} → 3-Hop Jump`)
  }
  if (conn.viaUpstream?.startsWith('backup:')) {
    return bi(`${portText} → 备用上游两跳`, `${portText} → Backup 2-Hop`)
  }
  return bi(`${portText} → 常规两跳`, `${portText} → 2-Hop Local`)
}

function maskTextIps(text: string | null | undefined, masked: boolean): string {
  return maskFreeTextIpsAndPorts(text, masked)
}

export function TrafficMonitorView({
  state,
  trafficSample,
  sitePresets = SITE_ROUTING_PRESETS,
  bi,
  busy,
  masked = false,
  onClearConnections,
  onCloseConnection,
  onCloseAllConnections,
  onResetTrafficLedger,
  onBatchUpsertPacRules,
  onAddBypassDomain,
  onBatchAddBypassDomains,
  onSyncLineWhitelist,
  onAllowDomainGuardHost,
  onBlockDomainGuardHost,
  onGoIsolatedWorkspaces,
  onProbeCoreSites,
  onCheckUpstream,
  onCopyText,
  onStartBrowserPairing,
  onGoBrowserRules,
  onGoAiApps,
  onLaunchAiClient,
}: {
  state: DashboardState
  trafficSample?: { elapsedMs: number }
  sitePresets?: SiteRoutingPreset[]
  bi: (zh: string, en: string) => string
  busy: string | null
  masked?: boolean
  onClearConnections: () => void
  onCloseConnection?: (connId: string) => Promise<void>
  onCloseAllConnections?: (lineId?: string | null) => Promise<void>
  onResetTrafficLedger?: (scope: 'daily' | 'all') => Promise<void>
  onBatchUpsertPacRules: (domains: string[], lineId: string, note?: string) => Promise<void>
  onAddBypassDomain: (domain: string) => Promise<void>
  onBatchAddBypassDomains?: (domains: string[]) => Promise<void>
  onSyncLineWhitelist?: (lineId: string, domains: string[]) => Promise<void>
  onAllowDomainGuardHost?: (lineId: string, host: string) => Promise<void>
  onBlockDomainGuardHost?: (lineId: string, host: string) => Promise<void>
  onGoIsolatedWorkspaces?: () => void
  onProbeCoreSites: (lineId: string, suite?: string) => void
  onCheckUpstream: () => void
  onCopyText: (text: string, label: string) => void
  onStartBrowserPairing?: () => void
  onGoBrowserRules?: () => void
  onGoAiApps?: () => void
  onLaunchAiClient?: (appId: string) => void
}) {
  const { config, snapshots, probes, connections, dailyTrafficBytes, trafficLedger } = state
  const [activeTab, setActiveTab] = useState<MonitorTab>('trace')
  const [viewMode, setViewMode] = useState<TraceViewMode>('list')
  const [statusFilter, setStatusFilter] = useState<TraceStatusFilter>('all')
  const [sortKey, setSortKey] = useState<TraceSortKey>('newest')
  const [lineFilter, setLineFilter] = useState<string>('all')
  const [search, setSearch] = useState<string>('')
  const [frozen, setFrozen] = useState<boolean>(false)
  const [frozenConns, setFrozenConns] = useState<ConnectionRecord[] | null>(null)
  const [expandedConnId, setExpandedConnId] = useState<string | null>(null)
  const [ledgerPeriod, setLedgerPeriod] = useState<'daily' | 'monthly'>('daily')
  const [recorderOpen, setRecorderOpen] = useState<boolean>(false)
  const [matrixSuite, setMatrixSuite] = useState<string>('core')
  const verifierBoxRef = useRef<HTMLElement | null>(null)

  // Live speed & 32-point dual bandwidth history
  const totalUp = useMemo(() => snapshots.reduce((s, x) => s + x.bytesUp, 0), [snapshots])
  const totalDown = useMemo(() => snapshots.reduce((s, x) => s + x.bytesDown, 0), [snapshots])
  const activeConns = useMemo(
    () => snapshots.reduce((s, x) => s + x.activeConnections, 0),
    [snapshots],
  )

  const prevRef = useRef<{ ts: number; up: number; down: number; lastRateSum: number } | null>(
    null,
  )
  const [rates, setRates] = useState<{ upBps: number; downBps: number }>({ upBps: 0, downBps: 0 })
  const [downSeries, setDownSeries] = useState<number[]>(() => [
    18, 26, 22, 34, 28, 42, 36, 31, 48, 40, 35, 44, 38, 52, 46, 41,
  ])
  const [upSeries, setUpSeries] = useState<number[]>(() => [
    5, 8, 7, 11, 9, 13, 12, 10, 15, 13, 11, 14, 12, 16, 15, 13,
  ])

  useEffect(() => {
    const now = Date.now()
    const prev = prevRef.current
    if (prev && trafficSample?.elapsedMs === 0) {
      setRates({ upBps: 0, downBps: 0 })
    } else if (prev && now > prev.ts) {
      if (!trafficSample && now - prev.ts < 800 && totalUp === prev.up && totalDown === prev.down) {
        return
      }
      const dt = Math.max(0.5, (trafficSample?.elapsedMs ?? now - prev.ts) / 1000)
      const upBps = Math.max(0, Math.round((totalUp - prev.up) / dt))
      const downBps = Math.max(0, Math.round((totalDown - prev.down) / dt))
      if (upBps + downBps > 0 || activeConns > 0 || prev.lastRateSum > 0) {
        setDownSeries((s) => [...s.slice(-31), downBps])
        setUpSeries((s) => [...s.slice(-31), upBps])
      }
      setRates({ upBps, downBps })
      prevRef.current = { ts: now, up: totalUp, down: totalDown, lastRateSum: upBps + downBps }
      return
    }
    prevRef.current = { ts: now, up: totalUp, down: totalDown, lastRateSum: 0 }
  }, [snapshots, totalUp, totalDown, activeConns, trafficSample])

  // "Am I walking the right IP?" 4-in-1 route verifier + OS process bypass auditor
  const [verifyDomain, setVerifyDomain] = useState<string>('claude.ai')
  const [verifyBusy, setVerifyBusy] = useState<boolean>(false)
  const [verifyResult, setVerifyResult] = useState<RouteVerifyResult | null>(null)
  const [auditBusy, setAuditBusy] = useState<boolean>(false)
  const [manualAudits, setManualAudits] = useState<ProcessBypassAudit[] | null>(null)
  const [doctorBusy, setDoctorBusy] = useState<boolean>(false)
  const [doctorReport, setDoctorReport] = useState<DeepDoctorReport | null>(null)
  useEffect(() => {
    setManualAudits(null)
  }, [state.bypassAudits])
  const bypassAudits = manualAudits ?? state.bypassAudits ?? []
  const bypassLeakTotal = useMemo(
    () => bypassAudits.reduce((sum, a) => sum + a.directBypassCount, 0),
    [bypassAudits],
  )

  const handleRunBypassAudit = async () => {
    setAuditBusy(true)
    try {
      const res = await auditProcessBypasses()
      setManualAudits(res)
    } catch {
      // Keep last known audits on transient OS inspection error
    } finally {
      setAuditBusy(false)
    }
  }

  const handleRunDeepDoctor = async () => {
    setDoctorBusy(true)
    try {
      const res = await runDeepDoctor()
      setDoctorReport(res)
    } catch {
      // Keep last known doctor report on transient error
    } finally {
      setDoctorBusy(false)
    }
  }

  const activeLines = useMemo(
    () => config.lines.filter((l) => !l.standby && l.localPort > 0),
    [config.lines],
  )

  const effectiveLineFilter = useMemo(
    () =>
      lineFilter !== 'all' &&
      (lineFilter === '__smart_direct_cn__' || activeLines.some((l) => l.id === lineFilter))
        ? lineFilter
        : 'all',
    [lineFilter, activeLines],
  )

  const activeVerifyLine =
    (effectiveLineFilter !== 'all'
      ? activeLines.find((l) => l.id === effectiveLineFilter)
      : null) ??
    activeLines[0] ??
    null
  const localApiPort = config.localApiPort || 18199
  const browserVerifyUrl = `http://127.0.0.1:${localApiPort}/verify${
    activeVerifyLine && activeVerifyLine.localPort > 0 ? `?port=${activeVerifyLine.localPort}` : ''
  }`

  const handleRunVerify = async (domainOverride?: string, scrollIntoView = false) => {
    const target = (domainOverride ?? verifyDomain).trim()
    if (!target) return
    if (domainOverride) setVerifyDomain(domainOverride)
    if (scrollIntoView) {
      verifierBoxRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    }
    setVerifyBusy(true)
    try {
      const res = await verifyTargetRoute(target, activeVerifyLine?.id ?? null)
      setVerifyResult(res)
    } catch {
      // Leave previous result intact on transient probe error
    } finally {
      setVerifyBusy(false)
    }
  }

  const displayedSource = frozen && frozenConns ? frozenConns : connections

  const lineScopedSource = useMemo(
    () =>
      effectiveLineFilter === 'all'
        ? displayedSource
        : effectiveLineFilter === '__smart_direct_cn__'
          ? displayedSource.filter(
              (c) => c.lineId === '__smart_direct_cn__' || c.viaUpstream === 'direct-domestic',
            )
          : displayedSource.filter((c) => c.lineId === effectiveLineFilter),
    [displayedSource, effectiveLineFilter],
  )

  const stats = useMemo(() => {
    let closed = 0
    let issues = 0
    let live = 0
    let clearable = 0
    for (const c of lineScopedSource) {
      const isIssue =
        Boolean(c.error) ||
        c.inboundProtocol === 'blocked' ||
        c.inboundProtocol === 'guard-blocked'
      if (!c.active) clearable += 1
      if (isIssue) issues += 1
      else if (c.active) live += 1
      else closed += 1
    }
    return { total: lineScopedSource.length, closed, issues, live, clearable }
  }, [lineScopedSource])

  const handleCloseSingleConn = async (connId: string) => {
    if (!onCloseConnection) return
    await onCloseConnection(connId)
    if (frozen) {
      const nowIso = new Date().toISOString()
      setFrozenConns((prev) =>
        prev
          ? prev.map((c) =>
              c.id === connId && c.active
                ? { ...c, active: false, upBps: 0, downBps: 0, closedAt: nowIso }
                : c,
            )
          : prev,
      )
    }
  }

  const handleCloseAllLiveConns = async () => {
    if (!onCloseAllConnections) return
    const scoped = effectiveLineFilter === 'all' ? null : effectiveLineFilter
    await onCloseAllConnections(scoped)
    if (frozen) {
      const nowIso = new Date().toISOString()
      setFrozenConns((prev) =>
        prev
          ? prev.map((c) =>
              c.active && (!scoped || c.lineId === scoped)
                ? { ...c, active: false, upBps: 0, downBps: 0, closedAt: nowIso }
                : c,
            )
          : prev,
      )
    }
  }

  const handleClearClosedConns = () => {
    onClearConnections()
    if (frozen) {
      setFrozenConns((prev) => (prev ? prev.filter((c) => c.active) : prev))
    }
  }

  // Expand search query across companion domains/CIDRs in matching site presets without polluting
  // short country-code or TLD queries (`us`, `co`, `de`, `jp`).
  const aliasSearchDomains = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q || q.length < 2) return []
    const candDom = extractCandidateSearchDomain(q)
    const aliases = new Set<string>()

    if (candDom) {
      for (const preset of sitePresets) {
        const hit = preset.domains.some((d) => {
          const norm = normalizeGuardRule(d)
          return (
            Boolean(norm) &&
            (guardRuleMatchesHost(candDom, norm) || guardRuleMatchesHost(norm, candDom))
          )
        })
        if (hit) {
          for (const d of preset.domains) {
            const norm = normalizeGuardRule(d)
            if (norm) aliases.add(norm)
          }
        }
      }
      return Array.from(aliases)
    }

    if (q.includes('.') || ALIAS_STOP_WORDS.has(q)) return []
    const hasCjk = /[\u4e00-\u9fff]/.test(q)
    const allowBareToken = hasCjk ? q.length >= 2 : q.length >= 4 || q === 'xai' || q === 'npm'
    if (!allowBareToken) return []

    for (const preset of sitePresets) {
      const hitZh = hasCjk && preset.nameZh.toLowerCase().includes(q)
      const enWords = preset.nameEn.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
      const hitEnWord = !hasCjk && enWords.some((w) => w.startsWith(q))
      const hitBaseLabel =
        !hasCjk &&
        preset.domains.some((d) => {
          if (d.includes('/')) return false
          const firstLabel = normalizeGuardRule(d).split('.')[0] ?? ''
          return firstLabel.length >= 3 && firstLabel.startsWith(q)
        })
      if (hitZh || hitEnWord || hitBaseLabel) {
        for (const d of preset.domains) {
          const norm = normalizeGuardRule(d)
          if (norm) aliases.add(norm)
        }
      }
    }
    return Array.from(aliases)
  }, [search, sitePresets])

  const filteredConns = useMemo(() => {
    const q = search.trim().toLowerCase()
    const matched = lineScopedSource.filter((c) => {
      const isIssue =
        Boolean(c.error) ||
        c.inboundProtocol === 'blocked' ||
        c.inboundProtocol === 'guard-blocked'
      if (statusFilter === 'active' && (!c.active || isIssue)) return false
      if (statusFilter === 'closed' && (c.active || isIssue)) return false
      if (statusFilter === 'issue' && !isIssue) return false
      if (q) {
        const p = probes[c.lineId]
        const hostLower = normalizeGuardHost(c.targetHost)
        const procLabel = c.clientProcess || 'local'
        const hay = `${procLabel} ${c.targetHost}:${c.targetPort} ${c.lineName} ${
          p?.exitIp ?? ''
        } ${p?.countryCode ?? ''} ${c.error ?? ''}`.toLowerCase()
        const hitLiteral = hay.includes(q)
        const hitAlias =
          !hitLiteral &&
          Boolean(hostLower) &&
          aliasSearchDomains.some((alias) => guardRuleMatchesHost(hostLower, alias))
        if (!hitLiteral && !hitAlias) return false
      }
      return true
    })

    if (sortKey === 'newest') return matched
    const copy = [...matched]
    if (sortKey === 'downSpeed') {
      copy.sort(
        (a, b) =>
          (b.downBps ?? 0) - (a.downBps ?? 0) || b.bytesDown - a.bytesDown,
      )
    } else if (sortKey === 'upSpeed') {
      copy.sort(
        (a, b) => (b.upBps ?? 0) - (a.upBps ?? 0) || b.bytesUp - a.bytesUp,
      )
    } else if (sortKey === 'totalBytes') {
      copy.sort((a, b) => b.bytesDown + b.bytesUp - (a.bytesDown + a.bytesUp))
    }
    return copy
  }, [lineScopedSource, statusFilter, search, probes, aliasSearchDomains, sortKey])

  // Map each domain to a clean site group (matching preset name + primary root domain)
  const siteGroups = useMemo(() => {
    const groups = new Map<
      string,
      {
        groupKey: string
        title: string
        isCustom?: boolean
        rootDomain: string
        hosts: Set<string>
        processes: Set<string>
        lineNames: Set<string>
        lineId: string
        liveCount: number
        totalCount: number
        blockedCount: number
        bytesUp: number
        bytesDown: number
        upBps: number
        downBps: number
        latestAt: string
      }
    >()

    for (const c of filteredConns) {
      const host = normalizeGuardHost(c.targetHost)
      const isSynthetic = !host || host.startsWith('(')
      const matchedPreset = !isSynthetic
        ? sitePresets.find((p) =>
            p.domains.some((d) => {
              const norm = normalizeGuardRule(d)
              return Boolean(norm) && guardRuleMatchesHost(host, norm)
            }),
          )
        : undefined
      const root = isSynthetic ? c.targetHost || '(blocked)' : extractRootDomain(host)
      const groupKey = isSynthetic
        ? 'synthetic:blocked'
        : matchedPreset
          ? `preset:${matchedPreset.id}`
          : `root:${root}`
      const title = isSynthetic
        ? bi('拦截 / 未完成握手连接', 'Blocked / Handshake Cut')
        : matchedPreset
          ? `${bi(matchedPreset.nameZh, matchedPreset.nameEn)} (${matchedPreset.domains[0] ?? root})`
          : maskHostIfIp(root, masked)
      const primaryRoot = matchedPreset?.domains[0] ?? root
      const isBlocked =
        c.inboundProtocol === 'blocked' || c.inboundProtocol === 'guard-blocked'

      const existing = groups.get(groupKey)
      if (existing) {
        if (!isSynthetic) existing.hosts.add(host)
        if (c.clientProcess) existing.processes.add(c.clientProcess)
        existing.lineNames.add(c.lineName)
        if (c.active && !isBlocked) existing.liveCount += 1
        existing.totalCount += 1
        if (isBlocked || c.error) existing.blockedCount += 1
        existing.bytesUp += c.bytesUp
        existing.bytesDown += c.bytesDown
        existing.upBps += c.upBps ?? 0
        existing.downBps += c.downBps ?? 0
        if (c.startedAt > existing.latestAt) existing.latestAt = c.startedAt
      } else {
        groups.set(groupKey, {
          groupKey,
          title,
          isCustom: Boolean(matchedPreset?.isCustom),
          rootDomain: primaryRoot,
          hosts: !isSynthetic ? new Set([host]) : new Set(),
          processes: c.clientProcess ? new Set([c.clientProcess]) : new Set(),
          lineNames: new Set([c.lineName]),
          lineId: c.lineId,
          liveCount: c.active && !isBlocked ? 1 : 0,
          totalCount: 1,
          blockedCount: isBlocked || c.error ? 1 : 0,
          bytesUp: c.bytesUp,
          bytesDown: c.bytesDown,
          upBps: c.upBps ?? 0,
          downBps: c.downBps ?? 0,
          latestAt: c.startedAt,
        })
      }
    }

    return Array.from(groups.values()).sort(
      (a, b) =>
        b.downBps + b.upBps - (a.downBps + a.upBps) ||
        b.liveCount - a.liveCount ||
        b.bytesDown + b.bytesUp - (a.bytesDown + a.bytesUp),
    )
  }, [filteredConns, sitePresets, bi, masked])

  // Group filtered connections by client application / process
  const appGroups = useMemo(() => {
    const groups = new Map<
      string,
      {
        processName: string
        hosts: Set<string>
        lineNames: Set<string>
        liveCount: number
        totalCount: number
        blockedCount: number
        bytesUp: number
        bytesDown: number
        upBps: number
        downBps: number
      }
    >()
    for (const c of filteredConns) {
      const proc = (c.clientProcess ?? 'local').trim() || 'local'
      const key = proc.toLowerCase()
      const host = normalizeGuardHost(c.targetHost)
      const isBlocked =
        c.inboundProtocol === 'blocked' || c.inboundProtocol === 'guard-blocked'
      const cur = groups.get(key)
      if (cur) {
        if (host && !host.startsWith('(')) cur.hosts.add(extractRootDomain(host))
        cur.lineNames.add(c.lineName)
        if (c.active && !isBlocked) cur.liveCount += 1
        cur.totalCount += 1
        if (isBlocked || c.error) cur.blockedCount += 1
        cur.bytesUp += c.bytesUp
        cur.bytesDown += c.bytesDown
        cur.upBps += c.upBps ?? 0
        cur.downBps += c.downBps ?? 0
      } else {
        groups.set(key, {
          processName: proc,
          hosts: host && !host.startsWith('(') ? new Set([extractRootDomain(host)]) : new Set(),
          lineNames: new Set([c.lineName]),
          liveCount: c.active && !isBlocked ? 1 : 0,
          totalCount: 1,
          blockedCount: isBlocked || c.error ? 1 : 0,
          bytesUp: c.bytesUp,
          bytesDown: c.bytesDown,
          upBps: c.upBps ?? 0,
          downBps: c.downBps ?? 0,
        })
      }
    }
    return Array.from(groups.values()).sort(
      (a, b) =>
        b.downBps + b.upBps - (a.downBps + a.upBps) ||
        b.liveCount - a.liveCount ||
        b.bytesDown + b.bytesUp - (a.bytesDown + a.bytesUp),
    )
  }, [filteredConns])

  const toggleFreeze = () => {
    if (frozen) {
      setFrozen(false)
      setFrozenConns(null)
    } else {
      setFrozen(true)
      setFrozenConns(connections)
    }
  }

  const lineById = useMemo(
    () => new Map(config.lines.map((l) => [l.id, l] as const)),
    [config.lines],
  )

  const activeSnapshots = useMemo(
    () =>
      snapshots.filter((s) => {
        const l = lineById.get(s.lineId)
        return s.localPort > 0 && !l?.standby
      }),
    [snapshots, lineById],
  )

  const effectiveBypassRules = useMemo(() => {
    const out = new Set<string>()
    if (config.bypassHeavyDomains !== false) {
      for (const d of DEFAULT_PAC_HEAVY_BYPASS_DOMAINS) out.add(d)
    }
    for (const raw of config.bypassDomains ?? []) {
      const norm = normalizeGuardRule(raw)
      if (norm) out.add(norm)
    }
    return Array.from(out)
  }, [config.bypassDomains, config.bypassHeavyDomains])

  const enabledPacRulesNormalized = useMemo(
    () =>
      config.pacRules
        .filter((r) => r.enabled)
        .map((r) => ({ rule: r, norm: normalizeGuardRule(r.domain) }))
        .filter((x) => Boolean(x.norm)),
    [config.pacRules],
  )

  const enabledPacDomains = useMemo(
    () => enabledPacRulesNormalized.map((x) => x.norm),
    [enabledPacRulesNormalized],
  )

  // Persistent Daily / Monthly Traffic Ledger (with graceful fallback to live connections)
  const activeLedgerPeriod =
    ledgerPeriod === 'daily' ? trafficLedger?.daily : trafficLedger?.monthly

  const fallbackTopDomains: TrafficLedgerEntry[] = useMemo(() => {
    const byHost = new Map<string, TrafficLedgerEntry>()
    for (const c of connections) {
      if (
        !c.targetHost ||
        c.targetHost.startsWith('(') ||
        c.inboundProtocol === 'blocked' ||
        c.inboundProtocol === 'guard-blocked'
      )
        continue
      const host = normalizeGuardHost(c.targetHost)
      if (!host) continue
      const cur = byHost.get(host)
      if (cur) {
        cur.bytesUp += c.bytesUp
        cur.bytesDown += c.bytesDown
        cur.totalBytes += c.bytesDown + c.bytesUp
        cur.connections += 1
      } else {
        byHost.set(host, {
          key: host,
          label: host,
          bytesUp: c.bytesUp,
          bytesDown: c.bytesDown,
          totalBytes: c.bytesDown + c.bytesUp,
          connections: 1,
        })
      }
    }
    return Array.from(byHost.values())
      .sort((a, b) => b.totalBytes - a.totalBytes)
      .slice(0, 15)
  }, [connections])

  const ledgerTopDomains = activeLedgerPeriod?.topDomains ?? fallbackTopDomains
  const ledgerTopProcesses = activeLedgerPeriod?.topProcesses ?? []
  const ledgerByLine = activeLedgerPeriod?.byLine ?? []

  // Diagnostic helper when user searches for a domain (like `x.com`) and sees 0 gateway records
  const searchedDomainDiag = useMemo(() => {
    const candidate = extractCandidateSearchDomain(search)
    if (!candidate) return null
    const matchesOwnExit =
      Object.values(probes).some((p) => p?.exitIp?.toLowerCase() === candidate) ||
      config.lines.some((l) => l.lockedIp?.toLowerCase() === candidate)
    if (matchesOwnExit) return null

    const isBypassed = effectiveBypassRules.some((d) => guardRuleMatchesHost(candidate, d))
    const matchedPac = enabledPacRulesNormalized.find(({ norm }) =>
      guardRuleMatchesHost(candidate, norm),
    )?.rule
    const boundLine = matchedPac ? lineById.get(matchedPac.lineId) : undefined
    const matchedPreset = sitePresets.find((p) =>
      p.domains.some((d) => {
        const norm = normalizeGuardRule(d)
        return Boolean(norm) && guardRuleMatchesHost(candidate, norm)
      }),
    )
    return {
      domain: candidate,
      displayDomain: maskHostIfIp(candidate, masked),
      isBypassed,
      matchedPac,
      boundLine,
      presetDomains: matchedPreset
        ? matchedPreset.domains
        : [candidate, extractRootDomain(candidate)].filter(
            (v, i, arr) => Boolean(v) && arr.indexOf(v) === i,
          ),
      presetLabel: matchedPreset
        ? bi(matchedPreset.nameZh, matchedPreset.nameEn)
        : maskHostIfIp(candidate, masked),
    }
  }, [
    search,
    probes,
    config.lines,
    effectiveBypassRules,
    enabledPacRulesNormalized,
    lineById,
    sitePresets,
    masked,
    bi,
  ])

  // Per-platform block / reachability / streaming-unlock matrix (scoped to selected line or all lines)
  const platformMatrix = useMemo(() => {
    const tierSeverity: Record<string, number> = {
      full: 1,
      challenged: 2,
      originals_only: 3,
      region_blocked: 4,
      blocked: 5,
    }
    const map = new Map<
      string,
      {
        id: string
        name: string
        total: number
        reachable: number
        challenge: number
        blocked: number
        latSum: number
        latCnt: number
        regions: Set<string>
        unlockTier: string | null
      }
    >()
    const probeSets =
      lineFilter !== 'all' && state.config.lines.some((l) => l.id === lineFilter)
        ? [state.siteProbes?.[lineFilter] ?? []]
        : Object.values(state.siteProbes ?? {})
    for (const results of probeSets) {
      for (const s of results) {
        const cur = map.get(s.id) ?? {
          id: s.id,
          name: s.name,
          total: 0,
          reachable: 0,
          challenge: 0,
          blocked: 0,
          latSum: 0,
          latCnt: 0,
          regions: new Set<string>(),
          unlockTier: null,
        }
        cur.total += 1
        if (s.status === 'reachable') cur.reachable += 1
        else if (s.status === 'challenge') cur.challenge += 1
        else cur.blocked += 1
        if (s.latencyMs != null) {
          cur.latSum += s.latencyMs
          cur.latCnt += 1
        }
        if (s.region) cur.regions.add(s.region)
        if (s.unlockTier) {
          const prevSev = cur.unlockTier ? (tierSeverity[cur.unlockTier] ?? 0) : 0
          const nextSev = tierSeverity[s.unlockTier] ?? 0
          if (!cur.unlockTier || nextSev >= prevSev) {
            cur.unlockTier = s.unlockTier
          }
        }
        map.set(s.id, cur)
      }
    }
    return Array.from(map.values())
  }, [state.siteProbes, state.config.lines, lineFilter])

  return (
    <div className="stack">
      {/* Top 60/40 Telemetry & Route Verifier Deck */}
      <div className="grid-60-40">
        <section className="gh-box">
          <div className="gh-box-header">
            <h3 className="gh-box-title">
              <ArrowUpDown size={14} color="var(--gh-accent)" />
              {bi('实时带宽与各专线分布', 'Live Bandwidth & Line Distribution')}
            </h3>
            <div className="row-actions" style={{ gap: 10, fontSize: 11.5 }}>
              <span className="mono" style={{ color: 'var(--gh-accent)', fontWeight: 650 }}>
                ↓ {formatBytes(rates.downBps)}/s
              </span>
              <span className="mono" style={{ color: 'var(--gh-success-fg)', fontWeight: 650 }}>
                ↑ {formatBytes(rates.upBps)}/s
              </span>
              <span className="mono muted">
                {bi('累计', 'Total')} {formatBytes(totalDown + totalUp)}
              </span>
            </div>
          </div>

          <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {/* Dual-Curve SVG Sparkline */}
            <div
              style={{
                height: 76,
                borderRadius: 9,
                background: 'var(--gh-subtle)',
                border: '1px solid var(--gh-border-muted)',
                padding: '6px 8px',
              }}
            >
              {(() => {
                const maxVal = Math.max(10, ...downSeries, ...upSeries)
                const toPoints = (arr: number[]) =>
                  arr
                    .map((v, i) => {
                      const x = (i / Math.max(1, arr.length - 1)) * 100
                      const y = 34 - (v / maxVal) * 28
                      return `${x.toFixed(1)},${y.toFixed(1)}`
                    })
                    .join(' ')
                const downPoly = toPoints(downSeries)
                const upPoly = toPoints(upSeries)
                return (
                  <svg
                    viewBox="0 0 100 38"
                    preserveAspectRatio="none"
                    style={{ width: '100%', height: '100%', display: 'block' }}
                  >
                    <polygon points={`0,36 ${downPoly} 100,36`} fill="rgba(37, 99, 235, 0.14)" />
                    <polyline
                      points={downPoly}
                      fill="none"
                      stroke="var(--gh-accent)"
                      strokeWidth="1.7"
                      vectorEffect="non-scaling-stroke"
                    />
                    <polyline
                      points={upPoly}
                      fill="none"
                      stroke="var(--gh-success-fg)"
                      strokeWidth="1.4"
                      strokeDasharray="3 2"
                      vectorEffect="non-scaling-stroke"
                    />
                  </svg>
                )
              })()}
            </div>

            {/* 2-Col Clickable Line Traffic Mini-Cards */}
            {activeSnapshots.length === 0 ? (
              <div className="muted" style={{ fontSize: 12 }}>
                {bi('尚未监听固定 IP 端口。', 'No active fixed IP listeners.')}
              </div>
            ) : (
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
                  gap: 8,
                  maxHeight: 136,
                  overflowY: 'auto',
                }}
              >
                {activeSnapshots.map((s) => {
                  const line = lineById.get(s.lineId)
                  const p = probes[s.lineId]
                  const dailyBytes = dailyTrafficBytes?.[s.lineId] ?? s.bytesDown + s.bytesUp
                  const dailyMb = dailyBytes / (1024 * 1024)
                  const limitMb = line?.dailyTrafficLimitMb ?? null
                  const grand = Math.max(1, totalDown + totalUp)
                  const pct = limitMb
                    ? Math.min(100, Math.round((dailyMb / Math.max(1, limitMb)) * 100))
                    : Math.min(100, Math.max(5, Math.round(((s.bytesDown + s.bytesUp) / grand) * 100)))
                  const selected = effectiveLineFilter === s.lineId
                  return (
                    <button
                      key={s.lineId}
                      type="button"
                      onClick={() => setLineFilter(selected ? 'all' : s.lineId)}
                      style={{
                        border: `1px solid ${selected ? 'var(--gh-accent)' : 'var(--gh-border-muted)'}`,
                        background: selected ? 'var(--gh-accent-subtle)' : 'var(--gh-subtle)',
                        borderRadius: 9,
                        padding: '8px 10px',
                        cursor: 'pointer',
                        textAlign: 'left',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 5,
                        color: 'inherit',
                        minWidth: 0,
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 6,
                          fontSize: 12,
                        }}
                      >
                        <span
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: 6,
                            minWidth: 0,
                            overflow: 'hidden',
                          }}
                        >
                          <span
                            className={`dot ${
                              s.gateState === 'active'
                                ? 'dot-ok'
                                : s.gateState === 'verifying'
                                  ? 'dot-warn'
                                  : 'dot-danger'
                            }`}
                          />
                          <strong
                            style={{
                              whiteSpace: 'nowrap',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                            }}
                          >
                            {maskTextIps(s.lineName, masked)}
                          </strong>
                        </span>
                        <span className="mono muted" style={{ fontSize: 10.5, whiteSpace: 'nowrap' }}>
                          {limitMb
                            ? `${dailyMb.toFixed(1)}/${limitMb}M`
                            : formatBytes(s.bytesDown + s.bytesUp)}
                        </span>
                      </div>
                      <div
                        className="mono muted"
                        style={{
                          fontSize: 10.5,
                          display: 'flex',
                          justifyContent: 'space-between',
                          gap: 6,
                        }}
                      >
                        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          :{masked ? '••••' : s.localPort} → {maskIpDisplay(p?.exitIp, masked)}
                          {p?.countryCode ? ` [${p.countryCode}]` : ''}
                        </span>
                        {s.activeConnections > 0 && (
                          <span style={{ color: 'var(--gh-success-fg)', whiteSpace: 'nowrap' }}>
                            {s.activeConnections} {bi('活跃', 'live')}
                          </span>
                        )}
                      </div>
                      <div className="budget-bar-track">
                        <div
                          className="budget-bar-fill"
                          style={{
                            width: `${pct}%`,
                            background:
                              s.gateState === 'verifying'
                                ? 'var(--gh-warn-fg)'
                                : s.gateState !== 'active'
                                  ? 'var(--gh-danger-fg)'
                                  : limitMb && pct >= 90
                                    ? 'var(--gh-warn-fg)'
                                    : undefined,
                          }}
                        />
                      </div>
                    </button>
                  )
                })}
              </div>
            )}
          </div>
        </section>

        <section className="gh-box" ref={verifierBoxRef}>
          <div className="gh-box-header">
            <h3 className="gh-box-title">
              <CheckCircle2 size={14} color="var(--gh-success-fg)" />
              {bi('「我有没有走对 IP？」走流核验', '"Am I On The Right IP?" Verifier')}
            </h3>
            <div className="row-actions-nowrap" style={{ gap: 5 }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void openExternal(browserVerifyUrl)}
              >
                <ExternalLink size={11} />
                {bi('浏览器自检', 'Browser')}
              </button>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() =>
                  onCopyText(
                    browserVerifyUrl,
                    bi('已复制自检页网址，可粘贴到任意隔离或指纹浏览器打开验证', 'Copied browser verify URL'),
                  )
                }
                title={bi('复制自检页网址', 'Copy verify URL')}
              >
                <Copy size={11} />
              </button>
            </div>
          </div>

          <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
              {['claude.ai', 'chatgpt.com', 'x.com', 'tiktok.com', 'amazon.com', 'stripe.com'].map(
                (d) => (
                  <button
                    key={d}
                    type="button"
                    className="btn btn-sm"
                    style={{ height: 24, padding: '0 8px', fontSize: 11 }}
                    disabled={verifyBusy}
                    onClick={() => void handleRunVerify(d)}
                  >
                    {d}
                  </button>
                ),
              )}
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto', gap: 8 }}>
              <input
                className="input mono"
                value={verifyDomain}
                onChange={(e) => setVerifyDomain(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleRunVerify()
                }}
                placeholder={bi('输入任意域名或网址，如 x.com / claude.ai', 'Enter domain, e.g. x.com')}
              />
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={verifyBusy || !verifyDomain.trim()}
                onClick={() => void handleRunVerify()}
              >
                <ShieldCheck size={13} />
                {verifyBusy ? bi('核验中…', 'Verifying…') : bi('立即核验', 'Verify')}
              </button>
            </div>

            {verifyResult ? (
              <div
                style={{
                  borderRadius: 9,
                  padding: '10px 12px',
                  fontSize: 12,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                  background:
                    verifyResult.matchesExpectedExit && verifyResult.pacMatched
                      ? 'var(--gh-success-tint)'
                      : !verifyResult.matchesExpectedExit
                        ? 'var(--gh-danger-bg)'
                        : 'var(--gh-warn-bg)',
                  border: `1px solid ${
                    verifyResult.matchesExpectedExit && verifyResult.pacMatched
                      ? 'var(--gh-success-border)'
                      : !verifyResult.matchesExpectedExit
                        ? 'var(--gh-danger-border)'
                        : 'var(--gh-warn-border)'
                  }`,
                }}
              >
                <div style={{ fontWeight: 650, color: 'var(--gh-fg)' }}>
                  {bi('zh', 'en') === 'en'
                    ? verifyResult.bypassed
                      ? `⚡ Direct Bypass: "${maskHostIfIp(verifyResult.targetHost, masked)}" matched data-saver rule (${verifyResult.matchedBypassDomain ?? 'bypass'})`
                      : !verifyResult.pacMatched
                        ? `⚠️ Unbound: "${maskHostIfIp(verifyResult.targetHost, masked)}" is not in your Fixed-IP PAC rules yet`
                        : verifyResult.matchesExpectedExit && verifyResult.observedExitIp
                          ? `✅ Verified: "${maskHostIfIp(verifyResult.targetHost, masked)}" routes via fixed exit ${maskIpDisplay(verifyResult.observedExitIp, masked)}`
                          : !verifyResult.observedExitIp
                            ? `🔴 Fail-Closed / Offline: "${maskHostIfIp(verifyResult.targetHost, masked)}" did not connect through the bound port`
                            : maskTextIps(verifyResult.verdict, masked)
                    : maskTextIps(verifyResult.verdict, masked)}
                </div>
                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                    gap: 6,
                    fontSize: 11,
                  }}
                >
                  <div className="mono muted">
                    ① {bi('规则', 'Rule')}:{' '}
                    <strong style={{ color: 'var(--gh-fg)' }}>
                      {verifyResult.bypassed
                        ? bi(`省流直连 (${verifyResult.matchedBypassDomain})`, `Bypassed`)
                        : verifyResult.pacMatched
                          ? bi(`已绑定 (${verifyResult.matchedRuleDomain})`, `Bound`)
                          : bi('未进 PAC 名单', 'Unbound')}
                    </strong>
                  </div>
                  <div className="mono muted">
                    ② {bi('远端实测', 'Remote Exit')}:{' '}
                    <strong
                      style={{
                        color: verifyResult.matchesExpectedExit
                          ? 'var(--gh-success-fg)'
                          : 'var(--gh-danger-fg)',
                      }}
                    >
                      {verifyResult.observedExitIp
                        ? `${maskIpDisplay(verifyResult.observedExitIp, masked)} (${verifyResult.latencyMs ?? 0}ms${verifyResult.witnessConsistent === false ? bi(' · 多源分歧!', ' · Witness Mismatch!') : ''})`
                        : bi('未连出', 'Failed')}
                    </strong>
                  </div>
                  <div className="mono muted">
                    ③ {bi('60秒真走流', '60s Gateway Hits')}:{' '}
                    <strong
                      style={{
                        color:
                          (verifyResult.recentGatewayHits60s ?? 0) > 0
                            ? 'var(--gh-success-fg)'
                            : 'var(--gh-fg)',
                      }}
                    >
                      {(verifyResult.recentGatewayHits60s ?? 0) > 0
                        ? bi(
                            `${verifyResult.recentGatewayHits60s} 条 (${(verifyResult.recentProcesses ?? []).join(', ') || 'local'})`,
                            `${verifyResult.recentGatewayHits60s} hits`,
                          )
                        : bi('近 60 秒 0 连接（刷新目标页后复测）', '0 hits in 60s')}
                    </strong>
                  </div>
                  <div className="mono muted">
                    ④ {bi('旁路审计', 'OS Bypass')}:{' '}
                    <strong
                      style={{
                        color:
                          (verifyResult.bypassLeakCount ?? 0) > 0
                            ? 'var(--gh-danger-fg)'
                            : 'var(--gh-fg)',
                      }}
                    >
                      {bi('zh', 'en') === 'en'
                        ? (verifyResult.bypassLeakCount ?? 0) > 0
                          ? `${verifyResult.bypassLeakCount} Leak(s) Detected!`
                          : '0 Leaks'
                        : maskTextIps(verifyResult.bypassSummary, masked) || '0 旁路泄漏'}
                    </strong>
                  </div>
                </div>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                    flexWrap: 'wrap',
                  }}
                >
                  <span className="mono muted" style={{ fontSize: 11 }}>
                    {bi(
                      `端口 :${masked ? '••••' : verifyResult.localPort ?? '—'} · 哨兵新鲜度 ${verifyResult.probeAgeSecs != null ? `${verifyResult.probeAgeSecs}s` : '—'}`,
                      `Port :${masked ? '••••' : verifyResult.localPort ?? '—'} · Age ${verifyResult.probeAgeSecs != null ? `${verifyResult.probeAgeSecs}s` : '—'}`,
                    )}
                  </span>
                  {!verifyResult.pacMatched && !verifyResult.bypassed && verifyResult.lineId && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() =>
                        void onBatchUpsertPacRules(
                          [verifyResult.targetHost],
                          verifyResult.lineId!,
                          verifyResult.targetHost,
                        ).then(() => handleRunVerify(verifyResult.targetHost))
                      }
                    >
                      <Plus size={11} />
                      {bi(
                        `绑定 ${maskHostIfIp(verifyResult.targetHost, masked)}`,
                        `Bind ${maskHostIfIp(verifyResult.targetHost, masked)}`,
                      )}
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <div
                style={{
                  borderRadius: 9,
                  padding: '10px 12px',
                  fontSize: 12,
                  background: 'var(--gh-subtle)',
                  border: '1px solid var(--gh-border-muted)',
                  color: 'var(--gh-fg-muted)',
                }}
              >
                {bi(
                  '点击上方快捷域名或输入目标网站（如 x.com），实时核验 ① PAC 分流是否命中 ② 远端实测公网出口 IP 是否与锁定基线一致 ③ 近 60 秒是否有真实请求进入专线端口。',
                  'Pick or enter a host to verify PAC rule match, live public exit IP, and real 60s gateway traffic hits.',
                )}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Bypassing Running App Alert Strip (explains why e.g. Antigravity isn't showing traffic) */}
      {(() => {
        const bypassing = (state.runningAppRadar ?? []).filter(
          (i) => i.status === 'bypassing',
        )
        if (bypassing.length === 0) return null
        return (
          <div
            className="gh-callout gh-callout-warn"
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              flexWrap: 'wrap',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
              <AlertTriangle size={14} style={{ flexShrink: 0 }} />
              <span>
                {bi(
                  `实时雷达提醒：检测到 ${bypassing.map((b) => b.displayName).join('、')} 正在运行但未经过 AnchorIP 专线，因此不会出现在下方连接表中。`,
                  `Live Radar: ${bypassing.map((b) => b.displayName).join(', ')} are running directly without routing through AnchorIP.`,
                )}
              </span>
            </div>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {bypassing.some((b) => b.category === 'browser') && onStartBrowserPairing && (
                <button
                  type="button"
                  className="btn btn-emerald btn-sm"
                  onClick={onStartBrowserPairing}
                >
                  {bi('⚡ 一键配对浏览器扩展', 'Pair Browser Extension')}
                </button>
              )}
              {(() => {
                const launchableBypass = bypassing.find(
                  (b) => b.category !== 'browser' && b.canLaunchFixedIp !== false,
                )
                return launchableBypass && onLaunchAiClient ? (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => onLaunchAiClient(launchableBypass.appId)}
                  >
                    {bi('退出后用固定 IP 启动', 'Quit & Launch Fixed IP')}
                  </button>
                ) : onGoAiApps ? (
                  <button type="button" className="btn btn-sm" onClick={onGoAiApps}>
                    {bi('前往 AI 客户端接管 →', 'Open AI Clients →')}
                  </button>
                ) : null
              })()}
            </div>
          </div>
        )
      })()}

      {/* Unified 4-Tab Telemetry Workbench */}
      <section className="gh-box">
        <div className="gh-box-header" style={{ paddingTop: 0, paddingBottom: 0 }}>
          <div className="gh-underline-tabs" style={{ borderBottom: 'none' }}>
            <button
              type="button"
              className={`gh-underline-tab ${activeTab === 'trace' ? 'active' : ''}`}
              onClick={() => setActiveTab('trace')}
            >
              <Activity size={13} />
              <span>{bi('实时连接监控', 'Live Connections')}</span>
              <span className="gh-counter">{filteredConns.length}</span>
            </button>
            <button
              type="button"
              className={`gh-underline-tab ${activeTab === 'bypass' ? 'active' : ''}`}
              onClick={() => setActiveTab('bypass')}
            >
              {bypassLeakTotal > 0 ? (
                <ShieldAlert size={13} color="var(--gh-danger-fg)" />
              ) : (
                <ShieldCheck size={13} color="var(--gh-success-fg)" />
              )}
              <span>{bi('OS 进程旁路审计', 'Process Bypass Audit')}</span>
              <span
                className="gh-counter"
                style={
                  bypassLeakTotal > 0
                    ? { background: 'var(--gh-danger-bg)', color: 'var(--gh-danger-fg)' }
                    : undefined
                }
              >
                {bypassLeakTotal > 0 ? `${bypassLeakTotal}!` : bypassAudits.length}
              </span>
            </button>
            <button
              type="button"
              className={`gh-underline-tab ${activeTab === 'hogs' ? 'active' : ''}`}
              onClick={() => setActiveTab('hogs')}
            >
              <Flame size={13} />
              <span>{bi('日/月流量账本', 'Traffic Ledger')}</span>
              <span className="gh-counter">{ledgerTopDomains.length}</span>
            </button>
            <button
              type="button"
              className={`gh-underline-tab ${activeTab === 'matrix' ? 'active' : ''}`}
              onClick={() => setActiveTab('matrix')}
            >
              <Globe size={13} />
              <span>{bi('平台直通健康矩阵', 'Platform Matrix')}</span>
              <span className="gh-counter">{platformMatrix.length}</span>
            </button>
          </div>

          <div className="row-actions" style={{ padding: '8px 0', minWidth: 0, maxWidth: '100%' }}>
            {activeTab === 'trace' && (
              <>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setRecorderOpen(true)}
                  title={bi(
                    '打开实时域名规则录制器，自动捕获并分类网站全部伴生域名与 CDN',
                    'Open Live Rule Recorder to auto-capture & classify companion domains',
                  )}
                >
                  <Disc size={11} color="var(--gh-danger-fg)" />
                  {bi('规则录制器', 'Rule Recorder')}
                </button>
                {frozen && (
                  <span className="gh-label gh-label-warn">{bi('已冻结滚动', 'Frozen')}</span>
                )}
                <button
                  type="button"
                  className={`btn btn-sm ${frozen ? 'btn-accent' : ''}`}
                  onClick={toggleFreeze}
                >
                  {frozen ? <Play size={11} /> : <Pause size={11} />}
                  {frozen ? bi('恢复', 'Resume') : bi('暂停', 'Pause')}
                </button>
                {onCloseAllConnections && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy !== null || stats.live === 0}
                    onClick={() => void handleCloseAllLiveConns()}
                    title={bi(
                      '立即断开当前筛选范围中的活跃连接（专线端口保持正常监听）',
                      'Close all active connections without stopping listeners',
                    )}
                  >
                    <XCircle size={11} />
                    {bi(`断开活跃 (${stats.live})`, `Close Live (${stats.live})`)}
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy !== null}
                  onClick={onCheckUpstream}
                >
                  <RefreshCw size={11} />
                  {bi('复检上游', 'Check Gateway')}
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  disabled={busy !== null || stats.clearable === 0}
                  onClick={handleClearClosedConns}
                >
                  <Trash2 size={11} />
                  {bi('清空已结束', 'Clear Closed')}
                </button>
              </>
            )}

            {activeTab === 'bypass' && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={auditBusy}
                onClick={() => void handleRunBypassAudit()}
              >
                <RefreshCw size={11} />
                {auditBusy ? bi('只读审计中…', 'Auditing…') : bi('立即 OS 级只读审计', 'Run OS Audit Now')}
              </button>
            )}

            {activeTab === 'hogs' && (
              <div className="row-actions-nowrap" style={{ gap: 6 }}>
                <div className="segmented" role="group">
                  <button
                    type="button"
                    aria-pressed={ledgerPeriod === 'daily'}
                    onClick={() => setLedgerPeriod('daily')}
                  >
                    {bi('今日账本', 'Today')}
                  </button>
                  <button
                    type="button"
                    aria-pressed={ledgerPeriod === 'monthly'}
                    onClick={() => setLedgerPeriod('monthly')}
                  >
                    {bi('本月账本', 'This Month')}
                  </button>
                </div>
                {onResetTrafficLedger && (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      disabled={busy !== null}
                      onClick={() => void onResetTrafficLedger('daily')}
                    >
                      {bi('清零今日', 'Reset Day')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      disabled={busy !== null}
                      onClick={() => void onResetTrafficLedger('all')}
                    >
                      <Trash2 size={11} />
                      {bi('清零全部', 'Reset All')}
                    </button>
                  </>
                )}
              </div>
            )}

            {activeTab === 'matrix' && activeVerifyLine && (
              <>
                {activeLines.length > 1 && (
                  <select
                    className="select"
                    style={{ width: 'auto', maxWidth: '100%', minWidth: 0, minHeight: 26, padding: '1px 8px', fontSize: 11.5 }}
                    value={
                      effectiveLineFilter === '__smart_direct_cn__' ||
                      effectiveLineFilter === '__smart_fallback__'
                        ? 'all'
                        : effectiveLineFilter
                    }
                    onChange={(e) => setLineFilter(e.target.value)}
                  >
                    <option value="all">{bi('全部专线汇总', 'All Lines Summary')}</option>
                    {activeLines.map((l) => (
                      <option key={l.id} value={l.id}>
                        :{masked ? '••••' : l.localPort} · {maskTextIps(l.name, masked)}
                      </option>
                    ))}
                  </select>
                )}
                <select
                  className="select"
                  style={{ width: 'auto', minHeight: 26, padding: '1px 8px', fontSize: 11.5 }}
                  value={matrixSuite}
                  onChange={(e) => setMatrixSuite(e.target.value)}
                >
                  <option value="core">{bi('核心 6 站', 'Core 6')}</option>
                  <option value="ai">{bi('AI 套件', 'AI Suite')}</option>
                  <option value="social">{bi('社媒矩阵', 'Social')}</option>
                  <option value="streaming">{bi('流媒体与地区解锁', 'Streaming Unlock')}</option>
                  <option value="ecommerce">{bi('跨境电商', 'E-Commerce')}</option>
                  <option value="finance">{bi('金融收款', 'Finance')}</option>
                  <option value="all_deep">{bi('全量 22 站深度体检', 'All 22 Deep')}</option>
                </select>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busy !== null}
                  onClick={() => onProbeCoreSites(activeVerifyLine.id, matrixSuite)}
                >
                  <RefreshCw size={11} />
                  {busy === `sites:${activeVerifyLine.id}`
                    ? bi('拨测中…', 'Probing…')
                    : bi('一键拨测', 'Run Check')}
                </button>
              </>
            )}
          </div>
        </div>

        {/* TAB 1: Live Connection Trace */}
        {activeTab === 'trace' && (
          <>
            <div
              style={{
                padding: '9px 16px',
                borderBottom: '1px solid var(--gh-border-muted)',
                background: 'var(--gh-subtle)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                flexWrap: 'wrap',
              }}
            >
              <div className="row-actions" style={{ gap: 8, flexWrap: 'wrap' }}>
                <div className="segmented" role="group">
                  <button
                    type="button"
                    aria-pressed={statusFilter === 'all'}
                    onClick={() => setStatusFilter('all')}
                  >
                    {bi(`全部 (${stats.total})`, `All (${stats.total})`)}
                  </button>
                  <button
                    type="button"
                    aria-pressed={statusFilter === 'active'}
                    onClick={() => setStatusFilter('active')}
                  >
                    <span className="dot dot-ok" />
                    {bi(`活跃中 (${stats.live})`, `Active (${stats.live})`)}
                  </button>
                  <button
                    type="button"
                    aria-pressed={statusFilter === 'closed'}
                    onClick={() => setStatusFilter('closed')}
                  >
                    {bi(`已结束 (${stats.closed})`, `Closed (${stats.closed})`)}
                  </button>
                  <button
                    type="button"
                    aria-pressed={statusFilter === 'issue'}
                    onClick={() => setStatusFilter('issue')}
                  >
                    <span className="dot dot-danger" />
                    {bi(`拦截/异常 (${stats.issues})`, `Blocked (${stats.issues})`)}
                  </button>
                </div>

                <div className="segmented" role="group">
                  <button
                    type="button"
                    aria-pressed={viewMode === 'list'}
                    onClick={() => setViewMode('list')}
                  >
                    {bi('逐条明细', 'Detail')}
                  </button>
                  <button
                    type="button"
                    aria-pressed={viewMode === 'sites'}
                    onClick={() => setViewMode('sites')}
                  >
                    <Layers size={11} />
                    {bi(`按站点 (${siteGroups.length})`, `Sites (${siteGroups.length})`)}
                  </button>
                  <button
                    type="button"
                    aria-pressed={viewMode === 'apps'}
                    onClick={() => setViewMode('apps')}
                  >
                    <AppWindow size={11} />
                    {bi(`按软件 (${appGroups.length})`, `Apps (${appGroups.length})`)}
                  </button>
                </div>
              </div>

              <div className="row-actions" style={{ gap: 8, flexWrap: 'wrap', minWidth: 0, maxWidth: '100%' }}>
                {viewMode === 'list' && (
                  <select
                    className="select"
                    style={{ width: 'auto', minHeight: 28, padding: '2px 8px', fontSize: 12 }}
                    value={sortKey}
                    onChange={(e) => setSortKey(e.target.value as TraceSortKey)}
                  >
                    <option value="newest">{bi('排序：最新时间', 'Sort: Newest')}</option>
                    <option value="downSpeed">{bi('排序：下载网速 ↓', 'Sort: Down Speed')}</option>
                    <option value="upSpeed">{bi('排序：上传网速 ↑', 'Sort: Up Speed')}</option>
                    <option value="totalBytes">{bi('排序：累计流量 ↓', 'Sort: Total Bytes')}</option>
                  </select>
                )}

                <select
                  className="select"
                  style={{ width: 'auto', maxWidth: '100%', minWidth: 0, minHeight: 28, padding: '2px 8px', fontSize: 12 }}
                  value={effectiveLineFilter}
                  onChange={(e) => setLineFilter(e.target.value)}
                >
                  <option value="all">{bi('全部固定专线', 'All Fixed Lines')}</option>
                  <option value="__smart_direct_cn__">{bi('🏠 国内直连', '🏠 Domestic Direct')}</option>
                  {activeLines.map((l) => (
                    <option key={l.id} value={l.id}>
                      :{masked ? '••••' : l.localPort} · {maskTextIps(l.name, masked)}
                    </option>
                  ))}
                </select>

                <div style={{ position: 'relative', width: 226 }}>
                  <Search
                    size={12}
                    style={{
                      position: 'absolute',
                      left: 9,
                      top: '50%',
                      transform: 'translateY(-50%)',
                      color: 'var(--gh-fg-muted)',
                    }}
                  />
                  <input
                    className="input"
                    style={{
                      paddingLeft: 26,
                      minHeight: 28,
                      paddingTop: 2,
                      paddingBottom: 2,
                      fontSize: 12,
                    }}
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder={bi('搜网站 (如 x.com)、进程、IP…', 'Search site (x.com), app, IP…')}
                  />
                </div>
              </div>
            </div>

            {filteredConns.length === 0 ? (
              <div className="gh-box-body">
                {searchedDomainDiag ? (
                  <div
                    style={{
                      borderRadius: 10,
                      padding: '14px 16px',
                      border: '1px solid var(--gh-warn-border)',
                      background: 'var(--gh-warn-bg)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 8,
                      fontSize: 12.5,
                    }}
                  >
                    <div style={{ fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
                      <ShieldAlert size={15} color="var(--gh-warn-fg)" />
                      {bi(
                        `暂未捕获到 ${searchedDomainDiag.displayDomain} 经过固定专线端口 (:18101+) 的连接`,
                        `No connections to ${searchedDomainDiag.displayDomain} have entered your Fixed-IP ports (:18101+) yet`,
                      )}
                    </div>
                    <div className="muted" style={{ lineHeight: 1.55 }}>
                      {searchedDomainDiag.isBypassed
                        ? bi(
                            `原因定位：${searchedDomainDiag.displayDomain} 当前在「大文件省流排除」直连名单中，因此浏览器直接绕过了固定专线端口。`,
                            `${searchedDomainDiag.displayDomain} is currently in your Data-Saver Bypass list (DIRECT).`,
                          )
                        : searchedDomainDiag.matchedPac
                          ? bi(
                              `规则状态：${searchedDomainDiag.displayDomain} 已绑定至「${searchedDomainDiag.boundLine?.name ?? '固定专线'} (:${masked ? '••••' : searchedDomainDiag.boundLine?.localPort ?? '—'})」。由于 AnchorIP Studio 严守零系统代理/零 TUN 劫持，若你在日常 Chrome/Edge 打开它，请确认：① 已安装并开启浏览器扩展 PAC 接管；② 开启 PAC 后已强刷页面（Ctrl+F5）断开旧的 QUIC 长连接；或直接从「独立隔离窗口」打开。`,
                              `${searchedDomainDiag.displayDomain} is bound in PAC, but traffic hasn't entered :${masked ? '••••' : searchedDomainDiag.boundLine?.localPort ?? '18101'}. Ensure the Browser Extension PAC toggle is ON (and hard-refresh the tab to close old QUIC sockets), or open it inside an Isolated Browser.`,
                            )
                          : bi(
                              `原因定位：${searchedDomainDiag.displayDomain} 尚未加入「网站分流 (PAC)」名单，且 AnchorIP Studio 绝不劫持系统全局代理或 TUN 网卡，因此日常浏览器访问会走你原有的系统网络，不会进入本软件。`,
                              `${searchedDomainDiag.displayDomain} is not bound in PAC yet, and AnchorIP Studio never hijacks OS system proxy/TUN.`,
                            )}
                    </div>
                    <div className="row-actions" style={{ gap: 8, flexWrap: 'wrap', marginTop: 2 }}>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={verifyBusy}
                        onClick={() => void handleRunVerify(searchedDomainDiag.domain, true)}
                      >
                        <ShieldCheck size={12} />
                        {bi(
                          `四合一走流核验 ${searchedDomainDiag.displayDomain}`,
                          `Verify ${searchedDomainDiag.displayDomain}`,
                        )}
                      </button>
                      {!searchedDomainDiag.matchedPac &&
                        !searchedDomainDiag.isBypassed &&
                        activeVerifyLine && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy !== null}
                            onClick={() =>
                              void onBatchUpsertPacRules(
                                searchedDomainDiag.presetDomains,
                                activeVerifyLine.id,
                                searchedDomainDiag.presetLabel,
                              )
                            }
                          >
                            <Plus size={12} />
                            {bi(
                              `一键绑定 ${searchedDomainDiag.presetLabel} 到 ${activeVerifyLine.name}`,
                              `Bind ${searchedDomainDiag.presetLabel} to ${activeVerifyLine.name}`,
                            )}
                          </button>
                        )}
                      {onGoIsolatedWorkspaces && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={onGoIsolatedWorkspaces}
                        >
                          <ExternalLink size={12} />
                          {bi('去独立隔离窗口打开（100% 必走专线）', 'Open in Isolated Browser')}
                        </button>
                      )}
                    </div>
                  </div>
                ) : connections.length === 0 ? (
                  <div
                    className="gh-callout gh-callout-warn"
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 10,
                      margin: 14,
                    }}
                  >
                    <strong style={{ fontSize: 13 }}>
                      {bi(
                        '智能诊断：当前还没有任何流量进入 AnchorIP 固定专线端口',
                        'Smart Diagnostics: No traffic has entered any AnchorIP fixed-IP port yet',
                      )}
                    </strong>
                    <div style={{ fontSize: 12, lineHeight: 1.55, color: 'var(--gh-fg-secondary)' }}>
                      {(state.runningAppRadar ?? []).some((i) => i.status === 'bypassing')
                        ? bi(
                            `检测到以下正在运行的软件绕过了专线：${(state.runningAppRadar ?? []).filter((i) => i.status === 'bypassing').map((i) => i.displayName).join('、')}。直接从桌面图标或未配对扩展的浏览器打开，请求会继续走系统默认网络。`,
                            `Bypassing apps detected: ${(state.runningAppRadar ?? []).filter((i) => i.status === 'bypassing').map((i) => i.displayName).join(', ')}.`,
                          )
                        : config.pacRules.length > 0 && !state.extensionStatus?.online
                          ? bi(
                              `你已勾选 ${config.pacRules.length} 条网站分流规则，但尚未检测到浏览器扩展在线连接 — 日常 Chrome / Edge / Firefox 必须安装并配对扩展后才会走固定 IP。`,
                              `${config.pacRules.length} website rule(s) are saved, but no browser extension is connected yet.`,
                            )
                          : bi(
                              '你可以点击下方按钮一键免码配对浏览器扩展、接管反重力 / Cursor 桌面客户端，或在「多账号隔离空间」启动自带防漏代理的独立浏览器。',
                              'Pair your browser extension in 1 click, launch an AI desktop client on a fixed IP, or open an Isolated Browser workspace.',
                            )}
                    </div>
                    <div className="row-actions" style={{ gap: 8, flexWrap: 'wrap' }}>
                      {onStartBrowserPairing && (
                        <button
                          type="button"
                          className="btn btn-emerald btn-sm"
                          onClick={onStartBrowserPairing}
                        >
                          {bi('⚡ 一键免码配对浏览器扩展', '⚡ 1-Click Pair Browser Extension')}
                        </button>
                      )}
                      {onGoAiApps && (
                        <button type="button" className="btn btn-primary btn-sm" onClick={onGoAiApps}>
                          {bi('⚡ 接管反重力 / Cursor 客户端', 'Route Antigravity / Cursor')}
                        </button>
                      )}
                      {onGoBrowserRules && (
                        <button type="button" className="btn btn-sm" onClick={onGoBrowserRules}>
                          {bi('检查日常浏览器规则', 'Check Browser Rules')}
                        </button>
                      )}
                      {onGoIsolatedWorkspaces && (
                        <button type="button" className="btn btn-sm" onClick={onGoIsolatedWorkspaces}>
                          {bi('启动独立隔离浏览器', 'Open Isolated Browser')}
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        onClick={() => void openExternal(CHROME_STORE_URL)}
                      >
                        {bi('Chrome 商店', 'Chrome Store')}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        onClick={() => void openExternal(EDGE_STORE_URL)}
                      >
                        {bi('Edge 商店', 'Edge Store')}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        onClick={() => void openExternal(FIREFOX_STORE_URL)}
                      >
                        {bi('Firefox 商店', 'Firefox AMO')}
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="empty-state">
                    {bi('当前筛选条件下暂无匹配记录。', 'No connections match the active filters.')}
                  </div>
                )}
              </div>
            ) : viewMode === 'sites' ? (
              <div className="monitor-table-scroll" role="region" tabIndex={0} aria-label={bi('按站点查看连接', 'Connections by site')}>
                <table className="table table-compact table-sticky">
                  <thead>
                    <tr>
                      <th style={{ paddingLeft: 16 }}>{bi('聚合站点 / 关联域名', 'Site / Companion Hosts')}</th>
                      <th style={{ width: 140 }}>{bi('来源进程', 'Processes')}</th>
                      <th style={{ width: 150 }}>{bi('经过专线', 'Fixed Line')}</th>
                      <th style={{ width: 120 }}>{bi('连接数', 'Connections')}</th>
                      <th style={{ width: 132, textAlign: 'right' }}>{bi('实时网速', 'Live Speed')}</th>
                      <th style={{ width: 118, textAlign: 'right', paddingRight: 16 }}>
                        {bi('累计流量', 'Total Traffic')}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {siteGroups.map((g) => (
                      <tr
                        key={g.groupKey}
                        style={{ cursor: 'pointer' }}
                        onClick={() => {
                          if (g.groupKey === 'synthetic:blocked') {
                            setStatusFilter('issue')
                            setSearch('')
                          } else if (!masked || !isIpLiteralHost(g.rootDomain)) {
                            setSearch(g.rootDomain)
                          }
                          setViewMode('list')
                        }}
                        title={bi('点击查看该站点的逐条连接明细', 'Click to view per-connection details')}
                      >
                        <td style={{ paddingLeft: 16 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', fontWeight: 650, fontSize: 12.5 }}>
                            <span>{g.title}</span>
                            {g.isCustom && (
                              <span className="pill pill-info" style={{ fontSize: 10, padding: '1px 6px' }}>
                                {bi('自定义', 'Custom')}
                              </span>
                            )}
                          </div>
                          {g.hosts.size > 0 && (
                            <div
                              className="mono muted"
                              style={{
                                fontSize: 11,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                                maxWidth: 360,
                              }}
                            >
                              {Array.from(g.hosts)
                                .slice(0, 4)
                                .map((h) => maskHostIfIp(h, masked))
                                .join(' · ')}
                              {g.hosts.size > 4 ? ` +${g.hosts.size - 4}` : ''}
                            </div>
                          )}
                        </td>
                        <td className="mono muted" style={{ fontSize: 11.5 }}>
                          {Array.from(g.processes).slice(0, 2).join(', ') || 'local'}
                        </td>
                        <td style={{ fontSize: 11.5, overflowWrap: 'anywhere' }}>{maskTextIps(Array.from(g.lineNames).join(', '), masked)}</td>
                        <td className="mono" style={{ fontSize: 11.5 }}>
                          {g.liveCount > 0 && (
                            <span className="pill pill-ok" style={{ marginRight: 5 }}>
                              {g.liveCount} {bi('活跃', 'live')}
                            </span>
                          )}
                          <span className="muted">
                            {bi(`共 ${g.totalCount}`, `${g.totalCount} total`)}
                          </span>
                        </td>
                        <td className="mono" style={{ textAlign: 'right', fontSize: 11 }}>
                          {g.downBps + g.upBps > 0 ? (
                            <>
                              <div style={{ color: 'var(--gh-accent)', fontWeight: 600 }}>
                                ↓ {formatBytes(g.downBps)}/s
                              </div>
                              <div style={{ color: 'var(--gh-success-fg)' }}>
                                ↑ {formatBytes(g.upBps)}/s
                              </div>
                            </>
                          ) : (
                            <span className="muted">—</span>
                          )}
                        </td>
                        <td
                          className="mono"
                          style={{ textAlign: 'right', paddingRight: 16, fontSize: 11.5, fontWeight: 600 }}
                        >
                          {formatBytes(g.bytesDown + g.bytesUp)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : viewMode === 'apps' ? (
              <div className="monitor-table-scroll" role="region" tabIndex={0} aria-label={bi('按软件查看连接', 'Connections by app')}>
                <table className="table table-compact table-sticky">
                  <thead>
                    <tr>
                      <th style={{ paddingLeft: 16, width: 170 }}>{bi('软件进程', 'App / Process')}</th>
                      <th>{bi('正在访问的站点', 'Active Destinations')}</th>
                      <th style={{ width: 150 }}>{bi('使用专线', 'Fixed Line')}</th>
                      <th style={{ width: 125 }}>{bi('连接状态', 'Connections')}</th>
                      <th style={{ width: 132, textAlign: 'right' }}>{bi('实时网速', 'Live Speed')}</th>
                      <th style={{ width: 118, textAlign: 'right', paddingRight: 16 }}>
                        {bi('累计流量', 'Total Traffic')}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {appGroups.map((a) => (
                      <tr
                        key={a.processName}
                        style={{ cursor: 'pointer' }}
                        onClick={() => {
                          setSearch(a.processName)
                          setViewMode('list')
                        }}
                        title={bi('点击查看该软件的所有逐条连接', 'Click to inspect connections of this process')}
                      >
                        <td className="mono" style={{ paddingLeft: 16, fontWeight: 650 }}>
                          {a.processName}
                        </td>
                        <td
                          className="mono muted"
                          style={{
                            fontSize: 11,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                            maxWidth: 340,
                          }}
                        >
                          {Array.from(a.hosts)
                            .slice(0, 5)
                            .map((h) => maskHostIfIp(h, masked))
                            .join(' · ') || '—'}
                          {a.hosts.size > 5 ? ` +${a.hosts.size - 5}` : ''}
                        </td>
                        <td style={{ fontSize: 11.5, overflowWrap: 'anywhere' }}>{maskTextIps(Array.from(a.lineNames).join(', '), masked)}</td>
                        <td className="mono" style={{ fontSize: 11.5 }}>
                          {a.liveCount > 0 && (
                            <span className="pill pill-ok" style={{ marginRight: 5 }}>
                              {a.liveCount} {bi('活跃', 'live')}
                            </span>
                          )}
                          <span className="muted">
                            {bi(`共 ${a.totalCount}`, `${a.totalCount} total`)}
                          </span>
                        </td>
                        <td className="mono" style={{ textAlign: 'right', fontSize: 11 }}>
                          {a.downBps + a.upBps > 0 ? (
                            <>
                              <div style={{ color: 'var(--gh-accent)', fontWeight: 600 }}>
                                ↓ {formatBytes(a.downBps)}/s
                              </div>
                              <div style={{ color: 'var(--gh-success-fg)' }}>
                                ↑ {formatBytes(a.upBps)}/s
                              </div>
                            </>
                          ) : (
                            <span className="muted">—</span>
                          )}
                        </td>
                        <td
                          className="mono"
                          style={{ textAlign: 'right', paddingRight: 16, fontSize: 11.5, fontWeight: 600 }}
                        >
                          {formatBytes(a.bytesDown + a.bytesUp)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="monitor-table-scroll monitor-connections" role="region" tabIndex={0} aria-label={bi('逐条查看连接', 'Individual connections')}>
                <table className="table table-compact table-sticky">
                  <thead>
                    <tr>
                      <th style={{ width: 116, paddingLeft: 16 }}>{bi('状态', 'Status')}</th>
                      <th style={{ width: 112 }}>{bi('来源软件', 'App / Process')}</th>
                      <th>{bi('目标网站 / 地址', 'Destination')}</th>
                      <th style={{ width: 146 }}>{bi('经过链路', 'Hop Route')}</th>
                      <th style={{ width: 180 }}>{bi('实走固定出口 IP', 'Actual Fixed Exit')}</th>
                      <th style={{ width: 122, textAlign: 'right' }}>
                        {bi('实时速率 / 流量', 'Speed / Bytes')}
                      </th>
                      <th style={{ width: 112, textAlign: 'right', paddingRight: 16 }}>
                        {bi('时间 / 操作', 'Time / Action')}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredConns.map((c) => {
                      const line = lineById.get(c.lineId)
                      const lineCanBindRules = Boolean(line && !line.standby && line.localPort > 0)
                      const probe = probes[c.lineId]
                      const isBlocked = c.inboundProtocol === 'blocked'
                      const isGuardBlocked = c.inboundProtocol === 'guard-blocked'
                      const hasErr = Boolean(c.error)
                      const dialFailed = !isBlocked && !isGuardBlocked && hasErr && c.bytesDown === 0
                      const hasVerifiedProbe = Boolean(probe?.ok && probe?.exitIp)
                      const expanded = expandedConnId === c.id
                      const verifiedIp = maskIpDisplay(probe?.exitIp ?? line?.lockedIp, masked)
                      const cc = probe?.countryCode ?? line?.lockedCountryCode
                      const cleanHost = normalizeGuardHost(c.targetHost)
                      const displayTargetHost = maskHostIfIp(c.targetHost, masked)
                      const displayCleanHost = maskHostIfIp(cleanHost, masked)
                      const formattedDest =
                        displayTargetHost.includes(':') && !displayTargetHost.startsWith('[')
                          ? c.targetPort
                            ? `[${displayTargetHost}]:${c.targetPort}`
                            : displayTargetHost
                          : `${displayTargetHost}${c.targetPort ? `:${c.targetPort}` : ''}`
                      const validRuleHost =
                        Boolean(cleanHost) &&
                        !cleanHost.startsWith('(') &&
                        !isLoopbackGuardHost(cleanHost)
                      const rootHost = validRuleHost
                        ? (computeSafeParentDomain(cleanHost) ?? '')
                        : ''
                      const alreadyPacBound =
                        validRuleHost &&
                        enabledPacDomains.some((d) => guardRuleMatchesHost(cleanHost, d))
                      const alreadyBypassed =
                        validRuleHost &&
                        effectiveBypassRules.some((d) => guardRuleMatchesHost(cleanHost, d))
                      const liveRateActive =
                        c.active && ((c.downBps ?? 0) > 0 || (c.upBps ?? 0) > 0)

                      return (
                        <Fragment key={c.id}>
                          <tr
                            onClick={() => setExpandedConnId(expanded ? null : c.id)}
                            style={{
                              cursor: 'pointer',
                              background: expanded
                                ? 'var(--gh-accent-subtle)'
                                : isBlocked || hasErr
                                  ? 'var(--gh-danger-bg)'
                                  : undefined,
                            }}
                          >
                            <td style={{ paddingLeft: 16, whiteSpace: 'nowrap' }}>
                              {isBlocked ? (
                                <span className="pill pill-error">
                                  <ShieldAlert size={10} />
                                  {bi('已拦截', 'Blocked')}
                                </span>
                              ) : c.lineId === '__smart_direct_cn__' || c.viaUpstream === 'direct-domestic' ? (
                                <span className="pill" style={{ fontSize: 10.5 }}>
                                  {bi('🏠 国内直连', '🏠 CN Direct')}
                                </span>
                              ) : isGuardBlocked ? (
                                <span className="pill pill-warn">
                                  <ShieldAlert size={10} />
                                  {bi('防火墙拦截', 'Guard')}
                                </span>
                              ) : hasErr ? (
                                <span className="pill pill-warn">{bi('异常', 'Error')}</span>
                              ) : c.active ? (
                                <span className="pill pill-ok">
                                  <span className="dot dot-ok" />
                                  {bi('活跃中', 'Active')}
                                </span>
                              ) : (
                                <span className="gh-label">{bi('已结束', 'Closed')}</span>
                              )}
                            </td>

                            <td
                              className="mono"
                              style={{
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                              title={`${c.clientProcess ?? 'local'}${c.clientPid ? ` (PID ${c.clientPid})` : ''}`}
                            >
                              {c.clientProcess ?? 'local'}
                            </td>

                            <td
                              className="mono"
                              style={{
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                              title={formattedDest}
                            >
                              <span
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: 5,
                                  maxWidth: '100%',
                                }}
                              >
                                {expanded ? (
                                  <ChevronUp size={11} style={{ flexShrink: 0 }} />
                                ) : (
                                  <ChevronDown size={11} style={{ flexShrink: 0, opacity: 0.45 }} />
                                )}
                                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                  {formattedDest}
                                </span>
                              </span>
                            </td>

                            <td
                              className="muted mono"
                              style={{
                                fontSize: 11,
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap',
                              }}
                              title={maskViaUpstreamLabel(c.viaUpstream, masked) || undefined}
                            >
                              {formatHopLabel(c, line?.chainMode, line?.localPort, masked, bi)}
                            </td>

                            <td>
                              {isBlocked ? (
                                <span
                                  style={{
                                    color: 'var(--gh-danger-fg)',
                                    fontWeight: 600,
                                    fontSize: 11.5,
                                  }}
                                >
                                  {bi('未放行（防漏闸门拦截）', 'Cut by Fail-Closed Gate')}
                                </span>
                              ) : c.lineId === '__smart_direct_cn__' || c.viaUpstream === 'direct-domestic' ? (
                                <span className="pill" style={{ fontSize: 10.5 }}>
                                  {bi('🏠 国内直连', '🏠 CN Direct')}
                                </span>
                              ) : isGuardBlocked ? (
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                  <span style={{ color: 'var(--gh-warn-fg)', fontWeight: 600, fontSize: 11.5 }}>
                                    {bi('域名防火墙拦截', 'Domain Guard Blocked')}
                                  </span>
                                  {c.targetHost &&
                                    !c.targetHost.startsWith('(') &&
                                    (isHostAllowedByDomainGuard(config, line, c.targetHost) ? (
                                      <span className="pill pill-ok">
                                        ✓ {bi('已放行', 'Allowed')}
                                      </span>
                                    ) : (
                                      onAllowDomainGuardHost && (
                                        <button
                                          type="button"
                                          className="btn btn-sm"
                                          style={{ height: 22, padding: '0 7px', fontSize: 11 }}
                                          disabled={busy !== null}
                                          onClick={(e) => {
                                            e.stopPropagation()
                                            void onAllowDomainGuardHost(c.lineId, c.targetHost)
                                          }}
                                        >
                                          {bi('一键放行', 'Allow')}
                                        </button>
                                      )
                                    ))}
                                </div>
                              ) : dialFailed ? (
                                <span
                                  style={{
                                    color: 'var(--gh-warn-fg)',
                                    fontWeight: 600,
                                    fontSize: 11.5,
                                  }}
                                >
                                  {bi('未连出（代理拨号失败）', 'Dial Failed')}
                                </span>
                              ) : !hasVerifiedProbe ? (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: 1, minWidth: 0 }}>
                                  <span
                                    style={{
                                      fontWeight: 600,
                                      fontSize: 11.5,
                                      color: 'var(--gh-warn-fg)',
                                      overflow: 'hidden',
                                      textOverflow: 'ellipsis',
                                      whiteSpace: 'nowrap',
                                    }}
                                  >
                                    {bi('待体检核实出口', 'Exit Unverified')}
                                  </span>
                                  <span
                                    className="muted"
                                    style={{
                                      fontSize: 10.5,
                                      overflow: 'hidden',
                                      textOverflow: 'ellipsis',
                                      whiteSpace: 'nowrap',
                                    }}
                                  >
                                    {maskTextIps(c.lineName, masked)}
                                  </span>
                                </div>
                              ) : (
                                <div style={{ display: 'flex', flexDirection: 'column', gap: 1, minWidth: 0 }}>
                                  <span
                                    className="mono"
                                    style={{
                                      fontWeight: 600,
                                      fontSize: 11.5,
                                      color:
                                        hasErr || probe?.rotationDetected
                                          ? 'var(--gh-warn-fg)'
                                          : 'var(--gh-success-fg)',
                                      overflow: 'hidden',
                                      textOverflow: 'ellipsis',
                                      whiteSpace: 'nowrap',
                                    }}
                                  >
                                    {verifiedIp}
                                    {cc ? ` [${cc}]` : ''}
                                  </span>
                                  <span
                                    className="muted"
                                    style={{
                                      fontSize: 10.5,
                                      overflow: 'hidden',
                                      textOverflow: 'ellipsis',
                                      whiteSpace: 'nowrap',
                                    }}
                                  >
                                    {maskTextIps(c.lineName, masked)}
                                  </span>
                                </div>
                              )}
                            </td>

                            <td
                              className="mono"
                              style={{ textAlign: 'right', whiteSpace: 'nowrap', fontSize: 11 }}
                            >
                              {liveRateActive ? (
                                <>
                                  {(c.downBps ?? 0) > 0 ? (
                                    <div style={{ color: 'var(--gh-accent)', fontWeight: 650 }}>
                                      ↓ {formatBytes(c.downBps ?? 0)}/s
                                    </div>
                                  ) : (
                                    <div style={{ color: 'var(--gh-success-fg)', fontWeight: 650 }}>
                                      ↑ {formatBytes(c.upBps ?? 0)}/s
                                    </div>
                                  )}
                                  <div className="muted" style={{ fontSize: 10.5 }}>
                                    {(c.downBps ?? 0) > 0 && (c.upBps ?? 0) > 0
                                      ? `↑ ${formatBytes(c.upBps ?? 0)}/s`
                                      : formatBytes(c.bytesDown + c.bytesUp)}
                                  </div>
                                </>
                              ) : (
                                <>
                                  <div>↓ {formatBytes(c.bytesDown)}</div>
                                  <div className="muted">↑ {formatBytes(c.bytesUp)}</div>
                                </>
                              )}
                            </td>

                            <td
                              className="muted mono"
                              style={{
                                textAlign: 'right',
                                paddingRight: 16,
                                whiteSpace: 'nowrap',
                                fontSize: 11,
                              }}
                            >
                              <div>
                                {new Date(c.startedAt).toLocaleTimeString([], {
                                  hour: '2-digit',
                                  minute: '2-digit',
                                  second: '2-digit',
                                })}
                              </div>
                              {c.active && onCloseConnection ? (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ghost"
                                  style={{
                                    height: 20,
                                    minHeight: 20,
                                    padding: '0 6px',
                                    fontSize: 10.5,
                                    color: 'var(--gh-danger-fg)',
                                  }}
                                  disabled={busy !== null}
                                  title={bi('立即断开此条活跃连接', 'Close this active connection')}
                                  onClick={(e) => {
                                    e.stopPropagation()
                                    void handleCloseSingleConn(c.id)
                                  }}
                                >
                                  {bi('断开', 'Close')}
                                </button>
                              ) : (
                                <div>
                                  {c.active ? bi('活跃', 'live') : formatDuration(c.startedAt, c.closedAt)}
                                </div>
                              )}
                            </td>
                          </tr>

                          {expanded && (
                            <tr style={{ background: 'var(--gh-subtle)' }}>
                              <td colSpan={7} style={{ padding: '10px 18px' }}>
                                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                                  <div
                                    style={{
                                      display: 'grid',
                                      gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
                                      gap: 12,
                                      fontSize: 12,
                                    }}
                                  >
                                    <div>
                                      <div className="muted">{bi('协议与来源进程', 'Protocol & Process')}</div>
                                      <div className="mono" style={{ fontWeight: 600 }}>
                                        {c.inboundProtocol.toUpperCase()} · {c.clientProcess ?? 'local'}
                                        {c.clientPid ? ` (PID ${c.clientPid})` : ''}
                                      </div>
                                      <div className="mono muted" style={{ fontSize: 11, marginTop: 2 }}>
                                        ↓ {formatBytes(c.bytesDown)} · ↑ {formatBytes(c.bytesUp)}
                                        {c.active
                                          ? ` (${formatBytes(c.downBps ?? 0)}/s · ${formatBytes(c.upBps ?? 0)}/s)`
                                          : ''}
                                      </div>
                                    </div>
                                    <div>
                                      <div className="muted">{bi('完整目标与前置上游', 'Target & Upstream Hop')}</div>
                                      <div className="mono" style={{ wordBreak: 'break-all' }}>
                                        {formattedDest}
                                        {c.viaUpstream
                                          ? ` via ${maskViaUpstreamLabel(c.viaUpstream, masked)}`
                                          : ''}
                                      </div>
                                    </div>
                                    <div>
                                      <div className="muted">
                                        {bi('归属出口详情 / 拦截说明', 'Verified Exit / Reason')}
                                      </div>
                                      <div style={{ color: hasErr ? 'var(--gh-danger-fg)' : 'var(--gh-fg)', overflowWrap: 'anywhere' }}>
                                        {hasErr
                                          ? maskTextIps(c.error, masked)
                                          : c.lineId === '__smart_direct_cn__' || c.viaUpstream === 'direct-domestic'
                                            ? bi('本机物理网卡真直连（绕过 TUN / Fake-IP）', 'Physical NIC Direct (bypasses TUN / Fake-IP)')
                                            : !hasVerifiedProbe
                                              ? `${maskTextIps(c.lineName, masked)} · ${bi('待体检核实真实出口', 'Pending exit verification')}`
                                              : `${verifiedIp} · ${
                                                  [probe?.country, probe?.city, probe?.asn]
                                                    .filter(Boolean)
                                                    .join(' · ') || maskTextIps(c.lineName, masked)
                                                }`}
                                      </div>
                                    </div>
                                  </div>

                                  {/* Quick 1-Click Connection Rule Actions (inspired by legacy ConnectionRuleDialog) */}
                                  {(validRuleHost || (c.active && onCloseConnection)) && (
                                    <div
                                      style={{
                                        display: 'flex',
                                        alignItems: 'center',
                                        justifyContent: 'space-between',
                                        gap: 8,
                                        flexWrap: 'wrap',
                                        paddingTop: 8,
                                        borderTop: '1px solid var(--gh-border-muted)',
                                      }}
                                    >
                                      <div className="row-actions" style={{ gap: 6, flexWrap: 'wrap' }}>
                                        {validRuleHost && lineCanBindRules && !alreadyPacBound && (
                                          <button
                                            type="button"
                                            className="btn btn-sm"
                                            disabled={busy !== null}
                                            onClick={() =>
                                              void onBatchUpsertPacRules([cleanHost], c.lineId, cleanHost)
                                            }
                                          >
                                            <Plus size={11} />
                                            {bi(
                                              `绑定 ${displayCleanHost} 到此专线`,
                                              `Bind ${displayCleanHost}`,
                                            )}
                                          </button>
                                        )}
                                        {validRuleHost &&
                                          lineCanBindRules &&
                                          rootHost &&
                                          rootHost !== cleanHost &&
                                          !enabledPacDomains.includes(rootHost) && (
                                            <button
                                              type="button"
                                              className="btn btn-sm"
                                              disabled={busy !== null}
                                              onClick={() =>
                                                void onBatchUpsertPacRules([rootHost], c.lineId, rootHost)
                                              }
                                            >
                                              <Plus size={11} />
                                              {bi(`绑定主域名 *.${rootHost}`, `Bind *.${rootHost}`)}
                                            </button>
                                          )}
                                        {validRuleHost && alreadyPacBound && (
                                          <span className="pill pill-ok">
                                            ✓ {bi('已在 PAC 固定分流保护中', 'PAC Protected')}
                                          </span>
                                        )}
                                        {validRuleHost && !alreadyBypassed && !alreadyPacBound && (
                                          <button
                                            type="button"
                                            className="btn btn-sm"
                                            disabled={busy !== null}
                                            onClick={() => void onAddBypassDomain(cleanHost)}
                                          >
                                            {bi('加入省流直连', 'Data-Saver Bypass')}
                                          </button>
                                        )}
                                        {validRuleHost &&
                                          lineCanBindRules &&
                                          !isGuardBlocked &&
                                          onBlockDomainGuardHost &&
                                          isHostAllowedByDomainGuard(config, line, cleanHost) && (
                                            <button
                                              type="button"
                                              className="btn btn-sm btn-ghost"
                                              style={{ color: 'var(--gh-danger-fg)' }}
                                              disabled={busy !== null}
                                              onClick={() =>
                                                void onBlockDomainGuardHost(c.lineId, cleanHost)
                                              }
                                            >
                                              <Ban size={11} />
                                              {bi('此专线防火墙拦截', 'Block on This Line')}
                                            </button>
                                          )}
                                        {validRuleHost && (
                                          <button
                                            type="button"
                                            className="btn btn-sm btn-ghost"
                                            onClick={() =>
                                              onCopyText(
                                                cleanHost,
                                                bi(
                                                  `已复制 ${displayCleanHost}`,
                                                  `Copied ${displayCleanHost}`,
                                                ),
                                              )
                                            }
                                          >
                                            <Copy size={11} />
                                            {bi('复制地址', 'Copy Host')}
                                          </button>
                                        )}
                                      </div>

                                      {c.active && onCloseConnection && (
                                        <button
                                          type="button"
                                          className="btn btn-danger btn-sm"
                                          disabled={busy !== null}
                                          onClick={() => void handleCloseSingleConn(c.id)}
                                        >
                                          <XCircle size={11} />
                                          {bi('断开此连接', 'Terminate Connection')}
                                        </button>
                                      )}
                                    </div>
                                  )}
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}

        {/* TAB 2: OS-Level Read-Only Process Bypass Audit + Doctor Deep */}
        {activeTab === 'bypass' && (
          <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* Deep Leak & Environment Self-Check (Doctor Deep) */}
            <div
              style={{
                borderRadius: 10,
                padding: '10px 13px',
                border: '1px solid var(--gh-border-muted)',
                background: 'var(--gh-subtle)',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                  <Stethoscope size={14} color="var(--gh-accent)" />
                  <div>
                    <div style={{ fontSize: 12.5, fontWeight: 650 }}>
                      {bi('深度防漏与环境自检（Doctor Deep）', 'Deep Leak & Environment Doctor')}
                    </div>
                    <div className="muted" style={{ fontSize: 11.5 }}>
                      {bi(
                        '一键核查智能分流总口、WSL2 网桥白名单、固定专线状态、OS 旁路泄漏与系统代理环境变量冲突（如 NO_PROXY=*）。',
                        'Checks Smart Router port, WSL2 bridge subnets, line states, OS bypass leaks, and conflicting proxy env vars (e.g. NO_PROXY=*).',
                      )}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={doctorBusy}
                  onClick={() => void handleRunDeepDoctor()}
                >
                  <Stethoscope size={12} />
                  {doctorBusy
                    ? bi('深度体检中…', 'Scanning…')
                    : doctorReport
                      ? bi('重新深度自检', 'Re-run Doctor')
                      : bi('运行深度自检', 'Run Deep Doctor')}
                </button>
              </div>

              {doctorReport && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 7, paddingTop: 4, borderTop: '1px solid var(--gh-border-muted)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <span className={`pill mono ${doctorReport.smartRouterListening ? 'pill-ok' : ''}`}>
                      {doctorReport.smartRouterListening
                        ? bi(
                            `智能总口在线 :${masked ? '••••' : doctorReport.smartRouterPort}`,
                            `Smart Router :${masked ? '••••' : doctorReport.smartRouterPort} Live`,
                          )
                        : bi('智能总口未开启', 'Smart Router Off')}
                    </span>
                    <span className={`pill ${doctorReport.wslBridgeEnabled ? 'pill-info' : ''}`}>
                      {doctorReport.wslBridgeEnabled
                        ? bi(
                            `WSL2 桥接已开 (${doctorReport.wslSubnets.length > 0 ? maskFreeTextIpsAndPorts(doctorReport.wslSubnets.join(', '), masked) : '已授权'})`,
                            `WSL2 Bridge On (${doctorReport.wslSubnets.length > 0 ? maskFreeTextIpsAndPorts(doctorReport.wslSubnets.join(', '), masked) : 'Allowed'})`,
                          )
                        : bi('WSL2 桥接关闭', 'WSL2 Bridge Off')}
                    </span>
                    <span className="pill">
                      {bi(
                        `专线：${doctorReport.activeLineCount} 在用 / ${doctorReport.pausedLineCount} 暂停`,
                        `Lines: ${doctorReport.activeLineCount} active / ${doctorReport.pausedLineCount} paused`,
                      )}
                    </span>
                    <span className={`pill ${doctorReport.bypassLeakProcessCount > 0 ? 'pill-error' : 'pill-ok'}`}>
                      {doctorReport.bypassLeakProcessCount > 0
                        ? bi(
                            `检测到 ${doctorReport.bypassLeakProcessCount} 个旁路泄漏进程`,
                            `${doctorReport.bypassLeakProcessCount} process(es) with bypass leaks`,
                          )
                        : bi('0 旁路泄漏进程', '0 Bypass Leak Processes')}
                    </span>
                    <span className="muted mono" style={{ fontSize: 10.5, marginLeft: 'auto' }}>
                      {new Date(doctorReport.checkedAt).toLocaleTimeString()}
                    </span>
                  </div>

                  {doctorReport.envIssues.length === 0 ? (
                    <div style={{ fontSize: 11.5, color: 'var(--gh-success-fg)' }}>
                      ✓ {bi('未检测到代理环境变量冲突或异常配置。', 'No conflicting proxy environment variables detected.')}
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                      {doctorReport.envIssues.map((issue, idx) => (
                        <div
                          key={idx}
                          style={{
                            display: 'flex',
                            alignItems: 'flex-start',
                            gap: 7,
                            fontSize: 11.5,
                            padding: '5px 8px',
                            borderRadius: 7,
                            background: 'var(--gh-canvas)',
                            border: '1px solid var(--gh-border-muted)',
                          }}
                        >
                          <span
                            className={`pill ${
                              issue.severity === 'error'
                                ? 'pill-error'
                                : issue.severity === 'warn'
                                  ? 'pill-warn'
                                  : 'pill-info'
                            }`}
                          >
                            {issue.severity.toUpperCase()}
                          </span>
                          <div style={{ minWidth: 0 }}>
                            <strong>
                              {bi('zh', 'en') === 'en'
                                ? issue.title.includes('HTTPS_PROXY')
                                  ? 'Case conflict between HTTPS_PROXY and https_proxy'
                                  : issue.title.includes('HTTP_PROXY')
                                    ? 'Case conflict between HTTP_PROXY and http_proxy'
                                    : issue.title.includes('NO_PROXY')
                                      ? 'Wildcard * in NO_PROXY disables proxy routing'
                                      : issue.title
                                : issue.title}
                            </strong>
                            <div className="muted" style={{ marginTop: 1 }}>
                              {bi('zh', 'en') === 'en'
                                ? issue.title.includes('NO_PROXY')
                                  ? 'Detected wildcard * in NO_PROXY, causing CLI clients to bypass your fixed residential IP!'
                                  : maskFreeTextIpsAndPorts(
                                      issue.detail
                                        .replace(' 但 ', ' vs ')
                                        .replace(/，不同语言客户端.*/, ' — different CLI tools may route inconsistently'),
                                      masked,
                                    )
                                : maskFreeTextIpsAndPorts(issue.detail, masked)}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="muted" style={{ fontSize: 12 }}>
              {bi(
                '纯只读调用系统 Socket 表（零虚拟网卡驱动、无需管理员权限），核查已启动的隔离浏览器、终端与绑定软件是否 100% 走分配的 :1810x 端口；一旦发现绕过端口直连公网 IPv4/IPv6 或误连其他本地代理端口立即标红报警。',
                'Strictly read-only OS TCP IPv4/IPv6 socket inspection (zero TUN driver, zero elevation). Verifies tracked workspaces & bound apps route 100% via :1810x with zero direct public or other-proxy leaks.',
              )}
            </div>
            {bypassAudits.length === 0 ? (
              <div className="empty-state">
                {bi(
                  '当前暂无运行中的隔离工作空间或绑定桌面软件进程。从「分流与场景」启动隔离浏览器 / 终端后，这里会实时展示 OS 级 0 旁路实证结果。',
                  'No running tracked workspaces or bound desktop app processes yet. Launch an isolated browser/terminal to see live zero-bypass proof.',
                )}
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {bypassAudits.map((a) => {
                  const hasLeak = a.directBypassCount > 0
                  const verified = a.status === 'verified_zero_bypass'
                  return (
                    <div
                      key={`${a.source}:${a.pid}:${a.expectedPort}`}
                      style={{
                        borderRadius: 10,
                        padding: '10px 12px',
                        border: `1px solid ${
                          hasLeak
                            ? 'var(--gh-danger-border)'
                            : verified
                              ? 'var(--gh-success-border)'
                              : 'var(--gh-border-muted)'
                        }`,
                        background: hasLeak
                          ? 'var(--gh-danger-bg)'
                          : verified
                            ? 'var(--gh-success-tint)'
                            : 'var(--gh-subtle)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 6,
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 8,
                          flexWrap: 'wrap',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <strong>{a.label}</strong>
                          <span className="gh-label mono">
                            {a.processName} · PID {a.pid}
                          </span>
                          <span className="gh-label mono">
                            {maskTextIps(a.lineName, masked)} (:{masked ? '••••' : a.expectedPort})
                          </span>
                        </div>
                        {hasLeak ? (
                          <span className="pill pill-error">
                            🔴 {bi(`发现 ${a.directBypassCount} 条旁路泄漏`, `${a.directBypassCount} Bypass Leak(s)`)}
                          </span>
                        ) : verified ? (
                          <span className="pill pill-ok">
                            🛡️ {bi(`0 旁路实证 · ${a.viaGatewayCount} 条经网关`, `Zero Bypass · ${a.viaGatewayCount} via Gateway`)}
                          </span>
                        ) : (
                          <span className="pill">
                            🟡 {bi('进程在线 · 暂无活跃外联', 'Alive · Idle')}
                          </span>
                        )}
                      </div>
                      {a.leaks.length > 0 && (
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, fontSize: 11.5 }}>
                          {a.leaks.map((lk, idx) => (
                            <span
                              key={idx}
                              className="gh-label gh-label-danger mono"
                              title={
                                lk.kind === 'other_local_proxy'
                                  ? bi('绕过 AnchorIP 端口连到了其他本地代理工具', 'Bypassed to another local proxy port')
                                  : bi('绕过代理直连了公网地址', 'Direct public IP bypass')
                              }
                            >
                              {lk.protocol.toUpperCase()} → {maskIpDisplay(lk.remoteAddr, masked)}:
                              {masked ? '••••' : lk.remotePort} (
                              {lk.kind === 'other_local_proxy'
                                ? bi('其他本地代理', 'Other Proxy')
                                : bi('公网直连泄漏', 'Direct Public')}
                              )
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )}

        {/* TAB 3: Persistent Daily / Monthly Traffic Ledger */}
        {activeTab === 'hogs' && (
          <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
                flexWrap: 'wrap',
                padding: '9px 12px',
                borderRadius: 9,
                border: '1px solid var(--gh-border-muted)',
                background: 'var(--gh-subtle)',
                fontSize: 12,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
                <span>
                  <span className="muted">
                    {ledgerPeriod === 'daily' ? bi('今日周期', 'Day') : bi('本月周期', 'Month')}:{' '}
                  </span>
                  <strong className="mono">{activeLedgerPeriod?.periodKey ?? '—'}</strong>
                </span>
                <span>
                  <span className="muted">{bi('总消耗', 'Total')}: </span>
                  <strong className="mono" style={{ color: 'var(--gh-accent)' }}>
                    {formatBytes(activeLedgerPeriod?.totalBytes ?? totalDown + totalUp)}
                  </strong>{' '}
                  <span className="mono muted" style={{ fontSize: 11 }}>
                    (↓ {formatBytes(activeLedgerPeriod?.bytesDown ?? totalDown)} · ↑{' '}
                    {formatBytes(activeLedgerPeriod?.bytesUp ?? totalUp)})
                  </span>
                </span>
                <span>
                  <span className="muted">{bi('累计连接', 'Connections')}: </span>
                  <strong className="mono">
                    {activeLedgerPeriod?.totalConnections ?? connections.length}
                  </strong>
                </span>
                {(activeLedgerPeriod?.blockedCount ?? 0) > 0 && (
                  <span>
                    <span className="muted">{bi('安全拦截', 'Blocked')}: </span>
                    <strong className="mono" style={{ color: 'var(--gh-warn-fg)' }}>
                      {activeLedgerPeriod?.blockedCount}
                    </strong>
                  </span>
                )}
              </div>
              <span className="muted" style={{ fontSize: 11.5 }}>
                {bi('本机离线持久化账本（零云端上传）', 'Local-only persistent ledger (zero cloud upload)')}
              </span>
            </div>

            {ledgerTopDomains.length === 0 ? (
              <div className="empty-state">
                {bi(
                  '当前周期暂无流量记录。访问固定专线后，系统会自动按域名与软件进程落盘统计今日/本月消耗排行。',
                  'No traffic recorded in this period yet.',
                )}
              </div>
            ) : (
              <div className="grid-60-40" style={{ alignItems: 'start' }}>
                {/* Left: Top 15 Domains with 1-Click Bypass */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 7, minWidth: 0 }}>
                  <div style={{ fontWeight: 650, fontSize: 12.5 }}>
                    {bi(
                      `Top ${ledgerTopDomains.length} 耗流域名排行（支持一键省流排除）`,
                      `Top ${ledgerTopDomains.length} Domains by Traffic`,
                    )}
                  </div>
                  {(() => {
                    const maxBytes = Math.max(1, ledgerTopDomains[0]?.totalBytes ?? 1)
                    return ledgerTopDomains.slice(0, 15).map((item, idx) => {
                      const pct = Math.max(5, Math.round((item.totalBytes / maxBytes) * 100))
                      const normItemHost = normalizeGuardHost(item.key)
                      const displayKey = maskHostIfIp(item.key, masked)
                      const isBypassed = effectiveBypassRules.some((d) =>
                        guardRuleMatchesHost(normItemHost, d),
                      )
                      const isProtectedByPac = enabledPacDomains.some((d) =>
                        guardRuleMatchesHost(normItemHost, d),
                      )
                      return (
                        <div
                          key={item.key}
                          style={{
                            display: 'grid',
                            gridTemplateColumns: 'minmax(0, 1fr) auto',
                            gap: 10,
                            alignItems: 'center',
                            padding: '8px 11px',
                            borderRadius: 9,
                            border: '1px solid var(--gh-border-muted)',
                            background: 'var(--gh-subtle)',
                          }}
                        >
                          <div style={{ minWidth: 0, display: 'flex', flexDirection: 'column', gap: 4 }}>
                            <div
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'space-between',
                                gap: 8,
                                fontSize: 12,
                              }}
                            >
                              <span
                                className="mono"
                                style={{
                                  fontWeight: 650,
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  whiteSpace: 'nowrap',
                                }}
                                title={displayKey}
                              >
                                #{idx + 1} {displayKey}{' '}
                                <span className="muted" style={{ fontWeight: 400, fontSize: 11 }}>
                                  · {item.connections} {bi('次', 'conns')}
                                </span>
                              </span>
                              <span className="mono" style={{ fontWeight: 600, fontSize: 11.5, flexShrink: 0 }}>
                                {formatBytes(item.totalBytes)}
                              </span>
                            </div>
                            <div className="budget-bar-track">
                              <div
                                className="budget-bar-fill"
                                style={{
                                  width: `${pct}%`,
                                  background: idx === 0 ? 'var(--gh-warn-fg)' : 'var(--gh-accent)',
                                }}
                              />
                            </div>
                          </div>
                          {isBypassed ? (
                            <span className="pill pill-warn">{bi('已省流', 'Bypassed')}</span>
                          ) : isProtectedByPac ? (
                            <span
                              className="pill pill-ok"
                              title={bi(
                                '该域名处于固定 IP 分流保护名单中，已锁定防误触排除',
                                'Protected by your Fixed-IP PAC rules',
                              )}
                            >
                              {bi('固定保护', 'Protected')}
                            </span>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={busy !== null}
                              onClick={() => void onAddBypassDomain(item.key)}
                            >
                              {bi('省流排除', 'Bypass')}
                            </button>
                          )}
                        </div>
                      )
                    })
                  })()}
                </div>

                {/* Right: Top Processes + Per-Line Breakdown */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minWidth: 0 }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                    <div style={{ fontWeight: 650, fontSize: 12.5 }}>
                      {bi('耗流软件进程排行', 'Top Processes')}
                    </div>
                    {ledgerTopProcesses.length === 0 ? (
                      <div className="muted" style={{ fontSize: 12 }}>
                        {bi('暂无进程归属统计', 'No process breakdown yet')}
                      </div>
                    ) : (
                      (() => {
                        const maxProc = Math.max(1, ledgerTopProcesses[0]?.totalBytes ?? 1)
                        return ledgerTopProcesses.slice(0, 10).map((proc) => {
                          const pct = Math.max(5, Math.round((proc.totalBytes / maxProc) * 100))
                          return (
                            <div
                              key={proc.key}
                              style={{
                                padding: '7px 10px',
                                borderRadius: 8,
                                border: '1px solid var(--gh-border-muted)',
                                background: 'var(--gh-subtle)',
                                display: 'flex',
                                flexDirection: 'column',
                                gap: 4,
                              }}
                            >
                              <div
                                className="mono"
                                style={{
                                  display: 'flex',
                                  justifyContent: 'space-between',
                                  gap: 8,
                                  fontSize: 11.5,
                                }}
                              >
                                <strong
                                  style={{
                                    overflow: 'hidden',
                                    textOverflow: 'ellipsis',
                                    whiteSpace: 'nowrap',
                                  }}
                                >
                                  {proc.label}
                                </strong>
                                <span style={{ flexShrink: 0 }}>
                                  {formatBytes(proc.totalBytes)}{' '}
                                  <span className="muted">({proc.connections})</span>
                                </span>
                              </div>
                              <div className="budget-bar-track">
                                <div
                                  className="budget-bar-fill"
                                  style={{ width: `${pct}%`, background: 'var(--gh-success-fg)' }}
                                />
                              </div>
                            </div>
                          )
                        })
                      })()
                    )}
                  </div>

                  {ledgerByLine.length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                      <div style={{ fontWeight: 650, fontSize: 12.5 }}>
                        {bi('各固定专线消耗分布', 'By Fixed Line')}
                      </div>
                      {ledgerByLine.map((ln) => (
                        <div
                          key={ln.key}
                          style={{
                            padding: '7px 10px',
                            borderRadius: 8,
                            border: '1px solid var(--gh-border-muted)',
                            background: 'var(--gh-subtle)',
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: 8,
                            fontSize: 11.5,
                          }}
                        >
                          <strong
                            style={{
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {ln.label}
                          </strong>
                          <span className="mono" style={{ flexShrink: 0 }}>
                            {formatBytes(ln.totalBytes)} ·{' '}
                            <span className="muted">{ln.connections} {bi('连', 'c')}</span>
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* TAB 4: Per-Platform Reachability Matrix */}
        {activeTab === 'matrix' && (
          <div className="gh-box-body">
            {platformMatrix.length === 0 ? (
              <div className="empty-state">
                {bi(
                  '在右上角选择「核心 6 站 / AI / 社媒 / 流媒体解锁」并点击「一键拨测」，即可实测直通率、Netflix 全量/仅自制剧与地区解锁状态。',
                  'Select a suite (Core 6, AI, Social, Streaming Unlock) above and click "Run Check" to measure live reachability & geo-unlock status.',
                )}
              </div>
            ) : (
              <div className="grid-3">
                {platformMatrix.map((item) => {
                  const pct = Math.round((item.reachable / Math.max(1, item.total)) * 100)
                  const avgLat = item.latCnt > 0 ? Math.round(item.latSum / item.latCnt) : null
                  const tone =
                    item.blocked > 0
                      ? 'pill-error'
                      : item.challenge > 0 || item.unlockTier === 'originals_only'
                        ? 'pill-warn'
                        : 'pill-ok'
                  const regionsText = Array.from(item.regions).join('/')
                  const unlockTag =
                    item.unlockTier === 'originals_only'
                      ? bi('仅自制剧', 'Originals')
                      : item.unlockTier === 'region_blocked'
                        ? bi('地区受限', 'Geo-Block')
                        : item.unlockTier === 'full' && item.id === 'netflix'
                          ? bi('全量解锁', 'Full')
                          : null
                  return (
                    <div
                      key={item.id}
                      style={{
                        border: '1px solid var(--gh-border-muted)',
                        background: 'var(--gh-subtle)',
                        borderRadius: 10,
                        padding: '12px 14px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 6,
                        minWidth: 0,
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                        <strong
                          style={{
                            fontSize: 13,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {item.name}
                        </strong>
                        <div className="row-actions" style={{ gap: 4, flexShrink: 0 }}>
                          {regionsText && (
                            <span className="gh-label mono" style={{ fontSize: 10.5 }}>
                              {regionsText}
                            </span>
                          )}
                          {unlockTag && (
                            <span className={`pill ${tone}`} style={{ fontSize: 10.5 }}>
                              {unlockTag}
                            </span>
                          )}
                          <span className={`pill mono ${tone}`}>{pct}%</span>
                        </div>
                      </div>
                      <div className="muted mono" style={{ fontSize: 11.5 }}>
                        {bi(`直通 ${item.reachable}/${item.total}`, `OK ${item.reachable}/${item.total}`)}
                        {item.challenge > 0 ? bi(` · 验证 ${item.challenge}`, ` · Chal ${item.challenge}`) : ''}
                        {item.blocked > 0 ? bi(` · 拒绝 ${item.blocked}`, ` · Blk ${item.blocked}`) : ''}
                        {avgLat != null ? ` · ${avgLat}ms` : ''}
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )}
      </section>

      <RuleRecorderModal
        open={recorderOpen}
        config={config}
        initialConnections={connections}
        defaultLineId={
          effectiveLineFilter === 'all' ||
          effectiveLineFilter === '__smart_direct_cn__' ||
          effectiveLineFilter === '__smart_fallback__'
            ? activeVerifyLine?.id
            : effectiveLineFilter
        }
        masked={masked}
        bi={bi}
        onClose={() => setRecorderOpen(false)}
        onApplyPacRules={onBatchUpsertPacRules}
        onAddBypassDomains={
          onBatchAddBypassDomains ??
          (async (domains) => {
            for (const d of domains) {
              await onAddBypassDomain(d)
            }
          })
        }
        onSyncLineWhitelist={onSyncLineWhitelist}
        onCopyText={onCopyText}
      />
    </div>
  )
}
