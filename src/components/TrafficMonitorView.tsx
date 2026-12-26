import {
  Activity,
  ArrowUpDown,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  Flame,
  Globe,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import { Fragment, useEffect, useMemo, useRef, useState } from 'react'
import { auditProcessBypasses, openExternal, verifyTargetRoute } from '../api'
import { maskIpDisplay } from '../data/geo-places'
import type {
  ConnectionRecord,
  DashboardState,
  FixedLineConfig,
  ProcessBypassAudit,
  RouteVerifyResult,
  StudioConfig,
} from '../types'

type MonitorTab = 'trace' | 'bypass' | 'hogs' | 'matrix'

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
  return unbracketed.trim().replace(/\.+$/, '').toLowerCase()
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
  // strictWhitelist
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
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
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
  if (!text) return ''
  if (!masked) return text
  return text.replace(/\b(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}\b/g, '$1.•••.•••')
}

export function TrafficMonitorView({
  state,
  bi,
  busy,
  masked = false,
  onClearConnections,
  onBatchUpsertPacRules,
  onAddBypassDomain,
  onAllowDomainGuardHost,
  onProbeCoreSites,
  onCheckUpstream,
  onCopyText,
}: {
  state: DashboardState
  bi: (zh: string, en: string) => string
  busy: string | null
  masked?: boolean
  onClearConnections: () => void
  onBatchUpsertPacRules: (domains: string[], lineId: string, note?: string) => Promise<void>
  onAddBypassDomain: (domain: string) => Promise<void>
  onAllowDomainGuardHost?: (lineId: string, host: string) => Promise<void>
  onProbeCoreSites: (lineId: string) => void
  onCheckUpstream: () => void
  onCopyText: (text: string, label: string) => void
}) {
  const { config, snapshots, probes, connections, dailyTrafficBytes } = state
  const [activeTab, setActiveTab] = useState<MonitorTab>('trace')
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'ok' | 'issue'>('all')
  const [lineFilter, setLineFilter] = useState<string>('all')
  const [search, setSearch] = useState<string>('')
  const [frozen, setFrozen] = useState<boolean>(false)
  const [frozenConns, setFrozenConns] = useState<ConnectionRecord[] | null>(null)
  const [expandedConnId, setExpandedConnId] = useState<string | null>(null)

  // Live speed & 32-point dual bandwidth history
  const totalUp = useMemo(() => snapshots.reduce((s, x) => s + x.bytesUp, 0), [snapshots])
  const totalDown = useMemo(() => snapshots.reduce((s, x) => s + x.bytesDown, 0), [snapshots])
  const activeConns = useMemo(
    () => snapshots.reduce((s, x) => s + x.activeConnections, 0),
    [snapshots],
  )

  const prevRef = useRef<{ ts: number; up: number; down: number } | null>(null)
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
    if (prev && now > prev.ts) {
      const dt = Math.max(0.5, (now - prev.ts) / 1000)
      const upBps = Math.max(0, Math.round((totalUp - prev.up) / dt))
      const downBps = Math.max(0, Math.round((totalDown - prev.down) / dt))
      setRates({ upBps, downBps })
      if (upBps + downBps > 0 || activeConns > 0) {
        setDownSeries((old) => [...old.slice(-31), downBps])
        setUpSeries((old) => [...old.slice(-31), upBps])
      }
    }
    prevRef.current = { ts: now, up: totalUp, down: totalDown }
  }, [totalUp, totalDown, activeConns])

  // "Am I walking the right IP?" 4-in-1 route verifier + OS process bypass auditor
  const [verifyDomain, setVerifyDomain] = useState<string>('claude.ai')
  const [verifyBusy, setVerifyBusy] = useState<boolean>(false)
  const [verifyResult, setVerifyResult] = useState<RouteVerifyResult | null>(null)
  const [auditBusy, setAuditBusy] = useState<boolean>(false)
  const [manualAudits, setManualAudits] = useState<ProcessBypassAudit[] | null>(null)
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
    } finally {
      setAuditBusy(false)
    }
  }

  const activeLines = useMemo(
    () => config.lines.filter((l) => !l.standby && l.localPort > 0),
    [config.lines],
  )

  const activeVerifyLine =
    (lineFilter !== 'all' ? activeLines.find((l) => l.id === lineFilter) : null) ??
    activeLines[0] ??
    null
  const localApiPort = config.localApiPort || 18199
  const browserVerifyUrl = `http://127.0.0.1:${localApiPort}/verify${
    activeVerifyLine && activeVerifyLine.localPort > 0 ? `?port=${activeVerifyLine.localPort}` : ''
  }`

  const handleRunVerify = async (domainOverride?: string) => {
    const target = (domainOverride ?? verifyDomain).trim()
    if (!target) return
    if (domainOverride) setVerifyDomain(domainOverride)
    setVerifyBusy(true)
    try {
      const res = await verifyTargetRoute(target, activeVerifyLine?.id ?? null)
      setVerifyResult(res)
    } finally {
      setVerifyBusy(false)
    }
  }

  const displayedSource = frozen && frozenConns ? frozenConns : connections

  const stats = useMemo(() => {
    let healthy = 0
    let issues = 0
    let live = 0
    for (const c of displayedSource) {
      const isIssue =
        Boolean(c.error) ||
        c.inboundProtocol === 'blocked' ||
        c.inboundProtocol === 'guard-blocked'
      if (isIssue) issues += 1
      else healthy += 1
      if (c.active && !isIssue) live += 1
    }
    return { total: displayedSource.length, healthy, issues, live }
  }, [displayedSource])

  const filteredConns = useMemo(() => {
    const q = search.trim().toLowerCase()
    return displayedSource.filter((c) => {
      const isIssue =
        Boolean(c.error) ||
        c.inboundProtocol === 'blocked' ||
        c.inboundProtocol === 'guard-blocked'
      if (statusFilter === 'active' && (!c.active || isIssue)) return false
      if (statusFilter === 'ok' && isIssue) return false
      if (statusFilter === 'issue' && !isIssue) return false
      if (lineFilter !== 'all' && c.lineId !== lineFilter) return false
      if (q) {
        const p = probes[c.lineId]
        const hay = `${c.clientProcess ?? ''} ${c.targetHost}:${c.targetPort} ${c.lineName} ${
          p?.exitIp ?? ''
        } ${p?.countryCode ?? ''} ${c.error ?? ''}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
  }, [displayedSource, statusFilter, lineFilter, search, probes])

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

  const bypassSet = useMemo(
    () => new Set((config.bypassDomains ?? []).map((d) => d.trim().toLowerCase())),
    [config.bypassDomains],
  )

  const enabledPacDomains = useMemo(
    () => config.pacRules.filter((r) => r.enabled).map((r) => r.domain.trim().toLowerCase()),
    [config.pacRules],
  )

  // Top-5 heaviest traffic domains across recent connections
  const topTrafficHogs = useMemo(() => {
    const byHost = new Map<
      string,
      { host: string; bytes: number; count: number; topProcess: string }
    >()
    for (const c of displayedSource) {
      if (
        !c.targetHost ||
        c.targetHost.startsWith('(') ||
        c.inboundProtocol === 'blocked' ||
        c.inboundProtocol === 'guard-blocked'
      )
        continue
      const host = c.targetHost.trim().toLowerCase()
      const total = c.bytesDown + c.bytesUp
      const cur = byHost.get(host)
      if (cur) {
        cur.bytes += total
        cur.count += 1
        if (c.clientProcess && !cur.topProcess) cur.topProcess = c.clientProcess
      } else {
        byHost.set(host, {
          host,
          bytes: total,
          count: 1,
          topProcess: c.clientProcess ?? 'local',
        })
      }
    }
    return Array.from(byHost.values())
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, 5)
  }, [displayedSource])

  // Per-platform block / reachability matrix across all probed lines
  const platformMatrix = useMemo(() => {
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
      }
    >()
    for (const results of Object.values(state.siteProbes ?? {})) {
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
        }
        cur.total += 1
        if (s.status === 'reachable') cur.reachable += 1
        else if (s.status === 'challenge') cur.challenge += 1
        else cur.blocked += 1
        if (s.latencyMs != null) {
          cur.latSum += s.latencyMs
          cur.latCnt += 1
        }
        map.set(s.id, cur)
      }
    }
    return Array.from(map.values())
  }, [state.siteProbes])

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
                  const selected = lineFilter === s.lineId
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
                            {s.lineName}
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

        <section className="gh-box">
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
              {['claude.ai', 'chatgpt.com', 'tiktok.com', 'amazon.com', 'stripe.com'].map((d) => (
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
              ))}
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto', gap: 8 }}>
              <input
                className="input mono"
                value={verifyDomain}
                onChange={(e) => setVerifyDomain(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleRunVerify()
                }}
                placeholder={bi('输入任意域名或网址，如 claude.ai', 'Enter domain, e.g. claude.ai')}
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
                  {maskTextIps(verifyResult.verdict, masked)}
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
                    <strong style={{ color: verifyResult.matchesExpectedExit ? 'var(--gh-success-fg)' : 'var(--gh-danger-fg)' }}>
                      {verifyResult.observedExitIp
                        ? `${maskIpDisplay(verifyResult.observedExitIp, masked)} (${verifyResult.latencyMs ?? 0}ms${verifyResult.witnessConsistent === false ? ' · 多源分歧!' : ''})`
                        : bi('未连出', 'Failed')}
                    </strong>
                  </div>
                  <div className="mono muted">
                    ③ {bi('60秒真走流', '60s Gateway Hits')}:{' '}
                    <strong style={{ color: (verifyResult.recentGatewayHits60s ?? 0) > 0 ? 'var(--gh-success-fg)' : 'var(--gh-fg)' }}>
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
                    <strong style={{ color: (verifyResult.bypassLeakCount ?? 0) > 0 ? 'var(--gh-danger-fg)' : 'var(--gh-fg)' }}>
                      {verifyResult.bypassSummary || bi('0 旁路泄漏', '0 Leaks')}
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
                      {bi(`绑定 ${verifyResult.targetHost}`, `Bind ${verifyResult.targetHost}`)}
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
                  '点击上方快捷域名或输入目标网站，实时核验 ① PAC 分流是否命中 ② 远端实测公网出口 IP 是否与锁定基线一致。',
                  'Pick or enter a host to verify both PAC rule match and the live public exit IP observed remotely.',
                )}
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Unified 3-Tab Telemetry Workbench (Live Trace | Top-5 Traffic Hogs | Platform Matrix) */}
      <section className="gh-box">
        <div className="gh-box-header" style={{ paddingTop: 0, paddingBottom: 0 }}>
          <div className="gh-underline-tabs" style={{ borderBottom: 'none' }}>
            <button
              type="button"
              className={`gh-underline-tab ${activeTab === 'trace' ? 'active' : ''}`}
              onClick={() => setActiveTab('trace')}
            >
              <Activity size={13} />
              <span>{bi('实时逐条流量', 'Live Trace')}</span>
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
              <span>{bi('耗流元凶 Top 5', 'Top-5 Hogs')}</span>
              <span className="gh-counter">{topTrafficHogs.length}</span>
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

          <div className="row-actions-nowrap" style={{ padding: '8px 0' }}>
            {activeTab === 'trace' && (
              <>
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
                  disabled={busy !== null || connections.length === 0}
                  onClick={onClearConnections}
                >
                  <Trash2 size={11} />
                  {bi('清空已结束', 'Clear')}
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

            {activeTab === 'matrix' && activeVerifyLine && (
              <>
                {activeLines.length > 1 && (
                  <select
                    className="select"
                    style={{ width: 'auto', minHeight: 26, padding: '1px 8px', fontSize: 11.5 }}
                    value={activeVerifyLine.id}
                    onChange={(e) => setLineFilter(e.target.value)}
                  >
                    {activeLines.map((l) => (
                      <option key={l.id} value={l.id}>
                        {l.name} (:{masked ? '••••' : l.localPort})
                      </option>
                    ))}
                  </select>
                )}
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busy !== null}
                  onClick={() => onProbeCoreSites(activeVerifyLine.id)}
                >
                  <RefreshCw size={11} />
                  {busy === `sites:${activeVerifyLine.id}`
                    ? bi('拨测中…', 'Probing…')
                    : bi('复测核心 6 站', 'Re-test Core 6')}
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
                gap: 10,
                flexWrap: 'wrap',
              }}
            >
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
                  {bi(`传输中 (${stats.live})`, `Live (${stats.live})`)}
                </button>
                <button
                  type="button"
                  aria-pressed={statusFilter === 'ok'}
                  onClick={() => setStatusFilter('ok')}
                >
                  {bi(`正常 (${stats.healthy})`, `Healthy (${stats.healthy})`)}
                </button>
                <button
                  type="button"
                  aria-pressed={statusFilter === 'issue'}
                  onClick={() => setStatusFilter('issue')}
                >
                  <span className="dot dot-danger" />
                  {bi(`拦截/异常 (${stats.issues})`, `Blocked/Err (${stats.issues})`)}
                </button>
              </div>

              <div className="row-actions" style={{ gap: 8 }}>
                <select
                  className="select"
                  style={{ width: 'auto', minHeight: 28, padding: '2px 8px', fontSize: 12 }}
                  value={
                    lineFilter !== 'all' && !activeLines.some((l) => l.id === lineFilter)
                      ? 'all'
                      : lineFilter
                  }
                  onChange={(e) => setLineFilter(e.target.value)}
                >
                  <option value="all">{bi('全部固定专线', 'All Fixed Lines')}</option>
                  {activeLines.map((l) => (
                    <option key={l.id} value={l.id}>
                      {l.name} (:{masked ? '••••' : l.localPort})
                    </option>
                  ))}
                </select>
                <div style={{ position: 'relative', width: 220 }}>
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
                    placeholder={bi('搜索网站、进程、出口 IP…', 'Search host, process, exit IP…')}
                  />
                </div>
              </div>
            </div>

            {filteredConns.length === 0 ? (
              <div className="gh-box-body">
                <div className="empty-state">
                  {connections.length === 0
                    ? bi(
                        '暂无连接记录。启动隔离浏览器、AdsPower 指纹环境或在日常 Chrome 开启扩展访问网站后，每条连接的来源软件、经过链路与实走固定 IP 将实时出现在这里。',
                        'No connections recorded yet. Traffic through your fixed-IP ports will appear here live.',
                      )
                    : bi('当前筛选条件下暂无匹配记录。', 'No connections match the active filters.')}
                </div>
              </div>
            ) : (
              <div className="monitor-table-scroll">
                <table className="table table-compact table-sticky">
                  <thead>
                    <tr>
                      <th style={{ width: 92, paddingLeft: 16 }}>{bi('状态', 'Status')}</th>
                      <th style={{ width: 112 }}>{bi('来源软件', 'App / Process')}</th>
                      <th>{bi('目标网站 / 地址', 'Destination')}</th>
                      <th style={{ width: 150 }}>{bi('经过链路', 'Hop Route')}</th>
                      <th style={{ width: 184 }}>{bi('实走固定出口 IP', 'Actual Fixed Exit')}</th>
                      <th style={{ width: 104, textAlign: 'right' }}>{bi('上下行流量', 'Up / Down')}</th>
                      <th style={{ width: 76, textAlign: 'right', paddingRight: 16 }}>
                        {bi('时间', 'Time')}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredConns.map((c) => {
                      const line = lineById.get(c.lineId)
                      const probe = probes[c.lineId]
                      const isBlocked = c.inboundProtocol === 'blocked'
                      const isGuardBlocked = c.inboundProtocol === 'guard-blocked'
                      const hasErr = Boolean(c.error)
                      const dialFailed = !isBlocked && !isGuardBlocked && hasErr && c.bytesDown === 0
                      const hasVerifiedProbe = Boolean(probe?.ok && probe?.exitIp)
                      const expanded = expandedConnId === c.id
                      const verifiedIp = maskIpDisplay(probe?.exitIp ?? line?.lockedIp, masked)
                      const cc = probe?.countryCode ?? line?.lockedCountryCode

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
                                  {bi('传输中', 'Live')}
                                </span>
                              ) : (
                                <span className="gh-label gh-label-ok">{bi('正常', 'OK')}</span>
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
                              title={`${c.targetHost}${c.targetPort ? `:${c.targetPort}` : ''}`}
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
                                  {c.targetHost}
                                  {c.targetPort ? `:${c.targetPort}` : ''}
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
                              title={c.viaUpstream ?? undefined}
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
                                    {c.lineName}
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
                                    {c.lineName}
                                  </span>
                                </div>
                              )}
                            </td>

                            <td
                              className="mono"
                              style={{ textAlign: 'right', whiteSpace: 'nowrap', fontSize: 11 }}
                            >
                              <div>↓ {formatBytes(c.bytesDown)}</div>
                              <div className="muted">↑ {formatBytes(c.bytesUp)}</div>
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
                              <div>
                                {c.active ? bi('活跃', 'live') : formatDuration(c.startedAt, c.closedAt)}
                              </div>
                            </td>
                          </tr>

                          {expanded && (
                            <tr style={{ background: 'var(--gh-subtle)' }}>
                              <td colSpan={7} style={{ padding: '10px 18px' }}>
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
                                  </div>
                                  <div>
                                    <div className="muted">{bi('完整目标与前置上游', 'Target & Upstream Hop')}</div>
                                    <div className="mono" style={{ wordBreak: 'break-all' }}>
                                      {c.targetHost}:{c.targetPort}
                                      {c.viaUpstream ? ` via ${c.viaUpstream}` : ''}
                                    </div>
                                  </div>
                                  <div>
                                    <div className="muted">
                                      {bi('归属出口详情 / 拦截说明', 'Verified Exit / Reason')}
                                    </div>
                                    <div style={{ color: hasErr ? 'var(--gh-danger-fg)' : 'var(--gh-fg)' }}>
                                      {hasErr
                                        ? maskTextIps(c.error, masked)
                                        : `${verifiedIp} · ${
                                            [probe?.country, probe?.city, probe?.asn]
                                              .filter(Boolean)
                                              .join(' · ') || c.lineName
                                          }`}
                                    </div>
                                  </div>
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

        {/* TAB 2: OS-Level Read-Only Process Bypass Audit */}
        {activeTab === 'bypass' && (
          <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div className="muted" style={{ fontSize: 12 }}>
              {bi(
                '纯只读调用系统 Socket 表（零虚拟网卡驱动、无需管理员权限），核查已启动的隔离浏览器、终端与绑定软件是否 100% 走分配的 :1810x 端口；一旦发现绕过端口直连公网 IPv4/IPv6 或误连 Clash/v2rayN 端口立即标红报警。',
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
                            {a.lineName} (:{masked ? '••••' : a.expectedPort})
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
                              {lk.protocol.toUpperCase()} → {maskIpDisplay(lk.remoteAddr, masked)}:{lk.remotePort} (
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

        {/* TAB 3: Top-5 Traffic Hogs */}
        {activeTab === 'hogs' && (
          <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div className="muted" style={{ fontSize: 12 }}>
              {bi(
                '按近期代理吞吐排行，快速揪出偷偷消耗按量住宅 IP 流量的大文件或更新域名；已在固定 IP 保护名单中的核心业务域名已锁定防止误排除。',
                'Ranked by recent proxy throughput to catch background downloaders draining metered residential IPs; PAC-protected core domains are safely locked.',
              )}
            </div>
            {topTrafficHogs.length === 0 ? (
              <div className="empty-state">
                {bi('暂无连接流量统计，产生代理请求后会自动揪出耗流量最大的前 5 个域名。', 'No traffic recorded yet.')}
              </div>
            ) : (
              (() => {
                const maxBytes = Math.max(1, topTrafficHogs[0]?.bytes ?? 1)
                return topTrafficHogs.map((item, idx) => {
                  const pct = Math.max(6, Math.round((item.bytes / maxBytes) * 100))
                  const isBypassed = bypassSet.has(item.host)
                  const isProtectedByPac = enabledPacDomains.some(
                    (d) => item.host === d || item.host.endsWith(`.${d}`),
                  )
                  return (
                    <div
                      key={item.host}
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'minmax(0, 1fr) auto',
                        gap: 12,
                        alignItems: 'center',
                        padding: '9px 12px',
                        borderRadius: 9,
                        border: '1px solid var(--gh-border-muted)',
                        background: 'var(--gh-subtle)',
                      }}
                    >
                      <div style={{ minWidth: 0, display: 'flex', flexDirection: 'column', gap: 5 }}>
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 8,
                            fontSize: 12.5,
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
                            title={`${item.host} (${item.topProcess})`}
                          >
                            #{idx + 1} {item.host}{' '}
                            <span className="muted" style={{ fontWeight: 400, fontSize: 11.5 }}>
                              · {item.topProcess} · {item.count} {bi('次连接', 'conns')}
                            </span>
                          </span>
                          <span className="mono" style={{ fontWeight: 600, fontSize: 12, flexShrink: 0 }}>
                            {formatBytes(item.bytes)}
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
                        <span className="pill pill-warn">{bi('已省流排除', 'Bypassed')}</span>
                      ) : isProtectedByPac ? (
                        <span
                          className="pill pill-ok"
                          title={bi(
                            '该域名处于固定 IP 分流保护名单中，已锁定防误触排除',
                            'Protected by your Fixed-IP PAC rules',
                          )}
                        >
                          {bi('固定 IP 保护中', 'Fixed-IP Protected')}
                        </span>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy !== null}
                          onClick={() => void onAddBypassDomain(item.host)}
                        >
                          {bi('省流排除', 'Bypass')}
                        </button>
                      )}
                    </div>
                  )
                })
              })()
            )}
          </div>
        )}

        {/* TAB 3: Per-Platform Reachability Matrix */}
        {activeTab === 'matrix' && (
          <div className="gh-box-body">
            {platformMatrix.length === 0 ? (
              <div className="empty-state">
                {bi(
                  '点击右上角「复测核心 6 站」，即可汇总查看 Claude / ChatGPT / Gemini / Amazon / TikTok Shop / Stripe 在各专线下的直通率与风控状态。',
                  'Click "Re-test Core 6" to measure live reachability & challenge rates across core platforms.',
                )}
              </div>
            ) : (
              <div className="grid-3">
                {platformMatrix.slice(0, 6).map((item) => {
                  const pct = Math.round((item.reachable / Math.max(1, item.total)) * 100)
                  const avgLat = item.latCnt > 0 ? Math.round(item.latSum / item.latCnt) : null
                  const tone =
                    item.blocked > 0 ? 'pill-error' : item.challenge > 0 ? 'pill-warn' : 'pill-ok'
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
                        <span className={`pill mono ${tone}`}>{pct}%</span>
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
    </div>
  )
}
