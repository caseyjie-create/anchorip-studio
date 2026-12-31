import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Dices,
  Download,
  Eye,
  EyeOff,
  FlaskConical,
  Gauge,
  Layers,
  Lock,
  Pause,
  Pencil,
  Play,
  Plus,
  QrCode,
  Radar,
  RefreshCw,
  Search,
  ShieldCheck,
  Stethoscope,
  Terminal,
  Trash2,
  Upload,
  Wifi,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { actionMenuStyle, listenForMenuDismiss, type ActionMenuStyle } from '../utils/action-menu'
import {
  checkLanFirewallStatus,
  detectAntidetectBrowsers,
  detectStickyTemplate,
  diagnoseLineConnectivity,
  exportPortPoolTemplate,
  openExternal,
  pushLinesToAntidetectBrowser,
  queryAsnRadar,
  reassignPoolPorts,
  testSshJumpConnection,
} from '../api'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from '../data/geo-places'
import type {
  AntidetectStatus,
  AsnRadarReport,
  ChainMode,
  DashboardState,
  DomainGuardMode,
  FixedLineConfig,
  LanFirewallStatus,
  LineDiagnosisReport,
  PreverifiedBatchImportItem,
  ProbeReport,
  ProtectionMode,
  ProxyProtocol,
  SiteCheckResult,
  SshAuthMethod,
} from '../types'
import { canInitializeBaseline } from '../utils/line-verification'
import { encodeQrMatrix } from '../utils/qrcode'
import { AntidetectAuditPanel } from './AntidetectAuditPanel'
import { BatchVerifyModal } from './BatchVerifyModal'
import { ChainModePicker, parseQuickProxy, recommendChainMode } from './ChainModePicker'
import { LineBenchmarkModal } from './LineBenchmarkModal'
import { PurityScorecard } from './PurityScorecard'
import { StickyRollModal } from './StickyRollModal'
import { VpsDeployModal } from './VpsDeployModal'

function maskDiagFreeText(text: string | null | undefined, masked: boolean): string {
  return maskFreeTextIpsAndPorts(text, masked)
}

// A sentinel can witness a new IP before the full check, and a cached location carries no failure.
function isPendingProbe(report: ProbeReport): boolean {
  return report.ok ? report.grade === '-' : report.error == null
}

function ipv4Subnet24(ip?: string | null): string | null {
  if (!ip) return null
  const parts = ip.trim().split('.')
  if (parts.length !== 4) return null
  if (parts.some((p) => !/^\d+$/.test(p) || Number(p) > 255)) return null
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`
}

export function LinesPoolView({
  state,
  bi,
  busy,
  masked = false,
  focusLineId,
  onConsumeFocusLine,
  onUpsertLine,
  onCreateAndProbeLine,
  onReplaceLineExit,
  onPromoteStandby,
  onBatchImport,
  onDeleteLine,
  onProbeLine,
  onProbeAll,
  onProbeLineSites,
  onBatchSetLock,
  onSetLock,
  onConfirmSwap,
  onTogglePause,
  onToggleLanShare,
  onProbeAdhoc,
  onProbeAdhocSites,
  onClearHealthHistory,
  onRefreshState,
  onCopyText,
  onNotify,
}: {
  state: DashboardState
  bi: (zh: string, en: string) => string
  busy: string | null
  masked?: boolean
  focusLineId?: string | null
  onConsumeFocusLine?: () => void
  onUpsertLine: (line: FixedLineConfig, expected?: FixedLineConfig) => Promise<void>
  onCreateAndProbeLine: (
    line: FixedLineConfig,
  ) => Promise<{ line: FixedLineConfig; report: ProbeReport | null } | null>
  onReplaceLineExit: (params: {
    lineId: string
    rawProxy?: string | null
    providerName?: string | null
    expiresAt?: string | null
    monthlyCostUsd?: number | null
  }) => Promise<void>
  onBatchImport: (
    raw: string,
    chainMode: ChainMode,
    options?: { standby?: boolean; preverified?: PreverifiedBatchImportItem[] },
  ) => Promise<void>
  onPromoteStandby?: (targetLineId: string, standbyLineId: string) => Promise<void>
  onDeleteLine: (lineId: string) => Promise<void>
  onProbeLine: (lineId: string) => void
  onProbeAll: () => void
  onProbeLineSites: (lineId: string, suite: string, customUrl?: string) => void
  onBatchSetLock: (mode: ProtectionMode) => Promise<void>
  onSetLock: (
    lineId: string,
    mode: ProtectionMode,
    lockedIp: string | null,
    lockedCountryCode: string | null,
  ) => Promise<void>
  onConfirmSwap: (lineId: string) => void
  onTogglePause: (lineId: string, paused: boolean) => void
  onToggleLanShare: (
    lineId: string,
    enabled: boolean,
    regeneratePassword?: boolean,
  ) => Promise<void>
  onProbeAdhoc: (rawProxy: string, chainMode: ChainMode) => Promise<ProbeReport>
  onProbeAdhocSites: (params: {
    rawProxy: string
    chainMode: ChainMode
    suite: string
    customUrls?: string[] | null
  }) => Promise<SiteCheckResult[]>
  onClearHealthHistory?: (lineId: string) => Promise<void>
  onRefreshState?: () => Promise<void>
  onCopyText: (text: string, label: string) => void
  onNotify: (kind: 'ok' | 'error', text: string) => void
}) {
  const { config, snapshots, probes } = state
  const [lineModalOpen, setLineModalOpen] = useState(false)
  const [lineModalTab, setLineModalTab] = useState<'basic' | 'security' | 'billing' | 'automation'>('basic')
  const [editingLine, setEditingLine] = useState<FixedLineConfig | null>(null)
  const editorRevision = useRef(0)
  const stickyRevision = useRef(0)
  const latestLines = useRef(config.lines)
  useEffect(() => { latestLines.current = config.lines }, [config.lines])
  const [batchOpen, setBatchOpen] = useState(false)
  const [batchVerifyOpen, setBatchVerifyOpen] = useState(false)
  const [selectedTag, setSelectedTag] = useState<string>('all')
  const [expandedLineId, setExpandedLineId] = useState<string | null>(config.lines[0]?.id ?? null)
  const [detailTab, setDetailTab] = useState<'purity' | 'diag' | 'health' | 'connect'>('purity')
  const [batchText, setBatchText] = useState('')
  const [batchChainMode, setBatchChainMode] = useState<ChainMode>('upstreamChain')

  // Smooth Exit Swap modal state (Keep localPort & all bindings)
  const [swapTarget, setSwapTarget] = useState<FixedLineConfig | null>(null)
  const [swapRawProxy, setSwapRawProxy] = useState('')
  const [swapProvider, setSwapProvider] = useState('')
  const [swapExpires, setSwapExpires] = useState('')
  const [swapCost, setSwapCost] = useState('')

  // Ad-hoc Residential IP Acceptance Workbench
  const [adhocOpen, setAdhocOpen] = useState(false)
  const [adhocInput, setAdhocInput] = useState('')
  const [adhocChainMode, setAdhocChainMode] = useState<ChainMode>('upstreamChain')
  const [adhocReport, setAdhocReport] = useState<ProbeReport | null>(null)
  const [adhocSites, setAdhocSites] = useState<SiteCheckResult[] | undefined>(undefined)
  const [adhocBusy, setAdhocBusy] = useState(false)
  const [adhocSiteBusy, setAdhocSiteBusy] = useState(false)
  const adhocRevision = useRef(0)

  // Pool filter, multi-format export, safe delete guard, LAN Share modal & More action menus
  const [searchQuery, setSearchQuery] = useState('')
  const [deleteTarget, setDeleteTarget] = useState<FixedLineConfig | null>(null)
  const [lanTargetId, setLanTargetId] = useState<string | null>(null)
  const [showLanPass, setShowLanPass] = useState(false)
  const [lanFirewall, setLanFirewall] = useState<LanFirewallStatus | null>(null)
  const [lineMenu, setLineMenu] = useState<{
    lineId: string
    style: ActionMenuStyle
  } | null>(null)
  const [poolToolsMenu, setPoolToolsMenu] = useState<ActionMenuStyle | null>(null)

  // Port-Pool & Antidetect Browser Hub state
  const [antidetectOpen, setAntidetectOpen] = useState(false)
  const [antidetectStatus, setAntidetectStatus] = useState<AntidetectStatus | null>(null)
  const [adsApiKey, setAdsApiKey] = useState('')
  const [poolStartPort, setPoolStartPort] = useState('18101')
  const [hubBusy, setHubBusy] = useState<string | null>(null)
  const [hubLogs, setHubLogs] = useState<string[]>([])

  // 3-Second Smart Connectivity Doctor & 1-Click SSH Jump-VPS Deployer state
  const [doctorBusyId, setDoctorBusyId] = useState<string | null>(null)
  const [doctorReport, setDoctorReport] = useState<LineDiagnosisReport | null>(null)
  const [benchmarkTarget, setBenchmarkTarget] = useState<FixedLineConfig | null>(null)
  const [stickyRollTarget, setStickyRollTarget] = useState<FixedLineConfig | null>(null)
  const [asnRadarByAsn, setAsnRadarByAsn] = useState<Record<string, AsnRadarReport>>({})
  const [asnRadarBusy, setAsnRadarBusy] = useState<string | null>(null)
  const [stickyEnabled, setStickyEnabled] = useState(false)
  const [stickyTemplate, setStickyTemplate] = useState('')
  const [stickyTtlMins, setStickyTtlMins] = useState('30')
  const [stickyMinGrade, setStickyMinGrade] = useState('A')
  const [stickyMaxAttempts, setStickyMaxAttempts] = useState('6')
  const [autoFailoverStandby, setAutoFailoverStandby] = useState(false)
  const [failoverThreshold, setFailoverThreshold] = useState('3')
  const [vpsDeployOpen, setVpsDeployOpen] = useState(false)
  const [jumpKind, setJumpKind] = useState<'proxy' | 'ssh'>('proxy')
  const [sshHost, setSshHost] = useState('')
  const [sshPort, setSshPort] = useState('22')
  const [sshUser, setSshUser] = useState('root')
  const [sshAuthMethod, setSshAuthMethod] = useState<SshAuthMethod>('password')
  const [sshSecret, setSshSecret] = useState('')
  const [sshPassphrase, setSshPassphrase] = useState('')
  const [sshViaLocalProxy, setSshViaLocalProxy] = useState(true)
  const [sshExpectedFp, setSshExpectedFp] = useState<string | null>(null)
  const [sshChallenge, setSshChallenge] = useState<{
    host: string
    alg: string
    fingerprint: string
    mismatch?: boolean
  } | null>(null)
  const [sshTestBusy, setSshTestBusy] = useState(false)
  const [lanQrProto, setLanQrProto] = useState<'socks5' | 'http'>('socks5')
  const isEn = bi('zh', 'en') === 'en'

  const lanTarget = config.lines.find((l) => l.id === lanTargetId) ?? null
  const menuLine = lineMenu ? config.lines.find((l) => l.id === lineMenu.lineId) ?? null : null
  const menuLineSnap = menuLine ? snapshots.find((s) => s.lineId === menuLine.id) : undefined

  useEffect(() => {
    if (!lanTarget || !lanTarget.lanShare) {
      setLanFirewall(null)
      return
    }
    void checkLanFirewallStatus(lanTarget.localPort).then(setLanFirewall)
  }, [lanTarget?.id, lanTarget?.lanShare, lanTarget?.localPort])

  const activePortLines = useMemo(
    () => config.lines.filter((l) => !l.standby && l.localPort > 0),
    [config.lines],
  )
  const enabledActivePortLines = useMemo(
    () => activePortLines.filter((l) => l.enabled),
    [activePortLines],
  )

  const openAntidetectHub = () => {
    const minPort = activePortLines.length
      ? Math.min(...activePortLines.map((l) => l.localPort))
      : 18101
    setPoolStartPort(String(minPort > 0 ? minPort : 18101))
    setHubLogs([])
    setAntidetectOpen(true)
    void detectAntidetectBrowsers().then(setAntidetectStatus)
  }

  const handlePushToAntidetect = async (vendor: 'adspower' | 'bitbrowser') => {
    if (enabledActivePortLines.length === 0) return
    setHubBusy(vendor)
    try {
      const res = await pushLinesToAntidetectBrowser({
        vendor,
        lineIds: enabledActivePortLines.map((l) => l.id),
        apiKey: adsApiKey.trim() || null,
      })
      setHubLogs(res.details)
      if (res.createdCount > 0) {
        onNotify(
          'ok',
          bi(
            `成功向 ${vendor === 'adspower' ? 'AdsPower' : '比特浏览器'} 推送创建 ${res.createdCount} 个固定 IP 环境！`,
            `Created ${res.createdCount} profile(s) in ${vendor}`,
          ),
        )
      } else {
        onNotify('error', res.details[0] ?? bi('未成功连接本机指纹浏览器 API', 'Local API unreachable'))
      }
    } catch (err) {
      onNotify('error', String(err))
    } finally {
      setHubBusy(null)
    }
  }

  const handleDownloadPoolTemplate = async (format: string, ext: string) => {
    if (enabledActivePortLines.length === 0) {
      onNotify('error', bi('当前暂无已启用的在网端口专线可导出（热备池不分配本地端口）', 'No enabled port-bound lines to export'))
      return
    }
    const content = await exportPortPoolTemplate(
      format,
      enabledActivePortLines.map((l) => l.id),
    )
    const blob = new Blob(['\uFEFF' + content], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `AnchorIP-PortPool-${format}-${new Date().toISOString().slice(0, 10)}.${ext}`
    a.click()
    URL.revokeObjectURL(url)
    onNotify('ok', bi('已生成并下载指纹浏览器端口池批量导入文件', 'Downloaded port-pool import template'))
  }

  const handleReassignPorts = async () => {
    const p = Number(poolStartPort.trim())
    if (!Number.isInteger(p) || p < 1024 || p > 60000) {
      onNotify('error', bi('起始端口请输入 1024 ~ 60000 之间的数字', 'Port must be 1024..60000'))
      return
    }
    if (activePortLines.length === 0) return
    setHubBusy('reassign')
    try {
      const nextCfg = await reassignPoolPorts(p)
      await onRefreshState?.()
      const assigned = (nextCfg?.lines ?? [])
        .filter((l) => !l.standby && l.localPort > 0)
        .map((l) => l.localPort)
        .sort((a, b) => a - b)
      const minP = assigned[0] ?? p
      const maxP = assigned[assigned.length - 1] ?? p + Math.max(0, activePortLines.length - 1)
      const count = assigned.length || activePortLines.length
      onNotify(
        'ok',
        bi(
          `端口池已按 :${minP} ~ :${maxP} 连续重排并无缝生效${
            config.lines.length > count
              ? `（${config.lines.length - count} 条热备池保持不占端口）`
              : ''
          }`,
          `Reassigned ${count} sequential port(s): :${minP} ~ :${maxP}`,
        ),
      )
    } catch (err) {
      onNotify('error', String(err))
    } finally {
      setHubBusy(null)
    }
  }

  const handleRunDoctor = async (lineId: string) => {
    setDoctorBusyId(lineId)
    try {
      const rep = await diagnoseLineConnectivity(lineId)
      setDoctorReport(rep)
    } catch (err) {
      onNotify('error', String(err))
    } finally {
      setDoctorBusyId(null)
    }
  }

  useEffect(() => {
    if (!focusLineId) return
    if (config.lines.some((l) => l.id === focusLineId)) {
      setSearchQuery('')
      setSelectedTag('all')
      setExpandedLineId(focusLineId)
      setDetailTab('purity')
    }
    onConsumeFocusLine?.()
  }, [focusLineId, config.lines, onConsumeFocusLine])

  useEffect(() => {
    if (!lineMenu && !poolToolsMenu) return
    return listenForMenuDismiss(() => {
      setLineMenu(null)
      setPoolToolsMenu(null)
    })
  }, [lineMenu, poolToolsMenu])

  useEffect(() => {
    if (!expandedLineId || !config.lines.some((l) => l.id === expandedLineId)) {
      setExpandedLineId(config.lines[0]?.id ?? null)
    }
  }, [config.lines, expandedLineId])

  const openPoolToolsMenu = (e: React.MouseEvent<HTMLButtonElement>) => {
    e.stopPropagation()
    setLineMenu(null)
    if (poolToolsMenu) {
      setPoolToolsMenu(null)
      return
    }
    setPoolToolsMenu(actionMenuStyle(e.currentTarget))
  }

  const openLineMenu = (e: React.MouseEvent<HTMLButtonElement>, lineId: string) => {
    e.stopPropagation()
    setPoolToolsMenu(null)
    if (lineMenu?.lineId === lineId) {
      setLineMenu(null)
      return
    }
    setLineMenu({ lineId, style: actionMenuStyle(e.currentTarget) })
  }

  // Add / Edit line form state
  const [quickPaste, setQuickPaste] = useState('')
  const [showAdvancedFields, setShowAdvancedFields] = useState(false)
  const [autoLockOnAdd, setAutoLockOnAdd] = useState(true)
  const [name, setName] = useState('')
  const [localPort, setLocalPort] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [protocol, setProtocol] = useState<ProxyProtocol>('socks5')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('12321')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [chainMode, setChainMode] = useState<ChainMode>('upstreamChain')
  const [jumpProto, setJumpProto] = useState<ProxyProtocol>('socks5')
  const [jumpHost, setJumpHost] = useState('')
  const [jumpPort, setJumpPort] = useState('1080')
  const [jumpUser, setJumpUser] = useState('')
  const [jumpPass, setJumpPass] = useState('')
  const [providerName, setProviderName] = useState('IPDeep')
  const [expiresAt, setExpiresAt] = useState('')
  const [monthlyCost, setMonthlyCost] = useState('')
  const [dailyLimitMb, setDailyLimitMb] = useState('')
  const [pauseOnLimit, setPauseOnLimit] = useState(true)
  const [cycleLimitGb, setCycleLimitGb] = useState('')
  const [cycleResetDay, setCycleResetDay] = useState('1')
  const [pauseOnCycleLimit, setPauseOnCycleLimit] = useState(true)
  const [tagsInput, setTagsInput] = useState('')
  const [standby, setStandby] = useState(false)
  const [domainGuardMode, setDomainGuardMode] = useState<DomainGuardMode>('off')
  const [domainGuardRulesText, setDomainGuardRulesText] = useState('')
  const [domainGuardBlockHeavy, setDomainGuardBlockHeavy] = useState(false)
  const [note, setNote] = useState('')

  const poolStats = useMemo(() => {
    const ipOwners = new Map<string, string[]>()
    const subnetDistinctIps = new Map<string, Set<string>>()
    const asnDistinctIps = new Map<string, Set<string>>()
    let okCount = 0
    let failCount = 0
    let pendingCount = 0
    for (const line of config.lines) {
      const p = probes[line.id]
      if (!p) continue
      const pending = isPendingProbe(p)
      if (pending) pendingCount += 1
      if (p.ok && p.exitIp) {
        if (!pending) okCount += 1
        const arr = ipOwners.get(p.exitIp) ?? []
        arr.push(line.name)
        ipOwners.set(p.exitIp, arr)

        const sub = ipv4Subnet24(p.exitIp)
        if (sub) {
          const set = subnetDistinctIps.get(sub) ?? new Set<string>()
          set.add(p.exitIp)
          subnetDistinctIps.set(sub, set)
        }
        if (p.asn) {
          const set = asnDistinctIps.get(p.asn) ?? new Set<string>()
          set.add(p.exitIp)
          asnDistinctIps.set(p.asn, set)
        }
      } else if (!pending) {
        failCount += 1
      }
    }
    const duplicateIps = new Set<string>()
    for (const [ip, owners] of ipOwners.entries()) {
      if (owners.length > 1) duplicateIps.add(ip)
    }
    const collidingSubnets = new Set<string>()
    for (const [sub, ips] of subnetDistinctIps.entries()) {
      if (ips.size > 1) collidingSubnets.add(sub)
    }
    const sharedAsns = new Set<string>()
    for (const [asn, ips] of asnDistinctIps.entries()) {
      if (ips.size > 1) sharedAsns.add(asn)
    }
    return {
      total: config.lines.length,
      okCount,
      failCount,
      pendingCount,
      uniqueExitCount: ipOwners.size,
      duplicateGroupCount: duplicateIps.size,
      duplicateIps,
      sameSubnetGroupCount: collidingSubnets.size,
      collidingSubnets,
      sharedAsnCount: sharedAsns.size,
    }
  }, [config.lines, probes])

  const lineBindings = useMemo(() => {
    const map = new Map<string, { workspaces: string[]; pacDomains: string[]; apps: string[] }>()
    for (const l of config.lines) {
      map.set(l.id, {
        workspaces: config.workspaces.filter((w) => w.lineId === l.id).map((w) => w.name),
        pacDomains: config.pacRules.filter((r) => r.lineId === l.id).map((r) => r.domain),
        apps: config.appRoutes.filter((a) => a.lineId === l.id).map((a) => a.appName),
      })
    }
    return map
  }, [config.lines, config.workspaces, config.pacRules, config.appRoutes])

  const allTags = useMemo(() => {
    const set = new Set<string>()
    for (const l of config.lines) {
      for (const t of l.tags ?? []) {
        if (t.trim()) set.add(t.trim())
      }
    }
    return Array.from(set).sort()
  }, [config.lines])

  const standbyLines = useMemo(() => config.lines.filter((l) => l.standby), [config.lines])

  useEffect(() => {
    if (selectedTag === '__standby__' && standbyLines.length === 0) {
      setSelectedTag('all')
    } else if (
      selectedTag !== 'all' &&
      selectedTag !== '__standby__' &&
      !allTags.some((t) => t.toLowerCase() === selectedTag.toLowerCase())
    ) {
      setSelectedTag('all')
    }
  }, [selectedTag, standbyLines.length, allTags])

  const filteredLines = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return config.lines.filter((line) => {
      if (selectedTag === '__standby__' && !line.standby) return false
      if (selectedTag !== 'all' && selectedTag !== '__standby__') {
        if (!(line.tags ?? []).some((t) => t.toLowerCase() === selectedTag.toLowerCase())) {
          return false
        }
      }
      if (!q) return true
      const p = probes[line.id]
      const hay = [
        line.name,
        String(line.localPort),
        line.exit.host,
        line.providerName ?? '',
        line.note ?? '',
        ...(line.tags ?? []),
        p?.exitIp ?? '',
        p?.country ?? '',
        p?.countryCode ?? '',
        p?.city ?? '',
        p?.asn ?? '',
      ]
        .join(' ')
        .toLowerCase()
      return hay.includes(q)
    })
  }, [config.lines, probes, searchQuery, selectedTag])

  const upstreamOk = Boolean(state.upstreamHealth?.reachable)

  const closeLineModal = () => {
    editorRevision.current += 1
    stickyRevision.current += 1
    setLineModalOpen(false)
  }

  const openAddModal = () => {
    editorRevision.current += 1
    setEditingLine(null)
    setLineModalTab('basic')
    setQuickPaste('')
    setShowAdvancedFields(false)
    setAutoLockOnAdd(true)
    setName('')
    setLocalPort('')
    setEnabled(true)
    setProtocol('socks5')
    setHost('')
    setPort('12321')
    setUsername('')
    setPassword('')
    setChainMode(recommendChainMode(upstreamOk, null))
    setJumpProto('socks5')
    setJumpHost('')
    setJumpPort('1080')
    setJumpUser('')
    setJumpPass('')
    setJumpKind('proxy')
    setSshHost('')
    setSshPort('22')
    setSshUser('root')
    setSshAuthMethod('password')
    setSshSecret('')
    setSshPassphrase('')
    setSshViaLocalProxy(true)
    setSshExpectedFp(null)
    setSshChallenge(null)
    setProviderName('IPDeep')
    setExpiresAt('')
    setMonthlyCost('')
    setDailyLimitMb('')
    setPauseOnLimit(true)
    setCycleLimitGb('')
    setCycleResetDay('1')
    setPauseOnCycleLimit(true)
    setTagsInput('')
    setStandby(false)
    setDomainGuardMode('off')
    setDomainGuardRulesText('')
    setDomainGuardBlockHeavy(false)
    setStickyEnabled(false)
    setStickyTemplate('')
    setStickyTtlMins('30')
    setStickyMinGrade('A')
    setStickyMaxAttempts('6')
    setAutoFailoverStandby(false)
    setFailoverThreshold('3')
    setNote('')
    setLineModalOpen(true)
  }

  const openEditModal = (line: FixedLineConfig) => {
    editorRevision.current += 1
    setEditingLine(line)
    setLineModalTab('basic')
    setQuickPaste('')
    setShowAdvancedFields(true)
    setName(line.name)
    setLocalPort(line.localPort > 0 ? String(line.localPort) : '')
    setEnabled(line.enabled)
    setProtocol(line.exit.protocol)
    setHost(line.exit.host)
    setPort(String(line.exit.port))
    setUsername(line.exit.username ?? '')
    setPassword(line.exit.password ?? '')
    setChainMode(line.chainMode)
    setJumpProto(line.jump?.protocol ?? 'socks5')
    setJumpHost(line.jump?.host ?? '')
    setJumpPort(line.jump?.port ? String(line.jump.port) : '1080')
    setJumpUser(line.jump?.username ?? '')
    setJumpPass(line.jump?.password ?? '')
    setJumpKind(line.sshJump?.host ? 'ssh' : 'proxy')
    setSshHost(line.sshJump?.host ?? '')
    setSshPort(line.sshJump?.port ? String(line.sshJump.port) : '22')
    setSshUser(line.sshJump?.username ?? 'root')
    setSshAuthMethod(line.sshJump?.authMethod ?? 'password')
    setSshSecret(line.sshJump?.secret ?? '')
    setSshPassphrase(line.sshJump?.keyPassphrase ?? '')
    setSshViaLocalProxy(line.sshJump?.viaLocalProxy ?? true)
    setSshExpectedFp(line.sshJump?.expectedHostFingerprint ?? null)
    setSshChallenge(null)
    setProviderName(line.providerName ?? '')
    setExpiresAt(line.expiresAt ?? '')
    setMonthlyCost(line.monthlyCostUsd != null ? String(line.monthlyCostUsd) : '')
    setDailyLimitMb(line.dailyTrafficLimitMb != null ? String(line.dailyTrafficLimitMb) : '')
    setPauseOnLimit(line.pauseOnTrafficLimit ?? true)
    setCycleLimitGb(line.billingCycleLimitGb != null ? String(line.billingCycleLimitGb) : '')
    setCycleResetDay(String(line.billingCycleResetDay ?? 1))
    setPauseOnCycleLimit(line.pauseOnCycleLimit ?? true)
    setTagsInput((line.tags ?? []).join(', '))
    setStandby(Boolean(line.standby))
    setDomainGuardMode(line.domainGuard?.mode ?? 'off')
    setDomainGuardRulesText((line.domainGuard?.rules ?? []).join('\n'))
    setDomainGuardBlockHeavy(Boolean(line.domainGuard?.blockHeavyUpdates))
    setStickyEnabled(Boolean(line.stickySession?.enabled))
    setStickyTemplate(line.stickySession?.templateUsername ?? '')
    setStickyTtlMins(String(line.stickySession?.ttlMins ?? 30))
    setStickyMinGrade(line.stickySession?.targetMinGrade ?? 'A')
    setStickyMaxAttempts(String(line.stickySession?.maxRollAttempts ?? 6))
    setAutoFailoverStandby(Boolean(line.autoFailoverStandby))
    setFailoverThreshold(String(line.failoverConsecutiveThreshold ?? 3))
    setNote(line.note ?? '')
    setLineModalOpen(true)
  }

  const openSwapModal = (line: FixedLineConfig) => {
    setSwapTarget(line)
    setSwapRawProxy('')
    setSwapProvider(line.providerName ?? '')
    setSwapExpires(line.expiresAt ?? '')
    setSwapCost(line.monthlyCostUsd != null ? String(line.monthlyCostUsd) : '')
  }

  const handleQuickPasteChange = (val: string) => {
    const request = ++stickyRevision.current
    setQuickPaste(val)
    const parsed = parseQuickProxy(val)
    if (!parsed && parseQuickProxy(quickPaste)) {
      setHost('')
      setPort('')
      setUsername('')
      setPassword('')
    }
    if (parsed) {
      setProtocol(parsed.protocol)
      setHost(parsed.host)
      setPort(parsed.port)
      setUsername(parsed.username)
      setPassword(parsed.password)
      if (parsed.label && !name.trim()) setName(parsed.label)
      if (!editingLine) {
        const hasAuth = Boolean(parsed.username || parsed.password)
        setChainMode(recommendChainMode(upstreamOk, hasAuth))
      } else if (parsed.username.trim() !== (editingLine.exit.username ?? '').trim()) {
        if (!parsed.username.trim()) {
          setStickyEnabled(false)
          setStickyTemplate('')
        } else if (stickyEnabled || stickyTemplate.trim()) {
          setStickyTemplate('')
          void detectStickyTemplate(parsed.username.trim()).then((det) => {
            if (request !== stickyRevision.current) return
            if (det) {
              setStickyTemplate(det.templateUsername)
            } else {
              setStickyEnabled(false)
              setStickyTemplate('')
            }
          }).catch((err) => {
            if (request === stickyRevision.current) onNotify('error', String(err))
          })
        }
      }
    }
  }

  // Retesting the same input must also invalidate pending site checks and previous lock baselines.
  const resetAdhocResults = () => {
    adhocRevision.current += 1
    setAdhocReport(null)
    setAdhocSites(undefined)
    setAdhocBusy(false)
    setAdhocSiteBusy(false)
  }

  const handleSaveAdhocToPool = async () => {
    const parsed = parseQuickProxy(adhocInput)
    if (adhocBusy || !parsed || !adhocReport || !canInitializeBaseline(adhocReport)) return
    const revision = adhocRevision.current
    const res = await onCreateAndProbeLine({
      id: '',
      name:
        parsed.label ||
        [adhocReport.countryCode, adhocReport.city].filter(Boolean).join(' ') ||
        bi(`固定专线 #${config.lines.length + 1}`, `Fixed Line #${config.lines.length + 1}`),
      regionTag: adhocReport.countryCode ?? '',
      localPort: 0,
      enabled: true,
      chainMode: adhocChainMode,
      jump: null,
      exit: {
        protocol: parsed.protocol,
        host: parsed.host,
        port: Number(parsed.port),
        username: parsed.username || null,
        password: parsed.password || null,
      },
      lanShare: false,
      lanUsername: null,
      lanPassword: null,
      protectionMode: 'exactIpLock',
      lockedIp: adhocReport.exitIp ?? null,
      lockedCountryCode: adhocReport.countryCode ?? null,
      providerName: null,
      expiresAt: null,
      monthlyCostUsd: null,
      note: '',
    })
    if (res?.line && revision === adhocRevision.current) {
      setAdhocOpen(false)
      setAdhocInput('')
      resetAdhocResults()
      setExpandedLineId(res.line.id)
    }
  }

  const handleRunAdhoc = async () => {
    if (!adhocInput.trim()) return
    resetAdhocResults()
    const revision = adhocRevision.current
    setAdhocBusy(true)
    try {
      const report = await onProbeAdhoc(adhocInput, adhocChainMode)
      if (revision === adhocRevision.current) setAdhocReport(report)
    } catch (err) {
      if (revision === adhocRevision.current) onNotify('error', String(err))
    } finally {
      if (revision === adhocRevision.current) setAdhocBusy(false)
    }
  }

  const handleRunAdhocSites = async (suite: string, customUrl?: string) => {
    if (!adhocInput.trim() || !adhocReport?.ok || adhocBusy || adhocSiteBusy) return
    const revision = adhocRevision.current
    setAdhocSiteBusy(true)
    try {
      const fresh = await onProbeAdhocSites({
        rawProxy: adhocInput,
        chainMode: adhocChainMode,
        suite,
        customUrls: customUrl ? [customUrl] : null,
      })
      if (revision !== adhocRevision.current) return
      const isSingle = suite.trim().toLowerCase().startsWith('single:')
      const nextList = isSingle ? [...(adhocSites ?? [])] : fresh
      if (isSingle) {
        for (const item of fresh) {
          const idx = nextList.findIndex((x) => x.id === item.id)
          if (idx >= 0) nextList[idx] = item
          else nextList.push(item)
        }
      }
      setAdhocSites(nextList)
      const okCount = nextList.filter((r) => r.status === 'reachable').length
      onNotify(
        'ok',
        bi(
          `新购样本目标站直通拨测完成：${okCount}/${nextList.length} 可直通（已同步至 PNG 验收单）`,
          `Sample reachability check: ${okCount}/${nextList.length} reachable`,
        ),
      )
    } catch (err) {
      if (revision === adhocRevision.current) onNotify('error', String(err))
    } finally {
      if (revision === adhocRevision.current) setAdhocSiteBusy(false)
    }
  }

  const handleRequestDeleteLine = (line: FixedLineConfig) => {
    const b = lineBindings.get(line.id)
    const totalBound = (b?.workspaces.length ?? 0) + (b?.pacDomains.length ?? 0) + (b?.apps.length ?? 0)
    if (totalBound > 0) {
      setDeleteTarget(line)
    } else {
      void onDeleteLine(line.id)
    }
  }

  const hasSshCredential =
    Boolean(sshSecret.trim()) ||
    (sshAuthMethod === 'privateKey' && Boolean(editingLine?.sshJump?.keyPath))

  const isValidPort = (v: string, min = 1) => {
    const n = Number(v)
    return Number.isInteger(n) && n >= min && n <= 65535
  }

  const jumpValid =
    chainMode !== 'jumpChain' ||
    (jumpKind === 'ssh'
      ? Boolean(sshHost.trim()) && isValidPort(sshPort, 1) && Boolean(sshUser.trim()) && hasSshCredential
      : Boolean(jumpHost.trim()) && isValidPort(jumpPort, 1))

  const handleTestSshJump = async (confirmFp?: string) => {
    setSshTestBusy(true)
    try {
      const fpToUse = confirmFp ?? sshExpectedFp
      const res = await testSshJumpConnection({
        host: sshHost.trim(),
        port: Number(sshPort) || 22,
        username: sshUser.trim() || 'root',
        authMethod: sshAuthMethod,
        secret: sshSecret,
        keyPath: sshSecret.trim() ? null : (editingLine?.sshJump?.keyPath ?? null),
        keyPassphrase: sshPassphrase.trim() || null,
        viaLocalProxy: sshViaLocalProxy,
        expectedHostFingerprint: fpToUse,
      })
      if (confirmFp) setSshExpectedFp(confirmFp)
      setSshChallenge(null)
      onNotify(
        'ok',
        bi(
          maskFreeTextIpsAndPorts(res.message, masked),
          `SSH jump handshake & login succeeded (${maskIpDisplay(res.host, masked)}:${masked ? '••••' : res.port}, ${res.latencyMs}ms)`,
        ),
      )
    } catch (err) {
      const msg = String(err)
      if (msg.includes('SSH_HOST_KEY_VERIFY_REQUIRED|') || msg.includes('SSH_HOST_KEY_MISMATCH|')) {
        const hostM = msg.match(/host=([^|]+)/)
        const algM = msg.match(/alg=([^|]+)/)
        const fpM = msg.match(/fingerprint=([^|]+)/)
        setSshChallenge({
          host: hostM?.[1] ?? sshHost.trim(),
          alg: algM?.[1] ?? 'ssh',
          fingerprint: fpM?.[1] ?? '',
          mismatch: msg.includes('SSH_HOST_KEY_MISMATCH|'),
        })
      } else {
        onNotify('error', msg)
      }
    } finally {
      setSshTestBusy(false)
    }
  }

  const handleSaveLine = async () => {
    const revision = editorRevision.current
    if (quickPaste.trim() && !parseQuickProxy(quickPaste)) {
      setLineModalTab('basic')
      onNotify('error', bi(
        '粘贴的代理格式不完整，请更正或清空后手动填写。',
        'Complete the pasted proxy or clear it to enter the details manually.',
      ))
      return
    }
    const parsedPort = Number(port)
    if (!host.trim() || !Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setLineModalTab('basic')
      setShowAdvancedFields(true)
      onNotify(
        'error',
        bi(
          '请填写有效的出口代理地址与端口（1–65535 整数）',
          'Please enter a valid exit proxy host and port (1–65535)',
        ),
      )
      return
    }
    if (!jumpValid) {
      setLineModalTab('basic')
      onNotify('error', bi('请检查三跳跳板主机、端口或 SSH 登录凭据', 'Check jump host, port, or SSH credentials'))
      return
    }
    if (!standby && localPort.trim()) {
      const lp = Number(localPort)
      if (!Number.isInteger(lp) || lp < 1024 || lp > 65535) {
        setLineModalTab('basic')
        setShowAdvancedFields(true)
        onNotify('error', bi('本地固定端口须为 1024–65535 之间的整数', 'Local port must be an integer between 1024 and 65535'))
        return
      }
    }
    const cleanRuleToken = (raw: string) => {
      const noScheme = raw.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').trim()
      if (!noScheme) return ''
      if (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(noScheme)) return noScheme
      return (noScheme.split('/')[0] ?? '').trim()
    }
    const parsedGuardRules = domainGuardRulesText
      .split(/[\r\n,，]+/)
      .map(cleanRuleToken)
      .filter(Boolean)
    if (domainGuardMode === 'strictWhitelist' && parsedGuardRules.length === 0) {
      setLineModalTab('security')
      onNotify(
        'error',
        bi(
          '开启「严格白名单」模式时，请至少填写 1 条有效域名或 IPv4 网段',
          'Strict Whitelist mode requires at least 1 valid domain or IPv4 CIDR rule',
        ),
      )
      return
    }

    const parsedDailyLimitMb = (() => {
      const t = dailyLimitMb.trim()
      if (!t) return null
      const n = Number(t)
      if (!Number.isFinite(n) || n <= 0) return null
      return Math.max(1, Math.round(n))
    })()

    const parsedCycleLimitGb = (() => {
      const t = cycleLimitGb.trim()
      if (!t) return null
      const n = Number(t)
      if (!Number.isFinite(n) || n <= 0) return null
      return Math.round(n * 100) / 100
    })()

    const parsedMonthlyCost = (() => {
      const t = monthlyCost.trim()
      if (!t) return null
      const n = Number(t)
      return Number.isFinite(n) && n >= 0 ? n : null
    })()

    let resolvedStickyTemplate = stickyTemplate.trim()
    if (stickyEnabled && !resolvedStickyTemplate) {
      const request = ++stickyRevision.current
      const det = username.trim() ? await detectStickyTemplate(username.trim()).catch(() => null) : null
      if (revision !== editorRevision.current || request !== stickyRevision.current) return
      if (det?.templateUsername) {
        resolvedStickyTemplate = det.templateUsername
        setStickyTemplate(det.templateUsername)
      } else {
        setLineModalTab('automation')
        onNotify(
          'error',
          bi(
            '已勾选「启用动态粘性会话淘金模板」，请填写含 {session} 占位符的用户名模板（或点击从用户名自动识别）',
            'Sticky session enabled — please enter a {session} username template or click Auto-Detect',
          ),
        )
        return
      }
    }
    const stickyTemplateUnchanged =
      Boolean(resolvedStickyTemplate) &&
      resolvedStickyTemplate === (editingLine?.stickySession?.templateUsername ?? '').trim()

    // Tray and remote actions can update protection while the edit dialog remains open.
    const currentLine = editingLine && latestLines.current.find((l) => l.id === editingLine.id)
    if (editingLine && !currentLine) {
      onNotify('error', bi('该专线已被移除，请关闭编辑窗口', 'This line was removed. Close the editor.'))
      return
    }
    // A failover can replace the endpoint while keeping the line ID and port.
    const route = (l: FixedLineConfig) => JSON.stringify([
      l.exit, l.chainMode, l.jump, l.sshJump, l.enabled, l.standby, l.localPort,
    ])
    if (editingLine && currentLine && route(editingLine) !== route(currentLine)) {
      onNotify('error', bi(
        '专线连接配置已变化，请重新打开编辑窗口核对后再保存。',
        'Line routing changed. Reopen the editor to review the new connection before saving.',
      ))
      return
    }
    const parsedLocal = standby ? 0 : Number(localPort)
    const payload: FixedLineConfig = {
      id: editingLine?.id ?? '',
      name: name.trim() || bi(`固定专线 #${config.lines.length + 1}`, `Fixed Line #${config.lines.length + 1}`),
      regionTag: editingLine?.regionTag ?? '',
      localPort: standby
        ? 0
        : parsedLocal > 0
          ? parsedLocal
          : editingLine && !editingLine.standby
            ? editingLine.localPort
            : 0,
      enabled,
      chainMode,
      jump:
        chainMode === 'jumpChain' && jumpKind === 'proxy'
          ? {
              protocol: jumpProto,
              host: jumpHost.trim(),
              port: Number(jumpPort),
              username: jumpUser.trim() || null,
              password: jumpPass.trim() || null,
            }
          : null,
      sshJump:
        chainMode === 'jumpChain' && jumpKind === 'ssh'
          ? {
              host: sshHost.trim(),
              port: Number(sshPort) || 22,
              username: sshUser.trim() || 'root',
              authMethod: sshAuthMethod,
              secret: sshSecret,
              keyPath: sshSecret.trim() ? null : (editingLine?.sshJump?.keyPath ?? null),
              keyPassphrase: sshPassphrase.trim() || null,
              viaLocalProxy: sshViaLocalProxy,
              expectedHostFingerprint: sshExpectedFp,
            }
          : null,
      exit: {
        protocol,
        host: host.trim(),
        port: parsedPort,
        username: username.trim() || null,
        password: password.trim() || null,
      },
      lanShare: standby ? false : editingLine?.lanShare ?? false,
      lanUsername: editingLine?.lanUsername ?? null,
      lanPassword: editingLine?.lanPassword ?? null,
      manualPaused: currentLine?.manualPaused ?? false,
      quotaPaused: currentLine?.quotaPaused ?? false,
      protectionMode: currentLine
        ? currentLine.protectionMode
        : autoLockOnAdd
          ? 'exactIpLock'
          : 'alertOnly',
      lockedIp: currentLine?.lockedIp ?? null,
      lockedCountryCode: currentLine?.lockedCountryCode ?? null,
      providerName: providerName.trim() || null,
      expiresAt: expiresAt.trim() || null,
      monthlyCostUsd: parsedMonthlyCost,
      dailyTrafficLimitMb: parsedDailyLimitMb,
      pauseOnTrafficLimit: pauseOnLimit,
      billingCycleLimitGb: parsedCycleLimitGb,
      billingCycleResetDay:
        parsedCycleLimitGb != null
          ? Math.max(1, Math.min(31, Math.round(Number(cycleResetDay) || 1)))
          : null,
      pauseOnCycleLimit,
      tags: tagsInput
        .split(/[,，\s]+/)
        .map((s) => s.trim())
        .filter(Boolean),
      standby,
      domainGuard: {
        mode: domainGuardMode,
        rules: parsedGuardRules,
        blockHeavyUpdates: domainGuardBlockHeavy,
      },
      stickySession: resolvedStickyTemplate
        ? {
            enabled: stickyEnabled,
            templateUsername: resolvedStickyTemplate,
            ttlMins: Math.max(5, Math.min(1440, Math.round(Number(stickyTtlMins) || 30))),
            targetMinGrade: stickyMinGrade || 'A',
            maxRollAttempts: Math.max(1, Math.min(8, Math.round(Number(stickyMaxAttempts) || 6))),
            currentSessionId: stickyTemplateUnchanged
              ? (editingLine?.stickySession?.currentSessionId ?? null)
              : null,
            startedAt: stickyTemplateUnchanged
              ? (editingLine?.stickySession?.startedAt ?? null)
              : null,
          }
        : null,
      autoFailoverStandby: standby ? false : autoFailoverStandby,
      failoverConsecutiveThreshold: Math.max(
        2,
        Math.min(10, Math.round(Number(failoverThreshold) || 3)),
      ),
      createdAt: editingLine?.createdAt ?? null,
      note: note.trim(),
    }
    try {
      if (editingLine) {
        await onUpsertLine(payload, editingLine)
        if (revision === editorRevision.current) closeLineModal()
      } else {
        const res = await onCreateAndProbeLine(payload)
        if (res?.line && revision === editorRevision.current) {
          setExpandedLineId(res.line.id)
          closeLineModal()
        }
      }
    } catch {
      // Keep modal open when save fails so user can adjust fields without re-entering
    }
  }

  const handleConfirmSmoothSwap = async () => {
    if (!swapTarget || !swapRawProxy.trim()) return
    try {
      await onReplaceLineExit({
        lineId: swapTarget.id,
        rawProxy: swapRawProxy.trim(),
        providerName: swapProvider.trim() || null,
        expiresAt: swapExpires.trim() || null,
        monthlyCostUsd: swapCost.trim() ? Number(swapCost) || null : null,
      })
      setSwapTarget(null)
    } catch {
      // Keep modal open when swap fails so user retains input
    }
  }

  const handleBatchSubmit = async () => {
    if (!batchText.trim()) return
    try {
      await onBatchImport(batchText, batchChainMode)
      setBatchText('')
      setBatchOpen(false)
    } catch {
      // Keep modal open on parse/import error
    }
  }

  const handleExportLocalPorts = (fmt: 'adspower' | 'bitbrowser' | 'plain') => {
    const active = config.lines.filter((l) => l.enabled && !l.standby && l.localPort > 0)
    if (active.length === 0) {
      onNotify(
        'error',
        bi(
          '当前没有已启用的在网端口专线可复制（热备池 IP 不占用本地监听端口）',
          'No enabled port-bound lines available to copy',
        ),
      )
      return
    }
    let text = ''
    let label = ''
    if (fmt === 'adspower') {
      text = active.map((l) => `http://127.0.0.1:${l.localPort}  # ${l.name}`).join('\n')
      label = bi(
        `已复制 ${active.length} 条 AdsPower 脱敏本地端口清单（零密码暴露）`,
        `Copied ${active.length} AdsPower local ports (zero credentials)`,
      )
    } else if (fmt === 'bitbrowser') {
      text = active.map((l) => `socks5://127.0.0.1:${l.localPort}`).join('\n')
      label = bi(
        `已复制 ${active.length} 条 BitBrowser / HubStudio 本地 SOCKS5 端口清单`,
        `Copied ${active.length} BitBrowser/HubStudio local SOCKS5 ports`,
      )
    } else {
      text = active.map((l) => `127.0.0.1:${l.localPort}`).join('\n')
      label = bi(
        `已复制 ${active.length} 条纯本地端口清单 (127.0.0.1:port)`,
        `Copied ${active.length} plain local ports`,
      )
    }
    onCopyText(text, label)
  }

  const expandedLine = config.lines.find((l) => l.id === expandedLineId) ?? filteredLines[0] ?? config.lines[0]
  const expandedProbe = expandedLine ? probes[expandedLine.id] : undefined
  const pendingLabel = (report: ProbeReport) => report.lockTriggered
    ? bi('漂移锁定，待复核', 'Drift lock active, pending verification')
    : bi('待复核', 'Pending verification')
  const poolWarn = poolStats.duplicateGroupCount > 0 || poolStats.failCount > 0
  const poolPending = poolStats.pendingCount > 0
  const expandedUptime24h = expandedLine
    ? state.healthSummaries?.[expandedLine.id]?.h24?.uptimePct
    : undefined
  const lockedCount = config.lines.filter((l) => l.protectionMode === 'exactIpLock').length

  return (
    <div className="stack" style={{ overflowWrap: 'anywhere' }}>
      {/* Slim 4-Group Pool Command Toolbar */}
      <div
        className="gh-box"
        style={{ padding: '10px 14px', flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', flex: '1 1 300px', minWidth: 0 }}>
          <div style={{ position: 'relative', minWidth: 200, flex: '1 1 220px', maxWidth: 290 }}>
            <Search
              size={13}
              style={{
                position: 'absolute',
                left: 10,
                top: '50%',
                transform: 'translateY(-50%)',
                color: 'var(--gh-fg-muted)',
              }}
            />
            <input
              className="input"
              style={{ paddingLeft: 30, minHeight: 30, paddingTop: 4, paddingBottom: 4, fontSize: 12 }}
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={bi('搜索专线 / 端口 / 出口 IP / 服务商…', 'Filter name, port, IP, provider…')}
            />
          </div>

          <span className={`gh-label ${poolWarn ? 'gh-label-warn' : poolPending ? 'gh-label-info' : 'gh-label-ok'}`}>
            <span className={`dot ${poolWarn ? 'dot-warn' : poolPending ? 'dot-blue' : 'dot-ok'}`} />
            {bi(
              `${poolStats.okCount}/${poolStats.total} 健康 · ${poolStats.duplicateGroupCount} 重复 · ${poolStats.sameSubnetGroupCount} 同 /24 · ${lockedCount} 精确锁`,
              `${poolStats.okCount}/${poolStats.total} healthy · ${poolStats.duplicateGroupCount} dup · ${poolStats.sameSubnetGroupCount} /24`,
            )}
          </span>
        </div>

        <div className="row-actions" style={{ gap: 7 }}>
          <button type="button" className="btn btn-sm" onClick={() => setAdhocOpen((v) => !v)}>
            <FlaskConical size={12} />
            {bi('新购 IP 验货', 'Pre-Test IP')}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={openAntidetectHub}
            title={bi('打开指纹浏览器本机 API 一键同步、CSV 模板下载与连续端口编排中心', 'Open Antidetect Browser & Port-Pool Hub')}
          >
            <Layers size={12} />
            {bi('指纹浏览器中心', 'Antidetect Hub')}
          </button>
          <button type="button" className="btn btn-sm" onClick={openPoolToolsMenu}>
            <span>{bi('更多工具', 'Tools')}</span>
            <ChevronDown size={11} />
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={openAddModal}>
            <Plus size={12} />
            {bi('添加专线', 'Add Line')}
          </button>
        </div>
      </div>

      {poolToolsMenu && (
        <div
          className="action-menu"
          style={poolToolsMenu}
          onClick={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            className="action-menu-item"
            onClick={() => {
              setPoolToolsMenu(null)
              setBatchVerifyOpen(true)
            }}
          >
            <FlaskConical size={13} />
            <span>{bi('批量购前验货对比台（最多 50 条）', 'Batch Pre-Verify Workbench (Up to 50)')}</span>
          </button>
          <button
            type="button"
            className="action-menu-item"
            onClick={() => {
              setPoolToolsMenu(null)
              setBatchOpen(true)
            }}
          >
            <Upload size={13} />
            <span>{bi('批量导入代理清单', 'Batch Import Proxies')}</span>
          </button>
          <button
            type="button"
            className="action-menu-item"
            disabled={busy !== null || config.lines.length === 0}
            onClick={() => {
              setPoolToolsMenu(null)
              onProbeAll()
            }}
          >
            <RefreshCw size={13} />
            <span>{bi('全量体检与验重', 'Verify All & Dedup')}</span>
          </button>
          <button
            type="button"
            className="action-menu-item"
            disabled={busy !== null || config.lines.length === 0}
            onClick={() => {
              setPoolToolsMenu(null)
              void onBatchSetLock('exactIpLock')
            }}
          >
            <Lock size={13} />
            <span>{bi('全池一键开启精确 IP 锁', 'Exact-Lock All Lines')}</span>
          </button>
          <div className="action-menu-sep" />
          <button
            type="button"
            className="action-menu-item"
            disabled={enabledActivePortLines.length === 0}
            onClick={() => {
              setPoolToolsMenu(null)
              handleExportLocalPorts('adspower')
            }}
          >
            <Download size={13} />
            <span>{bi('复制 AdsPower 端口池 (HTTP)', 'Copy AdsPower Pool (HTTP)')}</span>
          </button>
          <button
            type="button"
            className="action-menu-item"
            disabled={enabledActivePortLines.length === 0}
            onClick={() => {
              setPoolToolsMenu(null)
              handleExportLocalPorts('bitbrowser')
            }}
          >
            <Download size={13} />
            <span>{bi('复制 BitBrowser 端口池 (SOCKS5)', 'Copy BitBrowser Pool (SOCKS5)')}</span>
          </button>
          <button
            type="button"
            className="action-menu-item"
            disabled={enabledActivePortLines.length === 0}
            onClick={() => {
              setPoolToolsMenu(null)
              handleExportLocalPorts('plain')
            }}
          >
            <Copy size={13} />
            <span>{bi('复制纯本地端口清单 (host:port)', 'Copy Plain Local Ports')}</span>
          </button>
        </div>
      )}

      {/* Standalone New-IP Acceptance Workbench */}
      {adhocOpen && (
        <div className="gh-box" style={{ borderColor: 'var(--gh-accent-border)' }}>
          <div className="gh-box-header">
            <h3 className="gh-box-title">
              <FlaskConical size={14} color="var(--gh-accent)" />
              {bi('住宅 IP 购买一键验收台（免入库即测、导出脱敏 PNG 验收单）', 'Ad-Hoc Residential IP Acceptance Tester')}
            </h3>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setAdhocOpen(false)}>
              {bi('收起', 'Close')}
            </button>
          </div>
          <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div className="muted">
              {bi(
                '刚买完住宅 IP 还没决定留用？粘贴一条代理地址立刻跑双源五项纯净度体检，不合格可保存脱敏验收图发给客服换 IP。',
                'Paste any freshly purchased proxy to verify dual-source purity & export a redacted PNG report before saving.',
              )}
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0,1fr) 210px auto', gap: 8 }}>
              <input
                className="input mono"
                value={adhocInput}
                onChange={(e) => {
                  setAdhocInput(e.target.value)
                  resetAdhocResults()
                }}
                placeholder={bi(
                  'socks5://user:pass@203.0.113.18:12321 或 ip:port:user:pass',
                  'socks5://user:pass@203.0.113.18:12321 or ip:port:user:pass',
                )}
              />
              <select
                className="select"
                value={adhocChainMode}
                onChange={(e) => {
                  setAdhocChainMode(e.target.value as ChainMode)
                  resetAdhocResults()
                }}
              >
                <option value="upstreamChain">{bi('经由本机上游两跳测试', 'Test via Local Upstream')}</option>
                <option value="direct">{bi('直连代理测试', 'Test Direct')}</option>
              </select>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={adhocBusy || !adhocInput.trim()}
                onClick={() => void handleRunAdhoc()}
              >
                {adhocBusy ? bi('验收体检中…', 'Testing…') : bi('立即五项验收', 'Run Acceptance')}
              </button>
            </div>
            {adhocReport && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {adhocReport.ok ? (
                  <>
                    {adhocReport.rotationDetected ? (
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 10,
                          flexWrap: 'wrap',
                          background: 'var(--gh-danger-bg)',
                          border: '1px solid var(--gh-danger-border)',
                          borderRadius: 8,
                          padding: '8px 12px',
                        }}
                      >
                        <span style={{ fontWeight: 600, color: 'var(--gh-danger-fg)', fontSize: 12.5 }}>
                          <AlertTriangle size={14} style={{ verticalAlign: -2, marginRight: 6 }} />
                          {bi(
                            `验收未通过：多源/双建连检出多个出口（${(adhocReport.witnessIps ?? []).map((x) => maskIpDisplay(x, masked)).join(' / ')}），属伪静态动态轮换代理，严禁用于固定 IP 业务！可点下方「售后举证图」保存证据找商家换货。`,
                            `Failed Acceptance: Multiple exit IPs detected (${(adhocReport.witnessIps ?? []).map((x) => maskIpDisplay(x, masked)).join(' / ')}) — rotating proxy! Export Refund Evidence below.`,
                          )}
                        </span>
                      </div>
                    ) : !canInitializeBaseline(adhocReport) ? (
                      <div className="pill pill-warn">
                        {bi(
                          '多源核验未通过，暂不能存入并锁定。请重新验收。',
                          'Multiple sources have not confirmed the exit. Retest before saving and locking.',
                        )}
                      </div>
                    ) : adhocReport.grade === 'C' || adhocReport.grade === 'D' ? (
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 10,
                          flexWrap: 'wrap',
                          background: 'var(--gh-warn-bg)',
                          border: '1px solid var(--gh-warn-border)',
                          borderRadius: 8,
                          padding: '8px 12px',
                        }}
                      >
                        <span style={{ fontWeight: 600, color: 'var(--gh-warn-fg)', fontSize: 12.5 }}>
                          <AlertTriangle size={14} style={{ verticalAlign: -2, marginRight: 6 }} />
                          {bi(
                            `风险预警：出口 ${maskIpDisplay(adhocReport.exitIp, masked)} 评为 ${adhocReport.grade}（${adhocReport.score}分 · 检出机房或风控标记），高敏账号建议点下方「售后举证图」找商家更换原生住宅 IP`,
                            `Risk Warning: ${maskIpDisplay(adhocReport.exitIp, masked)} graded ${adhocReport.grade} (${adhocReport.score}pt — datacenter/risk flags). Consider requesting a replacement.`,
                          )}
                        </span>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy !== null}
                          onClick={() => void handleSaveAdhocToPool()}
                        >
                          <Plus size={12} />
                          {bi('知晓风险 · 仍存入并锁定', 'Save Anyway')}
                        </button>
                      </div>
                    ) : (
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 10,
                          flexWrap: 'wrap',
                          background: 'var(--gh-success-tint)',
                          border: '1px solid var(--gh-success-border)',
                          borderRadius: 8,
                          padding: '8px 12px',
                        }}
                      >
                        <span style={{ fontWeight: 600, color: 'var(--gh-success-fg)', fontSize: 12.5 }}>
                          <CheckCircle2 size={14} style={{ verticalAlign: -2, marginRight: 6 }} />
                          {bi(
                            `验收通过！实测静态出口 ${maskIpDisplay(adhocReport.exitIp, masked)}（${adhocReport.grade} · ${adhocReport.score}分），多源一致零轮换，可直接存入专线池`,
                            `Verified static ${maskIpDisplay(adhocReport.exitIp, masked)} (${adhocReport.grade}) — zero rotation, ready to save`,
                          )}
                        </span>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={busy !== null}
                          onClick={() => void handleSaveAdhocToPool()}
                        >
                          <Plus size={12} />
                          {bi('验收满意 · 一键存入并锁定此 IP', 'Save & Lock This IP')}
                        </button>
                      </div>
                    )}
                    <PurityScorecard
                      report={adhocReport}
                      lineName={bi('新购 IP 验收样本', 'Acceptance Sample')}
                      bi={bi}
                      masked={masked}
                      onNotify={onNotify}
                      siteResults={adhocSites}
                      siteChecking={adhocSiteBusy}
                      onRunSiteCheck={(suite, customUrl) => void handleRunAdhocSites(suite, customUrl)}
                    />
                  </>
                ) : (
                  <div className="pill pill-error">
                    {maskDiagFreeText(adhocReport.error, masked) || bi('代理不可达', 'Unreachable')}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Master-Detail Split: Left Scannable Pool List | Right Live Sticky Inspector */}
      {config.lines.length === 0 ? (
        <section className="gh-box">
          <div className="gh-box-body">
            <div className="empty-state" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 10 }}>
              <div>
                {bi(
                  '还没有固定住宅 IP。点击「添加专线」或「批量导入」粘贴 ip:port:user:pass / socks5://... 即可自动分配本地端口 :18101+。',
                  'No fixed residential IPs configured yet. Click Add Line or Batch Import to allocate :18101+ local ports.',
                )}
              </div>
              <button type="button" className="btn btn-primary btn-sm" onClick={openAddModal}>
                <Plus size={12} />
                {bi('添加第一条固定专线', 'Add First Fixed Line')}
              </button>
            </div>
          </div>
        </section>
      ) : (
        <div className="master-detail">
          {/* LEFT MASTER LIST */}
          <section className="gh-box">
            <div className="gh-box-header">
              <h3 className="gh-box-title">
                {bi('固定专线端口池', 'Fixed Line Port Pool')}
                <span className="gh-counter">{filteredLines.length}</span>
              </h3>
              <span className="muted" style={{ fontSize: 11.5 }}>
                {bi('点击任意专线在右侧检视纯净度与举证', 'Select a line to inspect on the right')}
              </span>
            </div>

            {(allTags.length > 0 || standbyLines.length > 0) && (
              <div
                style={{
                  padding: '7px 14px',
                  display: 'flex',
                  gap: 6,
                  flexWrap: 'wrap',
                  borderBottom: '1px solid var(--gh-border-muted)',
                  background: 'var(--gh-subtle)',
                }}
              >
                <button
                  type="button"
                  className={`btn btn-sm ${selectedTag === 'all' ? 'btn-primary' : ''}`}
                  style={{ height: 24, fontSize: 11, padding: '0 8px' }}
                  onClick={() => setSelectedTag('all')}
                >
                  {bi(`全部 (${config.lines.length})`, `All (${config.lines.length})`)}
                </button>
                {allTags.map((tag) => (
                  <button
                    key={tag}
                    type="button"
                    className={`btn btn-sm ${selectedTag === tag ? 'btn-primary' : ''}`}
                    style={{ height: 24, fontSize: 11, padding: '0 8px', maxWidth: '100%' }}
                    onClick={() => setSelectedTag(tag)}
                  >
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }} title={maskFreeTextIpsAndPorts(tag, masked)}>
                      #{maskFreeTextIpsAndPorts(tag, masked)}
                    </span>
                  </button>
                ))}
                {standbyLines.length > 0 && (
                  <button
                    type="button"
                    className={`btn btn-sm ${selectedTag === '__standby__' ? 'btn-primary' : ''}`}
                    style={{ height: 24, fontSize: 11, padding: '0 8px' }}
                    onClick={() => setSelectedTag('__standby__')}
                  >
                    {bi(`热备池 (${standbyLines.length})`, `Standby (${standbyLines.length})`)}
                  </button>
                )}
              </div>
            )}

            {(poolStats.duplicateGroupCount > 0 || poolStats.sameSubnetGroupCount > 0) && (
              <div
                style={{
                  padding: '8px 14px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                  borderBottom: '1px solid var(--gh-border-muted)',
                  background: 'var(--gh-subtle)',
                }}
              >
                {poolStats.duplicateGroupCount > 0 && (
                  <div
                    style={{
                      background: 'var(--gh-danger-bg)',
                      border: '1px solid var(--gh-danger-border)',
                      color: 'var(--gh-danger-fg)',
                      padding: '6px 10px',
                      borderRadius: 7,
                      fontSize: 11.5,
                      fontWeight: 600,
                      display: 'flex',
                      alignItems: 'center',
                      gap: 7,
                    }}
                  >
                    <AlertTriangle size={13} />
                    {bi(
                      `检测到 ${poolStats.duplicateGroupCount} 组代理共享相同出口 IP，请勿用于多账号矩阵！`,
                      `${poolStats.duplicateGroupCount} duplicate public exit IP group(s) detected.`,
                    )}
                  </div>
                )}
                {poolStats.sameSubnetGroupCount > 0 && (
                  <div
                    style={{
                      background: 'var(--gh-warn-bg)',
                      border: '1px solid var(--gh-warn-border)',
                      color: 'var(--gh-warn-fg)',
                      padding: '6px 10px',
                      borderRadius: 7,
                      fontSize: 11.5,
                      fontWeight: 600,
                      display: 'flex',
                      alignItems: 'center',
                      gap: 7,
                    }}
                  >
                    <AlertTriangle size={13} />
                    {bi(
                      `网段碰撞：${poolStats.sameSubnetGroupCount} 组出口落入相同 /24 C 段，建议错开网段。`,
                      `Subnet collision: ${poolStats.sameSubnetGroupCount} group(s) share a /24 subnet.`,
                    )}
                  </div>
                )}
              </div>
            )}

            <div>
              {filteredLines.map((line) => {
                const snap = snapshots.find((s) => s.lineId === line.id)
                const probe = probes[line.id]
                const pending = probe && isPendingProbe(probe)
                const isDup = Boolean(probe?.exitIp && poolStats.duplicateIps.has(probe.exitIp))
                const sub24 = ipv4Subnet24(probe?.exitIp)
                const isSameSubnet = Boolean(!isDup && sub24 && poolStats.collidingSubnets.has(sub24))
                const bound = lineBindings.get(line.id)
                const wsCount = bound?.workspaces.length ?? 0
                const pacCount = bound?.pacDomains.length ?? 0
                const pausedByLock = snap?.gateState === 'pausedByLock'
                const pausedManual = snap?.gateState === 'pausedManual'
                const verifying = snap?.gateState === 'verifying'
                const isSelected = expandedLine?.id === line.id

                const usedBytes =
                  state.dailyTrafficBytes?.[line.id] ?? (snap ? snap.bytesUp + snap.bytesDown : 0)
                const usedMb = usedBytes / (1024 * 1024)
                const limitMb = line.dailyTrafficLimitMb

                return (
                  <div
                    key={line.id}
                    className={`pool-line-item ${isSelected ? 'selected' : ''}`}
                    style={{ opacity: line.enabled ? 1 : 0.6 }}
                    onClick={() => setExpandedLineId(line.id)}
                  >
                    {/* Row 1: Name + Port + Grade + Quick Actions */}
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0, flexWrap: 'wrap' }}>
                        <span
                          className={`dot ${
                            pausedByLock
                              ? 'dot-danger'
                              : verifying || pausedManual || pending
                                ? 'dot-warn'
                                : probe?.ok
                                  ? 'dot-ok'
                                  : probe
                                    ? 'dot-warn'
                                    : 'dot-blue'
                          }`}
                        />
                        <strong
                          style={{
                            fontSize: 13.5,
                            color: 'var(--gh-fg)',
                            maxWidth: 'calc(100% - 16px)',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                          title={maskFreeTextIpsAndPorts(line.name, masked)}
                        >
                          {maskFreeTextIpsAndPorts(line.name, masked)}
                        </strong>
                        {line.standby || line.localPort <= 0 ? (
                          <span className="pill pill-info">{bi('热备池', 'Standby')}</span>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-sm"
                            style={{ height: 22, padding: '0 6px', fontSize: 11 }}
                            title={bi('复制本地混合端口地址', 'Copy local mixed port')}
                            onClick={(e) => {
                              e.stopPropagation()
                              const portShown = masked ? '••••' : String(line.localPort)
                              onCopyText(
                                `http://127.0.0.1:${line.localPort}`,
                                bi(`已复制本地端口 127.0.0.1:${portShown}`, `Copied 127.0.0.1:${portShown}`),
                              )
                            }}
                          >
                            <Copy size={10} />
                            <span className="mono">:{masked ? '••••' : line.localPort}</span>
                          </button>
                        )}
                        {probe?.ok && !pending && (
                          <span
                            className={`pill mono ${
                              probe.score >= 85
                                ? 'pill-ok'
                                : probe.score >= 65
                                  ? 'pill-warn'
                                  : 'pill-error'
                            }`}
                          >
                            {probe.grade} · {probe.score}
                            {bi('分', 'pt')}
                          </span>
                        )}
                        {config.domainGuardEnabled &&
                          (line.domainGuard?.mode === 'strictWhitelist' ||
                            line.domainGuard?.mode === 'blacklist' ||
                            line.domainGuard?.blockHeavyUpdates) && (
                            <span className="pill pill-info">
                              {line.domainGuard.mode === 'strictWhitelist'
                                ? bi('白名单墙', 'Whitelist')
                                : line.domainGuard.mode === 'blacklist'
                                  ? bi('黑名单墙', 'Blacklist')
                                  : bi('省流墙', 'SaveGuard')}
                            </span>
                          )}
                        {state.cycleTrafficByLine?.[line.id]?.limitBytes ? (
                          <span className="pill mono" title={bi('计费周期流量与耗尽预测', 'Billing cycle quota & forecast')}>
                            {(
                              (state.cycleTrafficByLine[line.id].accumulatedBytes || 0) /
                              (1024 * 1024 * 1024)
                            ).toFixed(2)}
                            /{(line.billingCycleLimitGb ?? 0).toFixed(1)}G
                            {state.cycleTrafficByLine[line.id].estimatedDaysRemaining != null
                              ? ` · ~${state.cycleTrafficByLine[line.id].estimatedDaysRemaining}d`
                              : ''}
                          </span>
                        ) : null}
                        {(line.tags ?? []).map((t) => (
                          <span key={t} className="gh-label" style={{ fontSize: 10.5, maxWidth: '100%', whiteSpace: 'normal' }}>
                            #{maskFreeTextIpsAndPorts(t, masked)}
                          </span>
                        ))}
                        {line.lanShare && !line.standby && line.localPort > 0 && (
                          <span className="pill pill-info">LAN</span>
                        )}
                        {verifying && (
                          <span className="pill pill-warn">{bi('零真空复核中', 'Verifying')}</span>
                        )}
                        {line.quotaPaused ? (
                          <span
                            className="pill pill-error"
                            title={bi(
                              '已达流量限额上限（每日或计费周期 100%），已自动暂停转发防超额偷跑',
                              'Auto-paused upon reaching 100% traffic quota limit',
                            )}
                          >
                            {bi('配额熔断', 'Quota Paused')}
                          </span>
                        ) : (
                          pausedManual && (
                            <span className="pill pill-warn">{bi('已暂停', 'Paused')}</span>
                          )
                        )}
                        {!line.enabled && <span className="pill">{bi('已禁用', 'Disabled')}</span>}
                      </div>

                      <div className="row-actions-nowrap" onClick={(e) => e.stopPropagation()}>
                        {pausedByLock ? (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={busy !== null}
                            onClick={() => onConfirmSwap(line.id)}
                          >
                            {bi('确认恢复', 'Confirm')}
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-sm"
                            style={{ height: 25, padding: '0 8px' }}
                            disabled={busy !== null || !line.enabled}
                            onClick={() => onProbeLine(line.id)}
                          >
                            <RefreshCw size={11} />
                            {busy === `probe:${line.id}` ? bi('检测中', 'Probing') : bi('体检', 'Probe')}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ height: 25, padding: '0 8px' }}
                          disabled={busy !== null}
                          onClick={(e) => openLineMenu(e, line.id)}
                        >
                          {bi('更多', 'More')}
                          <ChevronDown size={11} />
                        </button>
                      </div>
                    </div>

                    {/* Row 2: Verified Exit IP, Dedup & Geo/Latency */}
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      {!probe ? (
                        <span className="muted" style={{ fontSize: 12 }}>
                          {bi('尚未体检 · 点击右侧「体检」核验真实公网出口', 'Not probed yet — click Probe to verify exit IP')}
                        </span>
                      ) : pending ? (
                        <div className="row-actions">
                          <span className={probe.lockTriggered ? 'pill pill-error' : 'pill pill-warn'}>
                            {pendingLabel(probe)}
                          </span>
                          {probe.exitIp && <span className="mono">{maskIpDisplay(probe.exitIp, masked)}</span>}
                        </div>
                      ) : !probe.ok ? (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
                          <span className="pill pill-error">{bi('不可达', 'Failed')}</span>
                          <button
                            type="button"
                            className="btn btn-sm"
                            style={{ height: 22, padding: '0 7px', fontSize: 11 }}
                            disabled={doctorBusyId === line.id}
                            onClick={(e) => {
                              e.stopPropagation()
                              void handleRunDoctor(line.id)
                            }}
                          >
                            <Stethoscope size={11} />
                            {doctorBusyId === line.id
                              ? bi('排查中…', 'Diagnosing…')
                              : bi('一键查原因', 'Why Failed?')}
                          </button>
                          <span className="muted" style={{ fontSize: 11.5 }}>
                            {maskDiagFreeText(probe.error, masked)}
                          </span>
                        </div>
                      ) : (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
                          <span className="mono" style={{ fontWeight: 700, fontSize: 13, color: 'var(--gh-fg)' }}>
                            {maskIpDisplay(probe.exitIp, masked)}
                          </span>
                          {isDup ? (
                            <span className="pill pill-error">{bi('出口重复', 'Duplicate')}</span>
                          ) : isSameSubnet ? (
                            <span className="pill pill-warn" title={masked ? undefined : sub24 ?? undefined}>
                              {bi('同 /24 段', 'Same /24')}
                            </span>
                          ) : (
                            <span className="pill pill-ok">{bi('独立出口', 'Unique')}</span>
                          )}
                          <span className="muted" style={{ fontSize: 11.5 }}>
                            {[probe.countryCode || probe.country, probe.city, probe.asn].filter(Boolean).join(' · ')}
                          </span>
                        </div>
                      )}

                      {probe?.ok && probe.latencyMs != null && (
                        <span className="muted mono" style={{ fontSize: 11.5 }}>
                          {probe.latencyMs}ms
                        </span>
                      )}
                    </div>

                    {/* Row 3: Mode / Provider / Budget + Inline Drift Lock Selector */}
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        flexWrap: 'wrap',
                        paddingTop: 2,
                      }}
                    >
                      <div className="muted" style={{ fontSize: 11.5, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <span>
                          {line.chainMode === 'direct'
                            ? bi('直连模式', 'Direct')
                            : line.chainMode === 'upstreamChain'
                              ? bi('常规两跳', '2-Hop')
                              : bi('跳板三跳', '3-Hop')}
                        </span>
                        {line.providerName && <span>· {line.providerName}</span>}
                        {(wsCount > 0 || pacCount > 0) && (
                          <span>
                            · {bi(`${wsCount} 空间 / ${pacCount} 规则`, `${wsCount} WS / ${pacCount} rules`)}
                          </span>
                        )}
                        {limitMb != null && limitMb > 0 && (
                          <span
                            className={`pill mono ${
                              usedMb >= limitMb
                                ? 'pill-error'
                                : usedMb >= limitMb * 0.8
                                  ? 'pill-warn'
                                  : 'pill-info'
                            }`}
                            style={{ fontSize: 10.5 }}
                          >
                            {usedMb.toFixed(1)}/{limitMb}MB
                          </span>
                        )}
                      </div>

                      <div
                        style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Lock
                          size={11}
                          color={
                            line.protectionMode === 'alertOnly'
                              ? 'var(--gh-fg-subtle)'
                              : 'var(--gh-success-fg)'
                          }
                        />
                        <select
                          className="select"
                          style={{ width: 'auto', minHeight: 24, padding: '1px 7px', fontSize: 11.5 }}
                          value={line.protectionMode}
                          onChange={(e) => {
                            const nextMode = e.target.value as ProtectionMode
                            const baseline = canInitializeBaseline(probe) ? probe : null
                            void onSetLock(
                              line.id,
                              nextMode,
                              line.lockedIp ?? baseline?.exitIp ?? null,
                              line.lockedCountryCode ?? baseline?.countryCode ?? null,
                            )
                          }}
                        >
                          <option value="alertOnly">{bi('仅变化提醒', 'Alert Only')}</option>
                          <option value="regionLock">{bi('跨区自动断网', 'Region Lock')}</option>
                          <option value="exactIpLock">{bi('精确 IP 锁', 'Exact IP Lock')}</option>
                        </select>
                      </div>
                    </div>
                  </div>
                )
              })}
            </div>
          </section>

          {/* RIGHT LIVE INSPECTOR DRAWER */}
          {expandedLine && (() => {
            const isExpandedStandby = Boolean(expandedLine.standby || expandedLine.localPort <= 0)
            return (
            <section
              className="gh-box"
              style={{
                position: 'sticky',
                top: 0,
                maxHeight: 'calc(100vh - 88px)',
                overflowY: 'auto',
              }}
            >
              <div className="gh-box-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0, flexWrap: 'wrap' }}>
                  <h3 className="gh-box-title" style={{ minWidth: 0 }}>
                    <ShieldCheck size={14} color="var(--gh-accent)" />
                    <span
                      style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                      title={maskFreeTextIpsAndPorts(expandedLine.name, masked)}
                    >
                      {maskFreeTextIpsAndPorts(expandedLine.name, masked)}
                    </span>
                  </h3>
                  {isExpandedStandby ? (
                    <span className="pill pill-info">
                      {bi('热备池 · Standby', 'Standby Pool')}
                    </span>
                  ) : (
                    <span className="gh-label gh-label-info mono">
                      :{masked ? '••••' : expandedLine.localPort}
                    </span>
                  )}
                  {expandedLine.quotaPaused && (
                    <span className="pill pill-error">
                      {bi('配额自动暂停', 'Quota Auto-Paused')}
                    </span>
                  )}
                </div>
                <div className="row-actions-nowrap" style={{ gap: 6 }}>
                  {isExpandedStandby ? (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => openEditModal(expandedLine)}
                    >
                      <Pencil size={12} />
                      {bi('编辑热备', 'Edit Standby')}
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => openSwapModal(expandedLine)}
                    >
                      <ArrowLeftRight size={12} />
                      {bi('保端口换 IP', 'Swap IP')}
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={(e) => openLineMenu(e, expandedLine.id)}
                  >
                    {bi('更多', 'More')}
                    <ChevronDown size={11} />
                  </button>
                </div>
              </div>

              {expandedLine.quotaPaused && (
                <div
                  className="gh-callout gh-callout-warn"
                  style={{
                    margin: '10px 14px 0',
                    fontSize: 12,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                    flexWrap: 'wrap',
                  }}
                >
                  <span>
                    <AlertTriangle size={13} style={{ verticalAlign: -2, marginRight: 5 }} />
                    {bi(
                      '流量配额熔断：该专线已达到设定的每日或计费周期 100% 流量上限，已自动暂停转发防超额计费。可调高/清空配额或在更多菜单中手动恢复。',
                      'Traffic Quota Paused: This line reached 100% of its configured daily or billing-cycle traffic quota and was auto-paused. Raise/clear quota in Edit or manually resume.',
                    )}
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => openEditModal(expandedLine)}
                  >
                    <Pencil size={11} />
                    {bi('调整配额', 'Adjust Quota')}
                  </button>
                </div>
              )}

              <div
                className="gh-underline-tabs"
                role="tablist"
                style={{
                  padding: '0 10px',
                  background: 'var(--gh-subtle)',
                  flexWrap: 'nowrap',
                  overflowX: 'auto',
                  gap: 2,
                }}
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailTab === 'purity'}
                  className={`gh-underline-tab ${detailTab === 'purity' ? 'active' : ''}`}
                  style={{ padding: '8px 7px', fontSize: 12, whiteSpace: 'nowrap', flexShrink: 0 }}
                  onClick={() => setDetailTab('purity')}
                >
                  {bi('纯净与口碑', 'Purity & Radar')}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailTab === 'diag'}
                  className={`gh-underline-tab ${detailTab === 'diag' ? 'active' : ''}`}
                  style={{ padding: '8px 7px', fontSize: 12, whiteSpace: 'nowrap', flexShrink: 0 }}
                  onClick={() => setDetailTab('diag')}
                >
                  {bi('测速与诊断', 'Speed & Diag')}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailTab === 'health'}
                  className={`gh-underline-tab ${detailTab === 'health' ? 'active' : ''}`}
                  style={{ padding: '8px 7px', fontSize: 12, whiteSpace: 'nowrap', flexShrink: 0 }}
                  onClick={() => setDetailTab('health')}
                >
                  <span>{bi('稳定与容灾', 'Uptime & Sticky')}</span>
                  {expandedUptime24h != null && (
                    <span className="gh-counter">{expandedUptime24h.toFixed(0)}%</span>
                  )}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailTab === 'connect'}
                  className={`gh-underline-tab ${detailTab === 'connect' ? 'active' : ''}`}
                  style={{ padding: '8px 7px', fontSize: 12, whiteSpace: 'nowrap', flexShrink: 0 }}
                  onClick={() => setDetailTab('connect')}
                >
                  {bi('连接与共享', 'Connect & LAN')}
                </button>
              </div>

              <div className="gh-box-body">
                {detailTab === 'purity' && (
                  <>
                    {isExpandedStandby && (
                      <div className="gh-callout gh-callout-info" style={{ fontSize: 12, marginBottom: 10 }}>
                        {bi(
                          '热备池说明：热备 IP 在顶替上线前不监听本地端口（0 端口占用），因此暂不执行基于本地端口的目标站直通拨测。需要换 IP 时，在任意在用专线上点「保端口换 IP」即可用此热备先隔离复核再原子顶替。',
                          'Standby Pool Note: Standby IPs do not listen on a local port until promoted onto an active line via "Swap IP", so port-bound site reachability checks are hidden while in standby.',
                        )}
                      </div>
                    )}
                    {!isExpandedStandby && expandedProbe?.asn && (() => {
                      const asn = expandedProbe.asn
                      const rep = asnRadarByAsn[asn]
                      return (
                        <div
                          style={{
                            border: '1px solid var(--gh-border-muted)',
                            borderRadius: 9,
                            padding: '8px 11px',
                            marginBottom: 10,
                            background: 'var(--gh-subtle)',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 8,
                            flexWrap: 'wrap',
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap', fontSize: 12 }}>
                            <Radar size={13} color="var(--gh-accent)" />
                            <strong>{bi('全网 ASN 实测口碑雷达', 'Global ASN Radar')}</strong>
                            <span className="pill mono">{asn}</span>
                            {rep?.status === 'ok' ? (
                              <>
                                <span
                                  className={`pill mono ${
                                    rep.riskLevel === 'avoid'
                                      ? 'pill-error'
                                      : rep.riskLevel === 'caution'
                                        ? 'pill-warn'
                                        : 'pill-ok'
                                  }`}
                                >
                                  {bi(`A级率 ${rep.aGradePct ?? '-'}%`, `A-grade ${rep.aGradePct ?? '-'}%`)}
                                </span>
                                {rep.claudePassPct != null && (
                                  <span className="pill mono">
                                    Claude {rep.claudePassPct}%
                                  </span>
                                )}
                                <span className="muted" style={{ fontSize: 11 }}>
                                  {bi(`${rep.samples} 样本`, `${rep.samples} samples`)}
                                </span>
                              </>
                            ) : rep?.status === 'insufficient_samples' ? (
                              <span className="muted" style={{ fontSize: 11.5 }}>
                                {bi(`当前 ${rep.samples} 条样本（<10 不出负面预警）`, `${rep.samples} samples (<10 threshold)`)}
                              </span>
                            ) : (
                              <span className="muted" style={{ fontSize: 11.5 }}>
                                {bi('点击查询近 30 天匿名实测通过率', 'Query 30d anonymous pass rate')}
                              </span>
                            )}
                          </div>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={asnRadarBusy === asn}
                            onClick={() => {
                              setAsnRadarBusy(asn)
                              void queryAsnRadar(asn)
                                .then((nextRep) => {
                                  setAsnRadarByAsn((prev) => ({ ...prev, [asn]: nextRep }))
                                  if (nextRep.status === 'insufficient_samples') {
                                    onNotify(
                                      'ok',
                                      bi(
                                        `${nextRep.asn} 当前全网样本 ${nextRep.samples} 条（不足 10 条门槛，暂不出负面预警）`,
                                        `${nextRep.asn}: ${nextRep.samples} samples (<10 threshold)`,
                                      ),
                                    )
                                  } else if (nextRep.warning) {
                                    onNotify(
                                      'error',
                                      bi(
                                        nextRep.warning,
                                        `⚠️ Global radar warning (${nextRep.asn}, ${nextRep.samples} samples): dual-ISP ${nextRep.dualIspPct ?? '-'}%, A-grade ${nextRep.aGradePct ?? '-'}%`,
                                      ),
                                    )
                                  } else if (nextRep.status === 'ok') {
                                    onNotify(
                                      'ok',
                                      bi(
                                        `${nextRep.asn} 全网雷达（样本 ${nextRep.samples}）：A/A+ 率 ${nextRep.aGradePct ?? '-'}% · Claude 直通 ${nextRep.claudePassPct ?? '-'}%`,
                                        `${nextRep.asn} radar (${nextRep.samples} samples): A-grade ${nextRep.aGradePct ?? '-'}%, Claude ${nextRep.claudePassPct ?? '-'}%`,
                                      ),
                                    )
                                  } else {
                                    onNotify('error', bi('暂时无法连接全网 ASN 雷达服务', 'ASN radar temporarily unreachable'))
                                  }
                                })
                                .catch((err) => {
                                  onNotify('error', maskFreeTextIpsAndPorts(String(err), masked))
                                })
                                .finally(() => setAsnRadarBusy(null))
                            }}
                          >
                            <Radar size={11} />
                            {asnRadarBusy === asn ? bi('查询中…', 'Querying…') : bi('刷新口碑', 'Check Radar')}
                          </button>
                        </div>
                      )
                    })()}
                    {expandedProbe?.ok && !isPendingProbe(expandedProbe) ? (
                      <PurityScorecard
                        report={expandedProbe}
                        lineId={isExpandedStandby ? undefined : expandedLine.id}
                        lineName={expandedLine.name}
                        providerName={expandedLine.providerName}
                        healthSummary={state.healthSummaries?.[expandedLine.id]}
                        bi={bi}
                        masked={masked}
                        embedded
                        onNotify={onNotify}
                        siteResults={isExpandedStandby ? undefined : state.siteProbes?.[expandedLine.id]}
                        siteChecking={!isExpandedStandby && busy === `sites:${expandedLine.id}`}
                        onRunSiteCheck={
                          isExpandedStandby
                            ? undefined
                            : (suite, customUrl) =>
                                onProbeLineSites(expandedLine.id, suite, customUrl)
                        }
                      />
                    ) : (
                      <div
                        className="empty-state"
                        style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 10 }}
                      >
                        <div>
                          {expandedProbe && isPendingProbe(expandedProbe)
                            ? pendingLabel(expandedProbe)
                            : bi(
                                '该专线尚未完成体检或上次体检未连通。',
                                'This line has not passed a purity check yet.',
                              )}
                        </div>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={busy !== null || !expandedLine.enabled}
                          onClick={() => onProbeLine(expandedLine.id)}
                        >
                          <RefreshCw size={12} />
                          {bi('立即执行五项体检', 'Run 5-Point Check')}
                        </button>
                      </div>
                    )}
                  </>
                )}

                {detailTab === 'diag' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                    <div
                      style={{
                        border: '1px solid var(--gh-border-muted)',
                        borderRadius: 10,
                        padding: 13,
                        background: 'var(--gh-subtle)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8,
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                        <strong style={{ fontSize: 12.5, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                          <Stethoscope size={14} color="var(--gh-accent)" />
                          {bi('4 段逐跳链路排障医生（定位连不通的真实卡点）', '4-Stage Hop-by-Hop Chain Doctor')}
                        </strong>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={doctorBusyId === expandedLine.id}
                          onClick={() => void handleRunDoctor(expandedLine.id)}
                        >
                          <Stethoscope size={12} />
                          {doctorBusyId === expandedLine.id
                            ? bi('诊断中…', 'Diagnosing…')
                            : bi('开始逐跳诊断', 'Run Chain Doctor')}
                        </button>
                      </div>
                      <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
                        {bi(
                          '逐一实测「本地端口 → 前置上网通道 → 跳板 VPS / OpenSSH 桥 → 静态住宅出口」，自动判断是本地上游失效、跳板不通还是住宅账密过期，并提供跨模式一键救援建议。',
                          'Probes Local Port -> Upstream -> Jump VPS / OpenSSH Bridge -> Residential Exit to isolate the exact failing hop.',
                        )}
                      </div>
                    </div>

                    <div
                      style={{
                        border: '1px solid var(--gh-border-muted)',
                        borderRadius: 10,
                        padding: 13,
                        background: 'var(--gh-subtle)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8,
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                        <strong style={{ fontSize: 12.5, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                          <Gauge size={14} color="var(--gh-accent)" />
                          {bi('分段延迟瀑布 & 30s AI 流式长连接 (SSE) 压测', 'Hop Waterfall & 30s AI SSE Keep-Alive Test')}
                        </strong>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={isExpandedStandby}
                          onClick={() => setBenchmarkTarget(expandedLine)}
                        >
                          <Gauge size={12} />
                          {bi('打开压测台', 'Open Benchmark')}
                        </button>
                      </div>
                      <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
                        {isExpandedStandby
                          ? bi(
                              '热备池专线当前未监听本地端口，顶替上线后可执行延迟瀑布与 SSE 压测。',
                              'Standby lines have no active local port; promote first to run SSE benchmarks.',
                            )
                          : bi(
                              '以极低消耗（<30 KB）拆解上游/跳板/住宅/目标站首包延迟（P50/P95/Jitter），并实测 30 秒 SSE 流式保活，提前识别廉价住宅 NAT 静默断流。',
                              'Breaks down per-hop latency (P50/P95/Jitter) and runs a <30 KB SSE keep-alive stream to catch silent residential NAT drops.',
                            )}
                      </div>
                    </div>
                  </div>
                )}

                {detailTab === 'health' && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                    {/* Sticky Session Countdown & Auto-Roll Card (shown when sticky-enabled or sticky pattern detected) */}
                    {!isExpandedStandby &&
                      (expandedLine.stickySession?.enabled ||
                        /-session-|_session-|-sid-|-sessid-|\{session\}/i.test(
                          expandedLine.exit.username ?? '',
                        )) && (() => {
                        const cd = state.stickyCountdowns?.find((c) => c.lineId === expandedLine.id)
                        const minsLeft = cd ? Math.max(0, Math.ceil(cd.remainingSecs / 60)) : null
                        return (
                          <div
                            style={{
                              border: `1px solid ${cd?.expired ? 'var(--gh-danger-border)' : 'var(--gh-border-muted)'}`,
                              borderRadius: 9,
                              padding: '9px 11px',
                              background: cd?.expired ? 'var(--gh-danger-bg)' : 'var(--gh-subtle)',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              gap: 8,
                              flexWrap: 'wrap',
                            }}
                          >
                            <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap', fontSize: 12 }}>
                              <Dices size={14} color="var(--gh-accent)" />
                              <strong>{bi('动态粘性住宅会话淘金', 'Sticky Session Auto-Roll')}</strong>
                              {cd?.expired ? (
                                <span className="pill pill-error">{bi('会话已到期', 'Expired')}</span>
                              ) : minsLeft !== null ? (
                                <span className={`pill mono ${cd?.expiringSoon ? 'pill-warn' : 'pill-ok'}`}>
                                  {bi(`剩余约 ${minsLeft} 分钟`, `~${minsLeft}m left`)}
                                </span>
                              ) : (
                                <span className="muted" style={{ fontSize: 11.5 }}>
                                  {bi('支持自动抽检 A/A+ 且零 /24 碰撞出口', 'Auto-roll until A/A+ & zero /24 clash')}
                                </span>
                              )}
                            </div>
                            <button
                              type="button"
                              className={`btn btn-sm ${cd?.expired ? 'btn-danger' : 'btn-primary'}`}
                              onClick={() => setStickyRollTarget(expandedLine)}
                            >
                              <Dices size={12} />
                              {bi('一键粘性淘金', 'Roll Sticky')}
                            </button>
                          </div>
                        )
                      })()}

                    {!isExpandedStandby && (
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 8,
                          padding: '7px 11px',
                          borderRadius: 8,
                          border: '1px solid var(--gh-border-muted)',
                          background: 'var(--gh-subtle)',
                          fontSize: 11.5,
                        }}
                      >
                        <span>
                          <strong>{bi('热备自动容灾：', 'Standby Auto-Failover: ')}</strong>
                          {expandedLine.autoFailoverStandby ? (
                            <span className="pill pill-ok" style={{ marginLeft: 4 }}>
                              {bi(
                                `已开启（连续失败 ${expandedLine.failoverConsecutiveThreshold ?? 3} 次触发）`,
                                `Enabled (${expandedLine.failoverConsecutiveThreshold ?? 3} failures)`,
                              )}
                            </span>
                          ) : (
                            <span className="muted">{bi('未开启（手动保端口换 IP）', 'Off (manual swap)')}</span>
                          )}
                        </span>
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          onClick={() => {
                            openEditModal(expandedLine)
                            setLineModalTab('automation')
                          }}
                        >
                          {bi('配置自动化 →', 'Configure →')}
                        </button>
                      </div>
                    )}

                    {state.healthSummaries?.[expandedLine.id] ? (
                    (() => {
                      const summary = state.healthSummaries[expandedLine.id]
                      const recent = (summary.recentSlots ?? []).slice(-36)
                      const paddedSlots = [
                        ...Array.from({ length: Math.max(0, 36 - recent.length) }, () => null),
                        ...recent,
                      ]
                      return (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                          <div
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              gap: 8,
                              flexWrap: 'wrap',
                            }}
                          >
                            <div className="muted" style={{ fontSize: 12 }}>
                              {bi(
                                '电脑关机 / 休眠空窗已自动标为未观测，不计入故障时长。',
                                'Sleep/offline gaps are automatically excluded from outage duration.',
                              )}
                            </div>
                            {onClearHealthHistory && summary.d30.sampleCount > 0 && (
                              <button
                                type="button"
                                className="btn btn-sm btn-ghost"
                                disabled={busy !== null}
                                onClick={() => void onClearHealthHistory(expandedLine.id)}
                              >
                                <Trash2 size={11} />
                                {bi('清空样本', 'Clear History')}
                              </button>
                            )}
                          </div>

                          {/* 36-Slot Heartbeat Status Timeline Bar */}
                          <div
                            style={{
                              border: '1px solid var(--gh-border-muted)',
                              borderRadius: 9,
                              padding: '9px 11px',
                              background: 'var(--gh-subtle)',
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
                                fontSize: 11.5,
                              }}
                            >
                              <strong>
                                {bi('近期连续巡检心跳轴（最近 36 次采样）', 'Recent Heartbeat Timeline (Last 36 Samples)')}
                              </strong>
                              <span className="mono muted" style={{ fontSize: 11 }}>
                                {summary.d30.longestOutageSecs > 0
                                  ? bi(
                                      `30d 最长中断 ${Math.max(1, Math.round(summary.d30.longestOutageSecs / 60))}m`,
                                      `Max outage ${Math.max(1, Math.round(summary.d30.longestOutageSecs / 60))}m`,
                                    )
                                  : bi('零连续中断', '0 outages')}
                              </span>
                            </div>
                            <div
                              style={{
                                display: 'grid',
                                gridTemplateColumns: 'repeat(36, minmax(0, 1fr))',
                                gap: 3,
                                height: 22,
                                alignItems: 'stretch',
                              }}
                            >
                              {paddedSlots.map((slot, idx) => {
                                const bg = !slot
                                  ? 'var(--gh-border)'
                                  : slot.status === 'ok'
                                    ? 'var(--gh-success-fg)'
                                    : slot.status === 'drifted'
                                      ? 'var(--gh-warn-fg)'
                                      : 'var(--gh-danger-fg)'
                                const tip = !slot
                                  ? bi('未观测槽位', 'Unobserved slot')
                                  : `${new Date(slot.ts).toLocaleString()} · ${
                                      slot.status === 'ok'
                                        ? bi('健康在线', 'Healthy')
                                        : slot.status === 'drifted'
                                          ? bi('出口漂移拦截', 'Drift Blocked')
                                          : bi('探测中断', 'Unreachable')
                                    }${slot.latencyMs != null ? ` · ${slot.latencyMs}ms` : ''}`
                                return (
                                  <span
                                    key={idx}
                                    title={tip}
                                    style={{
                                      borderRadius: 3,
                                      background: bg,
                                      opacity: slot ? 0.92 : 0.45,
                                    }}
                                  />
                                )
                              })}
                            </div>
                            <div
                              className="muted"
                              style={{
                                display: 'flex',
                                justifyContent: 'space-between',
                                fontSize: 10.5,
                              }}
                            >
                              <span>{bi('← 较早样本', '← Older')}</span>
                              <span>
                                {summary.lastSampleAt
                                  ? `${bi('最新采样', 'Latest')}: ${new Date(summary.lastSampleAt).toLocaleTimeString()}`
                                  : bi('等待采样', 'Pending')}
                              </span>
                            </div>
                          </div>

                          <div style={{ overflowX: 'auto', border: '1px solid var(--gh-border-muted)', borderRadius: 9 }}>
                            <table className="table table-compact">
                              <thead>
                                <tr>
                                  <th>{bi('窗口', 'Window')}</th>
                                  <th>{bi('在线率', 'Uptime')}</th>
                                  <th>{bi('延迟', 'Lat')}</th>
                                  <th>{bi('故障', 'Inc')}</th>
                                  <th>{bi('漂移', 'Drift')}</th>
                                  <th>{bi('样本', 'N')}</th>
                                </tr>
                              </thead>
                              <tbody>
                                {(
                                  [
                                    [bi('24h', '24h'), summary.h24],
                                    [bi('7 天', '7d'), summary.d7],
                                    [bi('30 天', '30d'), summary.d30],
                                  ] as const
                                ).map(([label, m]) => (
                                  <tr key={label}>
                                    <td>
                                      <strong>{label}</strong>
                                    </td>
                                    <td>
                                      <span
                                        className={`pill mono ${
                                          m.uptimePct == null
                                            ? ''
                                            : m.uptimePct >= 99
                                              ? 'pill-ok'
                                              : m.uptimePct >= 95
                                                ? 'pill-warn'
                                                : 'pill-error'
                                        }`}
                                      >
                                        {m.uptimePct != null ? `${m.uptimePct.toFixed(1)}%` : '—'}
                                      </span>
                                    </td>
                                    <td className="mono">{m.avgLatencyMs != null ? `${m.avgLatencyMs}ms` : '—'}</td>
                                    <td className="mono">{m.incidentCount}</td>
                                    <td className="mono">{m.driftCount}</td>
                                    <td className="muted mono">{m.sampleCount}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )
                    })()
                  ) : (
                    <div className="empty-state">
                      {bi(
                        '暂无历史健康样本，运行体检或开启后台守护后会自动累计 24h / 7d / 30d 可用率。',
                        'No health samples recorded yet.',
                      )}
                    </div>
                    )}
                  </div>
                )}

                {detailTab === 'connect' &&
                  (isExpandedStandby ? (
                    <div
                      className="gh-callout gh-callout-info"
                      style={{ fontSize: 12, display: 'flex', flexDirection: 'column', gap: 9 }}
                    >
                      <strong>
                        {bi(
                          '热备池状态 · 当前未监听本地端口',
                          'Standby Pool Entry · No Local Listener Port',
                        )}
                      </strong>
                      <div>
                        {bi(
                          '热备池中的静态住宅 IP 在被顶替激活前不会绑定 127.0.0.1 本地端口，也不开放局域网手机扫码共享。',
                          'Standby IPs do not listen on a local port or expose Mobile/LAN sharing until promoted onto an active line.',
                        )}
                      </div>
                      <div>
                        {bi(
                          '如需使用：可在任意正式专线的「保端口换 IP」窗口一键用此热备顶替，或点击下方「编辑配置」取消热备池勾选以自动分配 :18101+ 正式端口。',
                          'To use: promote it onto an active line via "Swap IP", or click Edit below and uncheck Standby Pool to allocate a live :18101+ port.',
                        )}
                      </div>
                      <div>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => openEditModal(expandedLine)}
                        >
                          <Pencil size={12} />
                          {bi('编辑配置 / 转为正式监听专线', 'Edit / Promote to Active Port')}
                        </button>
                      </div>
                    </div>
                  ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                    <div
                      style={{
                        border: '1px solid var(--gh-border-muted)',
                        borderRadius: 10,
                        padding: 13,
                        background: 'var(--gh-subtle)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 9,
                      }}
                    >
                      <strong style={{ fontSize: 12.5 }}>
                        {bi('本机专属固定通道（HTTP & SOCKS5 混合监听）', 'Local Dedicated Channel (HTTP & SOCKS5)')}
                      </strong>
                      <div className="muted mono" style={{ fontSize: 12 }}>
                        127.0.0.1:{masked ? '••••' : expandedLine.localPort}
                      </div>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            onCopyText(
                              `http://127.0.0.1:${expandedLine.localPort}`,
                              bi(
                                `已复制本地 HTTP 通道 127.0.0.1:${masked ? '••••' : expandedLine.localPort}`,
                                'Copied local HTTP channel',
                              ),
                            )
                          }
                        >
                          <Copy size={12} />
                          {bi('复制 HTTP', 'Copy HTTP')}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            onCopyText(
                              `socks5://127.0.0.1:${expandedLine.localPort}`,
                              bi(
                                `已复制本地 SOCKS5 通道 127.0.0.1:${masked ? '••••' : expandedLine.localPort}`,
                                'Copied local SOCKS5 channel',
                              ),
                            )
                          }
                        >
                          <Copy size={12} />
                          {bi('复制 SOCKS5', 'Copy SOCKS5')}
                        </button>
                      </div>
                    </div>

                    <div
                      style={{
                        border: '1px solid var(--gh-border-muted)',
                        borderRadius: 10,
                        padding: 13,
                        background: 'var(--gh-subtle)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 9,
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                        <strong style={{ fontSize: 12.5 }}>
                          {bi('手机 / 局域网安全共享', 'Mobile / LAN Authenticated Share')}
                        </strong>
                        <span className={`pill ${expandedLine.lanShare ? 'pill-ok' : ''}`}>
                          {expandedLine.lanShare ? bi('已开启', 'Active') : bi('仅本机', 'Loopback')}
                        </span>
                      </div>
                      <div className="muted" style={{ fontSize: 12 }}>
                        {expandedLine.lanShare
                          ? bi(
                              `同 Wi-Fi 下手机/iPad 可连接 ${maskIpDisplay(state.lanIp || '192.168.x.x', masked)}:${masked ? '••••' : expandedLine.localPort}（账号 ${expandedLine.lanUsername ?? 'anchor'}）。`,
                              `Phones on Wi-Fi can connect to ${maskIpDisplay(state.lanIp || '192.168.x.x', masked)}:${masked ? '••••' : expandedLine.localPort}.`,
                            )
                          : bi(
                              '开启后手机（iPhone / Android）或副机可经由同 Wi-Fi 账密认证共用此固定 IP。',
                              'Enable to let phones on Wi-Fi reuse this fixed IP with mandatory auth.',
                            )}
                      </div>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={!expandedLine.enabled}
                          onClick={() => {
                            setShowLanPass(false)
                            setLanTargetId(expandedLine.id)
                          }}
                        >
                          <Wifi size={12} />
                          {expandedLine.lanShare
                            ? bi('查看局域网账密与二维码', 'View LAN Credentials & QR')
                            : bi('配置并开启手机共享', 'Enable Mobile Share')}
                        </button>
                      </div>
                    </div>

                    <div
                      style={{
                        border: '1px solid var(--gh-border-muted)',
                        borderRadius: 10,
                        padding: '10px 13px',
                        background: 'var(--gh-subtle)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        flexWrap: 'wrap',
                        fontSize: 12,
                      }}
                    >
                      <div>
                        <strong>{bi('专线域名防火墙：', 'Per-Line Domain Guard: ')}</strong>
                        <span className="muted">
                          {expandedLine.domainGuard?.mode === 'strictWhitelist'
                            ? bi(
                                `严格白名单 (${expandedLine.domainGuard.rules.length} 条)`,
                                `Strict Whitelist (${expandedLine.domainGuard.rules.length})`,
                              )
                            : expandedLine.domainGuard?.mode === 'blacklist'
                              ? bi(
                                  `黑名单防串号 (${expandedLine.domainGuard.rules.length} 条)`,
                                  `Blacklist (${expandedLine.domainGuard.rules.length})`,
                                )
                              : bi('未开启（全部放行）', 'Off (Allow All)')}
                        </span>
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        onClick={() => {
                          openEditModal(expandedLine)
                          setLineModalTab('security')
                        }}
                      >
                        {bi('配置防火墙 →', 'Configure →')}
                      </button>
                    </div>
                  </div>
                  ))}
              </div>
            </section>
            )
          })()}
        </div>
      )}

      {/* Add / Edit Line Modal (Clean 4-Tab Architecture: Basic & Chain | Security | Quota & Billing | Automation) */}
      {lineModalOpen && (
        <div className="modal-backdrop" onClick={closeLineModal}>
          <div
            className="modal"
            style={{ width: 'min(660px, 94vw)', maxHeight: '88vh', overflowY: 'auto' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
              <h3 style={{ margin: 0 }}>
                {editingLine
                  ? bi(`编辑固定专线 · ${editingLine.name}`, `Edit Fixed Line · ${editingLine.name}`)
                  : bi('添加固定住宅 IP（粘贴即用）', 'Add Fixed Residential IP')}
              </h3>
              <button type="button" className="btn btn-sm btn-ghost" onClick={closeLineModal}>
                <X size={14} />
              </button>
            </div>

            <div className="gh-underline-tabs" role="tablist" style={{ marginTop: -4 }}>
              <button
                type="button"
                role="tab"
                aria-selected={lineModalTab === 'basic'}
                className={`gh-underline-tab ${lineModalTab === 'basic' ? 'active' : ''}`}
                onClick={() => setLineModalTab('basic')}
              >
                {bi('基础与链路', 'Basic & Chain')}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={lineModalTab === 'security'}
                className={`gh-underline-tab ${lineModalTab === 'security' ? 'active' : ''}`}
                onClick={() => setLineModalTab('security')}
              >
                {bi('安全与防火墙', 'Security & Guard')}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={lineModalTab === 'billing'}
                className={`gh-underline-tab ${lineModalTab === 'billing' ? 'active' : ''}`}
                onClick={() => setLineModalTab('billing')}
              >
                {bi('限额与账单', 'Quota & Billing')}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={lineModalTab === 'automation'}
                className={`gh-underline-tab ${lineModalTab === 'automation' ? 'active' : ''}`}
                onClick={() => setLineModalTab('automation')}
              >
                {bi('自动化（粘性/容灾）', 'Automation')}
              </button>
            </div>

            {lineModalTab === 'basic' && (
              <>
            <div className="field">
              <label>
                {editingLine
                  ? bi('重新粘贴完整代理地址（可选，自动覆盖下方参数）', 'Paste full proxy string to auto-fill (optional)')
                  : bi('直接粘贴商家发给你的代理地址（自动识别格式）', 'Paste your proxy string (auto-parsed)')}
              </label>
              <input
                className="input mono"
                value={quickPaste}
                onChange={(e) => handleQuickPasteChange(e.target.value)}
                placeholder={bi(
                  'socks5://user:pass@203.0.113.18:12321#美国01 或 ip:port:user:pass',
                  'socks5://user:pass@203.0.113.18:12321#US01 or ip:port:user:pass',
                )}
              />
              {quickPaste.trim() && (
                <div style={{ marginTop: 4 }}>
                  {parseQuickProxy(quickPaste) ? (
                    <span className="pill pill-ok">
                      <CheckCircle2 size={11} />
                      {bi(
                        `已自动识别：${protocol.toUpperCase()} · ${maskIpDisplay(host, masked)}:${masked ? '••••' : port} · ${username ? '带账号密码' : '无账密（白名单型）'}`,
                        `Parsed: ${protocol.toUpperCase()} · ${maskIpDisplay(host, masked)}:${masked ? '••••' : port}`,
                      )}
                    </span>
                  ) : (
                    <span className="pill pill-warn">
                      {bi('尚未识别完整格式，可继续粘贴或展开下方手动填写', 'Unrecognized format — continue pasting or expand manual fields below')}
                    </span>
                  )}
                </div>
              )}
            </div>

            <div className="field">
              <label>{bi('给这条固定 IP 起个名字（可选）', 'Friendly Name (optional)')}</label>
              <input
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={bi('例如：美国洛杉矶主力 01 / TikTok 店铺 A', 'e.g. US Los Angeles 01 / Store A')}
              />
            </div>

            <div className="field">
              <label>{bi('选择连接方式（看不懂怎么选？直接点带「推荐」标签的那张卡）', 'Connection Mode')}</label>
              <ChainModePicker
                value={chainMode}
                onChange={setChainMode}
                recommended={recommendChainMode(upstreamOk, host ? Boolean(username || password) : null)}
                bi={bi}
              />
            </div>

            {chainMode === 'jumpChain' && (
              <div
                style={{
                  border: '1px solid color-mix(in srgb, var(--accent) 45%, var(--border))',
                  background: 'var(--sky)',
                  borderRadius: 10,
                  padding: 12,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 10,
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
                  <div style={{ fontWeight: 700, fontSize: 12.5, color: 'var(--accent)' }}>
                    {bi(
                      '固定跳板机配置（Jump VPS · 请先把跳板机公网 IP 加入住宅商家白名单）',
                      'Jump VPS Proxy (Add Jump IP to Residential Whitelist)',
                    )}
                  </div>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className={`btn btn-sm ${jumpKind === 'proxy' ? 'btn-primary' : ''}`}
                      onClick={() => setJumpKind('proxy')}
                    >
                      {bi('标准 SOCKS5 / HTTP 跳板', 'SOCKS5 / HTTP Jump')}
                    </button>
                    <button
                      type="button"
                      className={`btn btn-sm ${jumpKind === 'ssh' ? 'btn-primary' : ''}`}
                      onClick={() => setJumpKind('ssh')}
                    >
                      {bi('零安装 OpenSSH 直连三跳', 'Zero-Install OpenSSH Jump')}
                    </button>
                    {jumpKind === 'proxy' && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setVpsDeployOpen(true)}
                      >
                        <Terminal size={12} />
                        {bi('一键部署 GOST', '1-Click Deploy GOST')}
                      </button>
                    )}
                  </div>
                </div>
                {jumpKind === 'proxy' ? (
                  <>
                    <div className="field-row">
                      <div className="field">
                        <label>{bi('跳板协议', 'Jump Protocol')}</label>
                        <select className="select" value={jumpProto} onChange={(e) => setJumpProto(e.target.value as ProxyProtocol)}>
                          <option value="socks5">SOCKS5</option>
                          <option value="http">HTTP / HTTPS</option>
                        </select>
                      </div>
                      <div className="field">
                        <label>{bi('跳板机地址 (IP/域名)', 'Jump Host')}</label>
                        <input className="input mono" value={jumpHost} onChange={(e) => setJumpHost(e.target.value)} placeholder="198.51.100.5" />
                      </div>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '100px 1fr 1fr', gap: 8 }}>
                      <div className="field">
                        <label>{bi('跳板端口', 'Port')}</label>
                        <input className="input mono" value={jumpPort} onChange={(e) => setJumpPort(e.target.value)} placeholder="1080" />
                      </div>
                      <div className="field">
                        <label>{bi('跳板账号（可选）', 'Jump User')}</label>
                        <input className="input mono" value={jumpUser} onChange={(e) => setJumpUser(e.target.value)} />
                      </div>
                      <div className="field">
                        <label>{bi('跳板密码（可选）', 'Jump Pass')}</label>
                        <input className="input mono" type="password" value={jumpPass} onChange={(e) => setJumpPass(e.target.value)} />
                      </div>
                    </div>
                  </>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <div style={{ fontSize: 11.5, color: 'var(--gh-fg-muted)' }}>
                      {bi(
                        '无需在 Linux VPS 安装任何代理软件，纯 Rust 内存 SSH direct-tcpip 复用隧道直拨静态住宅出口（支持 TOFU 指纹防中间人）。',
                        'Zero software needed on VPS: pure-Rust in-process SSH direct-tcpip tunnel with TOFU host-key pinning.',
                      )}
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 90px 110px', gap: 8 }}>
                      <div className="field">
                        <label>{bi('VPS 公网 IP / 域名', 'VPS Host')}</label>
                        <input
                          className="input mono"
                          value={sshHost}
                          onChange={(e) => {
                            const nextHost = e.target.value
                            setSshHost(nextHost)
                            setSshChallenge(null)
                            if (
                              editingLine?.sshJump &&
                              nextHost.trim() === editingLine.sshJump.host &&
                              (Number(sshPort) || 22) === (editingLine.sshJump.port || 22)
                            ) {
                              setSshExpectedFp(editingLine.sshJump.expectedHostFingerprint ?? null)
                            } else {
                              setSshExpectedFp(null)
                            }
                          }}
                          placeholder="198.51.100.5"
                        />
                      </div>
                      <div className="field">
                        <label>{bi('SSH 端口', 'SSH Port')}</label>
                        <input
                          className="input mono"
                          value={sshPort}
                          onChange={(e) => {
                            const nextPort = e.target.value
                            setSshPort(nextPort)
                            setSshChallenge(null)
                            if (
                              editingLine?.sshJump &&
                              sshHost.trim() === editingLine.sshJump.host &&
                              (Number(nextPort) || 22) === (editingLine.sshJump.port || 22)
                            ) {
                              setSshExpectedFp(editingLine.sshJump.expectedHostFingerprint ?? null)
                            } else {
                              setSshExpectedFp(null)
                            }
                          }}
                          placeholder="22"
                        />
                      </div>
                      <div className="field">
                        <label>{bi('用户名', 'User')}</label>
                        <input className="input mono" value={sshUser} onChange={(e) => setSshUser(e.target.value)} placeholder="root" />
                      </div>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: '140px 1fr', gap: 8 }}>
                      <div className="field">
                        <label>{bi('认证方式', 'Auth')}</label>
                        <select
                          className="select"
                          value={sshAuthMethod}
                          onChange={(e) => setSshAuthMethod(e.target.value as SshAuthMethod)}
                        >
                          <option value="password">{bi('SSH 密码', 'Password')}</option>
                          <option value="privateKey">{bi('OpenSSH 私钥', 'Private Key')}</option>
                        </select>
                      </div>
                      <div className="field">
                        <label>{sshAuthMethod === 'password' ? bi('SSH 密码', 'SSH Password') : bi('OpenSSH 私钥 PEM 内容', 'Private Key PEM')}</label>
                        {sshAuthMethod === 'password' ? (
                          <input className="input mono" type="password" value={sshSecret} onChange={(e) => setSshSecret(e.target.value)} />
                        ) : (
                          <textarea className="input mono" rows={2} value={sshSecret} onChange={(e) => setSshSecret(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />
                        )}
                      </div>
                    </div>
                    {sshAuthMethod === 'privateKey' && (
                      <div className="field">
                        <label>{bi('私钥口令（无口令可留空）', 'Key Passphrase (Optional)')}</label>
                        <input className="input mono" type="password" value={sshPassphrase} onChange={(e) => setSshPassphrase(e.target.value)} />
                      </div>
                    )}
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, cursor: 'pointer' }}>
                        <input type="checkbox" checked={sshViaLocalProxy} onChange={(e) => setSshViaLocalProxy(e.target.checked)} />
                        {bi('经由本机上游连接 VPS（国内网络推荐）', 'Connect VPS via local upstream')}
                      </label>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={sshTestBusy || !sshHost.trim() || !hasSshCredential}
                        onClick={() => void handleTestSshJump()}
                      >
                        <ShieldCheck size={12} />
                        {sshTestBusy ? bi('校验指纹与登录中…', 'Testing SSH…') : bi('测试 SSH 并信任指纹', 'Test & Pin Host Key')}
                      </button>
                    </div>
                    {sshChallenge && (
                      <div className="gh-callout gh-callout-warn" style={{ fontSize: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
                        <div>
                          <strong>
                            {sshChallenge.mismatch
                              ? bi('⚠️ SSH 主机密钥变更警告！', '⚠️ SSH Host Key Changed!')
                              : bi('首次连接需确认 SSH 主机指纹', 'Confirm First-Connect SSH Host Fingerprint')}
                          </strong>{' '}
                          <span className="mono">{maskIpDisplay(sshChallenge.host, masked)} ({sshChallenge.alg})</span>
                        </div>
                        <div className="mono" style={{ wordBreak: 'break-all', fontSize: 11 }}>
                          {sshChallenge.fingerprint}
                        </div>
                        <div>
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={sshTestBusy}
                            onClick={() => void handleTestSshJump(sshChallenge.fingerprint)}
                          >
                            {bi('确认信任此指纹并重测', 'Trust Fingerprint & Retry')}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {!editingLine && (
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontSize: 12.5 }}>
                <input type="checkbox" checked={autoLockOnAdd} onChange={(e) => setAutoLockOnAdd(e.target.checked)} />
                <strong>{bi('保存后立即体检并自动开启「IP 变动自动断网保护」', 'Verify immediately & enable IP Drift Kill-Switch')}</strong>
              </label>
            )}

            <div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowAdvancedFields((v) => !v)}
              >
                {showAdvancedFields ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                {showAdvancedFields
                  ? bi('收起逐格手动填写 IP / 端口 / 账密', 'Hide Manual IP / Port / Auth Fields')
                  : bi('看不懂整串格式？展开逐格填写 IP / 端口 / 账号 / 密码', 'Expand Manual IP / Port / Username / Password Fields')}
              </button>
            </div>

            {showAdvancedFields && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, paddingTop: 6, borderTop: '1px solid var(--border)' }}>
                {editingLine && (
                  <div className="field-row">
                    <div className="field">
                      <label>{bi('本地固定通道端口（建议保持不变）', 'Local Channel Port')}</label>
                      <input
                        className="input mono"
                        disabled={standby}
                        value={standby ? '' : localPort}
                        placeholder={
                          standby
                            ? bi('热备池不占端口（取消热备后自动分配 :18101+）', 'No port in Standby Pool (auto-allocated when active)')
                            : '18101'
                        }
                        onChange={(e) => setLocalPort(e.target.value)}
                      />
                    </div>
                    <div className="field" style={{ justifyContent: 'flex-end' }}>
                      <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', marginTop: 22 }}>
                        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
                        <span>{bi('启用此固定通道', 'Enable this channel')}</span>
                      </label>
                    </div>
                  </div>
                )}

                <div className="field-row">
                  <div className="field">
                    <label>{bi('出口代理协议', 'Exit Protocol')}</label>
                    <select className="select" value={protocol} onChange={(e) => setProtocol(e.target.value as ProxyProtocol)}>
                      <option value="socks5">SOCKS5</option>
                      <option value="http">HTTP / HTTPS</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>{bi('服务器地址 (IP 或域名)', 'Host / IP')}</label>
                    <input className="input mono" value={host} onChange={(e) => setHost(e.target.value)} placeholder="203.0.113.18" />
                  </div>
                </div>
                <div className="field-row" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
                  <div className="field">
                    <label>{bi('端口', 'Port')}</label>
                    <input className="input mono" value={port} onChange={(e) => setPort(e.target.value)} placeholder="12321" />
                  </div>
                  <div className="field">
                    <label>{bi('账号（可选）', 'Username')}</label>
                    <input className="input mono" value={username} onChange={(e) => {
                      stickyRevision.current += 1
                      setUsername(e.target.value)
                    }} />
                  </div>
                  <div className="field">
                    <label>{bi('密码（可选）', 'Password')}</label>
                    <input className="input mono" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
                  </div>
                </div>
              </div>
            )}
              </>
            )}

            {lineModalTab === 'billing' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="field-row" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
                  <div className="field">
                    <label>{bi('服务商（可选，用于到期账本）', 'Provider (optional)')}</label>
                    <input className="input" value={providerName} onChange={(e) => setProviderName(e.target.value)} placeholder="IPDeep / Cliproxy" />
                  </div>
                  <div className="field">
                    <label>{bi('到期日期（可选，到期前 7 天提醒）', 'Expiry Date (7d reminder)')}</label>
                    <input className="input" type="date" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} />
                  </div>
                  <div className="field">
                    <label>{bi('月度成本 USD（可选）', 'Monthly Cost USD')}</label>
                    <input className="input mono" value={monthlyCost} onChange={(e) => setMonthlyCost(e.target.value)} placeholder="3.5" />
                  </div>
                </div>
                <div className="field-row">
                  <div className="field">
                    <label>{bi('每日流量限额 MB（可选，防按量住宅 IP 偷跑）', 'Daily Traffic Budget MB (Anti-Overage)')}</label>
                    <input
                      className="input mono"
                      type="number"
                      min={0}
                      value={dailyLimitMb}
                      onChange={(e) => setDailyLimitMb(e.target.value)}
                      placeholder={bi('留空不限，例如 2048 (2GB/天)', 'Leave empty for unlimited, e.g. 2048')}
                    />
                  </div>
                  <div className="field" style={{ justifyContent: 'flex-end' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', marginTop: 22 }}>
                      <input
                        type="checkbox"
                        checked={pauseOnLimit}
                        onChange={(e) => setPauseOnLimit(e.target.checked)}
                      />
                      <span>{bi('达到 100% 限额时自动暂停转发（80% 先预警）', 'Auto-pause at 100% (warn at 80%)')}</span>
                    </label>
                  </div>
                </div>
                <div className="field-row">
                  <div className="field">
                    <label>{bi('计费周期流量配额 GB（可选，按月自动重置）', 'Billing Cycle Quota GB (Monthly)')}</label>
                    <input
                      className="input mono"
                      type="number"
                      step="0.5"
                      min={0}
                      value={cycleLimitGb}
                      onChange={(e) => setCycleLimitGb(e.target.value)}
                      placeholder={bi('留空不限，例如 10 (10GB/周期)', 'Leave empty for unlimited, e.g. 10')}
                    />
                  </div>
                  <div className="field">
                    <label>{bi('每月账单重置日 (1-31)', 'Monthly Reset Day (1-31)')}</label>
                    <input
                      className="input mono"
                      type="number"
                      min={1}
                      max={31}
                      value={cycleResetDay}
                      onChange={(e) => setCycleResetDay(e.target.value)}
                    />
                  </div>
                </div>
                {cycleLimitGb.trim() && (
                  <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontSize: 12 }}>
                    <input
                      type="checkbox"
                      checked={pauseOnCycleLimit}
                      onChange={(e) => setPauseOnCycleLimit(e.target.checked)}
                    />
                    <span>{bi('本计费周期达 100% 配额时自动暂停转发（80% 先预警）', 'Auto-pause at 100% billing cycle quota (warn at 80%)')}</span>
                  </label>
                )}

                <div className="field-row">
                  <div className="field">
                    <label>{bi('分组标签（可选，逗号分隔，如 AI主力, 美区店铺）', 'Group Tags (comma separated)')}</label>
                    <input
                      className="input"
                      value={tagsInput}
                      onChange={(e) => setTagsInput(e.target.value)}
                      placeholder={bi('例如：AI主力, 跨境美区', 'e.g. AI, US-Shop')}
                    />
                  </div>
                  <div className="field" style={{ justifyContent: 'flex-end' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', marginTop: 22, fontSize: 12 }}>
                      <input
                        type="checkbox"
                        checked={standby}
                        onChange={(e) => setStandby(e.target.checked)}
                      />
                      <span>{bi('放入热备池（不占端口，熔断时一键保端口顶替）', 'Mark as Standby Pool (no live port until promoted)')}</span>
                    </label>
                  </div>
                </div>

                <div className="field">
                  <label>{bi('备注（可选）', 'Note (optional)')}</label>
                  <input className="input" value={note} onChange={(e) => setNote(e.target.value)} placeholder={bi('例如：主力 Claude Code / 美区小店', 'e.g. Primary Claude / US Store')} />
                </div>
              </div>
            )}

            {lineModalTab === 'security' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {/* Per-Line Gateway Domain Guard (independent opt-in switch) */}
                <div
                  style={{
                    border: '1px solid var(--gh-border)',
                    borderRadius: 8,
                    padding: '10px 12px',
                    background: 'var(--gh-subtle)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                  }}
                >
                  <div className="row-between" style={{ gap: 8, flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: 12 }}>
                      {bi('专线域名防火墙（网关层独立开关 · 零断连热生效）', 'Per-Line Gateway Domain Guard (Hot-Reload)')}
                    </strong>
                    {!config.domainGuardEnabled && (
                      <span className="pill pill-warn" style={{ fontSize: 10.5 }}>
                        {bi('全局总开关当前关闭（前往「设置」开启后生效）', 'Global switch OFF in Settings')}
                      </span>
                    )}
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label>{bi('防火墙拦截模式', 'Guard Mode')}</label>
                      <select
                        className="select"
                        value={domainGuardMode}
                        onChange={(e) => setDomainGuardMode(e.target.value as DomainGuardMode)}
                      >
                        <option value="off">{bi('关闭（全部放行）', 'Off (Allow All)')}</option>
                        <option value="blacklist">{bi('黑名单护栏（拦截串号平台/黑名单域）', 'Blacklist Guard (Block Listed)')}</option>
                        <option value="strictWhitelist">{bi('严格白名单（仅放行列表内域名/IP段）', 'Strict Whitelist (Allow Listed Only)')}</option>
                      </select>
                    </div>
                    <div className="field" style={{ justifyContent: 'flex-end' }}>
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', marginTop: 22, fontSize: 12 }}>
                        <input
                          type="checkbox"
                          checked={domainGuardBlockHeavy}
                          onChange={(e) => setDomainGuardBlockHeavy(e.target.checked)}
                        />
                        <span>{bi('网关层拦系统/浏览器更新域（AdsPower 同样省流）', 'Block OS/browser updates at gateway')}</span>
                      </label>
                    </div>
                  </div>
                  {domainGuardMode !== 'off' && (
                    <div className="field">
                      <div className="row-between" style={{ marginBottom: 4 }}>
                        <label style={{ margin: 0 }}>
                          {domainGuardMode === 'strictWhitelist'
                            ? bi('允许访问的域名或 IPv4 CIDR（每行一条，必填）', 'Allowed domains / IPv4 CIDRs (required, one per line)')
                            : bi('禁止访问的防串号域名或 IPv4 CIDR（每行一条）', 'Blocked domains / IPv4 CIDRs (one per line)')}
                        </label>
                        {editingLine && domainGuardMode === 'strictWhitelist' && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            style={{ height: 22, fontSize: 11, padding: '0 7px' }}
                            onClick={() => {
                              const boundPac = config.pacRules
                                .filter((r) => r.enabled && r.lineId === editingLine.id)
                                .map((r) => r.domain)
                              if (boundPac.length === 0) {
                                onNotify(
                                  'error',
                                  bi(
                                    '此专线当前尚未绑定任何启用的 PAC 分流域名，请手动输入允许域名或先在「分流与场景」勾选网站',
                                    'No enabled PAC domains are bound to this line yet — enter domains manually or bind sites in Routing first',
                                  ),
                                )
                                return
                              }
                              const existing = new Set(
                                domainGuardRulesText
                                  .split(/[\r\n,，]+/)
                                  .map((s) => s.trim())
                                  .filter(Boolean),
                              )
                              for (const d of boundPac) existing.add(d)
                              setDomainGuardRulesText(Array.from(existing).join('\n'))
                              onNotify(
                                'ok',
                                bi(
                                  `已导入此专线已绑定的 ${boundPac.length} 条 PAC 域名`,
                                  `Imported ${boundPac.length} bound PAC domain(s)`,
                                ),
                              )
                            }}
                          >
                            {bi('一键导入此专线已绑 PAC 域名', 'Import Bound PAC Domains')}
                          </button>
                        )}
                      </div>
                      <textarea
                        className="input mono"
                        rows={4}
                        value={domainGuardRulesText}
                        onChange={(e) => setDomainGuardRulesText(e.target.value)}
                        placeholder={
                          domainGuardMode === 'strictWhitelist'
                            ? 'claude.ai\nanthropic.com\n160.79.104.0/23'
                            : 'tiktok.com\namazon.com'
                        }
                      />
                    </div>
                  )}
                </div>
              </div>
            )}

            {lineModalTab === 'automation' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div
                  style={{
                    border: '1px solid var(--gh-border-muted)',
                    borderRadius: 8,
                    padding: '10px 12px',
                    background: 'var(--gh-subtle)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 12, fontWeight: 600, cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={stickyEnabled}
                        onChange={(e) => {
                          stickyRevision.current += 1
                          setStickyEnabled(e.target.checked)
                        }}
                      />
                      <span>{bi('启用动态粘性会话淘金模板 (自动抽 A/A+ 纯净出口)', 'Enable Sticky Session Auto-Roll Template')}</span>
                    </label>
                    {username.trim() && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        style={{ height: 22, fontSize: 11, padding: '0 7px' }}
                        onClick={() => {
                          const request = ++stickyRevision.current
                          void detectStickyTemplate(username.trim()).then((det) => {
                            if (request !== stickyRevision.current) return
                            if (det) {
                              setStickyEnabled(true)
                              setStickyTemplate(det.templateUsername)
                              onNotify(
                                'ok',
                                bi(
                                  `已识别粘性模板 (${det.matchedPattern})，可保存后点击「粘性淘金」`,
                                  `Detected sticky template (${det.matchedPattern})`,
                                ),
                              )
                            } else {
                              onNotify(
                                'error',
                                bi(
                                  '未在用户名中识别到 -session-/-sid- 参数，可手动填写含 {session} 的模板',
                                  'No -session-/-sid- pattern found in username',
                                ),
                              )
                            }
                          }).catch((err) => {
                            if (request === stickyRevision.current) onNotify('error', String(err))
                          })
                        }}
                      >
                        {bi('从用户名自动识别', 'Auto-Detect')}
                      </button>
                    )}
                  </div>
                  {stickyEnabled && (
                    <>
                      <div className="field">
                        <label>{bi('粘性用户名模板（含 {session} 占位符）', 'Sticky Username Template ({session})')}</label>
                        <input
                          className="input mono"
                          value={stickyTemplate}
                          onChange={(e) => {
                            stickyRevision.current += 1
                            setStickyTemplate(e.target.value)
                          }}
                          placeholder="user123-region-us-session-{session}-sessTime-30"
                        />
                      </div>
                      <div className="field-row" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
                        <div className="field">
                          <label>{bi('会话时长 (分钟)', 'TTL (mins)')}</label>
                          <input
                            type="number"
                            className="input mono"
                            min={5}
                            max={1440}
                            value={stickyTtlMins}
                            onChange={(e) => setStickyTtlMins(e.target.value)}
                          />
                        </div>
                        <div className="field">
                          <label>{bi('目标最低纯净度', 'Min Purity Grade')}</label>
                          <select
                            className="select"
                            value={stickyMinGrade}
                            onChange={(e) => setStickyMinGrade(e.target.value)}
                          >
                            <option value="A+">A+</option>
                            <option value="A">A</option>
                            <option value="B+">B+</option>
                          </select>
                        </div>
                        <div className="field">
                          <label>{bi('最多尝试次数 (≤8)', 'Max Attempts (≤8)')}</label>
                          <input
                            type="number"
                            className="input mono"
                            min={1}
                            max={8}
                            value={stickyMaxAttempts}
                            onChange={(e) => setStickyMaxAttempts(e.target.value)}
                          />
                        </div>
                      </div>
                    </>
                  )}
                  {!standby && (
                    <div style={{ borderTop: '1px solid var(--gh-border-muted)', paddingTop: 7, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                      <label style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 12, cursor: 'pointer' }}>
                        <input
                          type="checkbox"
                          checked={autoFailoverStandby}
                          onChange={(e) => setAutoFailoverStandby(e.target.checked)}
                        />
                        <span>{bi('允许失联时自动从热备池接管（默认关闭 · 含 6 道防断网雪崩门禁）', 'Opt-in Standby Auto-Failover (6 anti-avalanche gates)')}</span>
                      </label>
                      {autoFailoverStandby && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11.5 }}>
                          <span className="muted">{bi('连续失败阈值', 'Threshold')}</span>
                          <input
                            type="number"
                            className="input mono"
                            style={{ width: 58, minHeight: 24, fontSize: 11.5 }}
                            min={2}
                            max={10}
                            value={failoverThreshold}
                            onChange={(e) => setFailoverThreshold(e.target.value)}
                          />
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn" onClick={closeLineModal}>
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy !== null}
                onClick={() => void handleSaveLine()}
              >
                {editingLine ? bi('保存修改并生效', 'Save Changes') : bi('保存并立即体检', 'Save & Verify Now')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Smooth Exit Swap Modal (Keep Local Port & All Workspace/PAC/AdsPower Bindings) */}
      {swapTarget && (
        <div className="modal-backdrop" onClick={() => setSwapTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>
              <ArrowLeftRight size={16} style={{ verticalAlign: -2, marginRight: 6 }} />
              {bi(`保端口平滑换 IP · ${swapTarget.name}`, `Smooth Exit Swap · ${swapTarget.name}`)}
            </h3>
            <div
              className="muted"
              style={{
                background: 'var(--sky)',
                border: '1px solid color-mix(in srgb, var(--accent) 35%, var(--border))',
                borderRadius: 8,
                padding: '9px 11px',
              }}
            >
              {bi(
                `固定本地端口 127.0.0.1:${masked ? '••••' : swapTarget.localPort} 以及绑定的全部工作空间、AdsPower 环境、.anchor-ip.yaml 和 PAC 规则均保持不变。系统将先在独立临时端口实测新住宅代理，双源核验通过后才原子替换并刷新锁定基准；若新代理不可用则自动放弃、绝不影响当前专线。`,
                `Local port 127.0.0.1:${masked ? '••••' : swapTarget.localPort} and all attached Workspaces, PAC rules & AdsPower profiles remain untouched. The candidate proxy is verified on an isolated port first before atomic cutover.`,
              )}
            </div>
            {standbyLines.length > 0 && onPromoteStandby && (
              <div
                style={{
                  border: '1px solid var(--gh-success-border)',
                  background: 'var(--gh-success-bg)',
                  borderRadius: 8,
                  padding: '9px 11px',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <strong style={{ fontSize: 12 }}>
                  {bi('热备池一键顶替（先隔离复核再保端口原子切换）', 'Promote from Standby Pool (Verify First & Atomic Swap)')}
                </strong>
                <div className="row-actions" style={{ gap: 6, flexWrap: 'wrap' }}>
                  {standbyLines.map((sb) => (
                    <button
                      key={sb.id}
                      type="button"
                      className="btn btn-sm btn-emerald"
                      style={{ maxWidth: '100%', height: 'auto', minHeight: 26, whiteSpace: 'normal', overflowWrap: 'anywhere' }}
                      disabled={busy !== null}
                      onClick={() => {
                        const tid = swapTarget.id
                        setSwapTarget(null)
                        void onPromoteStandby(tid, sb.id)
                      }}
                    >
                      {bi(`用「${sb.name}」顶替`, `Use "${sb.name}"`)}
                    </button>
                  ))}
                </div>
              </div>
            )}
            <div className="field">
              <label>{bi('新住宅代理地址', 'New Residential Proxy')}</label>
              <input
                className="input mono"
                value={swapRawProxy}
                onChange={(e) => setSwapRawProxy(e.target.value)}
                placeholder={bi(
                  'socks5://user:pass@203.0.113.99:12321 或 ip:port:user:pass',
                  'socks5://user:pass@203.0.113.99:12321 or ip:port:user:pass',
                )}
              />
            </div>
            <div className="field-row">
              <div className="field">
                <label>{bi('新服务商（可选）', 'Provider (optional)')}</label>
                <input className="input" value={swapProvider} onChange={(e) => setSwapProvider(e.target.value)} />
              </div>
              <div className="field">
                <label>{bi('新到期日（可选）', 'New Expiry Date')}</label>
                <input className="input" type="date" value={swapExpires} onChange={(e) => setSwapExpires(e.target.value)} />
              </div>
            </div>
            <div className="field">
              <label>{bi('新月度成本 USD（可选）', 'New Monthly Cost USD')}</label>
              <input className="input mono" value={swapCost} onChange={(e) => setSwapCost(e.target.value)} placeholder="3.5" />
            </div>
            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn" onClick={() => setSwapTarget(null)}>
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-emerald"
                disabled={busy !== null || !swapRawProxy.trim()}
                onClick={() => void handleConfirmSmoothSwap()}
              >
                {busy === `replace:${swapTarget.id}`
                  ? bi('隔离核验并切换中…', 'Verifying & Swapping…')
                  : bi('先核验再平滑切换', 'Verify & Swap Exit')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Floating More Action Menu for Line Rows (clear Chinese labels, zero icon guessing) */}
      {lineMenu && menuLine && (() => {
        const isMenuStandby = Boolean(menuLine.standby || menuLine.localPort <= 0)
        return (
        <div
          className="action-menu"
          style={lineMenu.style}
          onClick={(e) => e.stopPropagation()}
        >
          {!isMenuStandby && (
            <button
              type="button"
              className="action-menu-item"
              onClick={() => {
                setLineMenu(null)
                openSwapModal(menuLine)
              }}
            >
              <ArrowLeftRight size={13} />
              <span>{bi('保端口平滑换 IP', 'Smooth Exit Swap')}</span>
            </button>
          )}
          <button
            type="button"
            className="action-menu-item"
            onClick={() => {
              setLineMenu(null)
              void handleRunDoctor(menuLine.id)
            }}
          >
            <Stethoscope size={13} />
            <span>{bi('3 秒智能连不通排障', 'Smart Connectivity Doctor')}</span>
          </button>
          <button
            type="button"
            className="action-menu-item"
            onClick={() => {
              setLineMenu(null)
              openEditModal(menuLine)
            }}
          >
            <Pencil size={13} />
            <span>
              {isMenuStandby
                ? bi('编辑热备 / 转为正式专线', 'Edit Standby / Promote')
                : bi('编辑配置 / 三跳跳板', 'Edit Config & Jump VPS')}
            </span>
          </button>
          {!isMenuStandby && (
            <>
              <button
                type="button"
                className="action-menu-item"
                disabled={!menuLine.enabled}
                onClick={() => {
                  setLineMenu(null)
                  setShowLanPass(false)
                  setLanTargetId(menuLine.id)
                }}
              >
                <Wifi size={13} />
                <span style={{ flex: 1 }}>{bi('手机 / 局域网共享', 'Mobile / LAN Share')}</span>
                {menuLine.lanShare && (
                  <span className="pill pill-ok" style={{ fontSize: 10, padding: '0 5px' }}>
                    {bi('已开', 'ON')}
                  </span>
                )}
              </button>
              <button
                type="button"
                className="action-menu-item"
                disabled={!menuLine.enabled || menuLineSnap?.gateState === 'pausedByLock'}
                onClick={() => {
                  setLineMenu(null)
                  onTogglePause(menuLine.id, menuLineSnap?.gateState !== 'pausedManual')
                }}
              >
                {menuLineSnap?.gateState === 'pausedManual' ? <Play size={13} /> : <Pause size={13} />}
                <span>
                  {menuLineSnap?.gateState === 'pausedByLock'
                    ? bi('已防漂移熔断（请点确认恢复）', 'Drift-Locked (Confirm First)')
                    : menuLineSnap?.gateState === 'pausedManual'
                      ? menuLine.quotaPaused
                        ? bi('解除流量配额暂停并恢复', 'Resume from Quota Pause')
                        : bi('恢复此通道转发', 'Resume Forwarding')
                      : menuLineSnap?.gateState === 'verifying'
                        ? bi('复核中 · 点击改为手动暂停', 'Verifying · Pause Forwarding')
                        : bi('手动暂停此通道', 'Pause Forwarding')}
                </span>
              </button>
            </>
          )}
          <div className="action-menu-sep" />
          <button
            type="button"
            className="action-menu-item danger"
            onClick={() => {
              setLineMenu(null)
              handleRequestDeleteLine(menuLine)
            }}
          >
            <Trash2 size={13} />
            <span>
              {isMenuStandby
                ? bi('删除此热备池代理', 'Delete Standby IP')
                : bi('删除此固定专线', 'Delete Fixed Line')}
            </span>
          </button>
        </div>
        )
      })()}

      {/* Authenticated Mobile / LAN Sharing Modal */}
      {lanTarget && (
        <div className="modal-backdrop" onClick={() => setLanTargetId(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>
              <Wifi size={16} style={{ verticalAlign: -2, marginRight: 6, color: 'var(--emerald)' }} />
              {bi(`手机 / 局域网安全共享 · ${lanTarget.name}`, `Mobile / LAN Sharing · ${lanTarget.name}`)}
            </h3>
            <div
              className="muted"
              style={{
                background: 'var(--sky)',
                border: '1px solid color-mix(in srgb, var(--accent) 35%, var(--border))',
                borderRadius: 8,
                padding: '9px 11px',
              }}
            >
              {bi(
                '默认严格仅监听本机 127.0.0.1。开启局域网共享后，同 Wi-Fi 下的 iPhone / Android / iPad / 副机无需安装任何软件，填入下方局域网地址与账密即可复用本条固定住宅 IP、两跳中转及毫秒级防漂移熔断；本机回环仍保持零认证免打扰，外来局域网连接强制要求账密鉴权。',
                'Loopback-only by default. When enabled, phones/iPads/secondary computers on the same Wi-Fi can reuse this fixed IP, 2-hop chain, and Kill-Switch with mandatory SOCKS5/HTTP Basic auth.',
              )}
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
              <div>
                <strong>{bi('当前监听模式：', 'Listener Mode: ')}</strong>
                <span className={`pill ${lanTarget.lanShare ? 'pill-ok' : ''}`}>
                  {lanTarget.lanShare
                    ? bi('已开启局域网共享 (0.0.0.0 · 外来强制鉴权)', 'LAN Shared (0.0.0.0 · Auth Required)')
                    : bi('仅本机回环 (127.0.0.1)', 'Loopback Only (127.0.0.1)')}
                </span>
              </div>
              <button
                type="button"
                className={`btn btn-sm ${lanTarget.lanShare ? 'btn-danger' : 'btn-emerald'}`}
                disabled={busy !== null}
                onClick={() => void onToggleLanShare(lanTarget.id, !lanTarget.lanShare)}
              >
                {lanTarget.lanShare ? bi('关闭局域网共享', 'Disable LAN Share') : bi('开启局域网共享', 'Enable LAN Share')}
              </button>
            </div>

            {lanTarget.lanShare && (
              <div
                style={{
                  border: '1px solid var(--border)',
                  borderRadius: 10,
                  padding: 12,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 10,
                }}
              >
                {/* Local Standard SOCKS5 / HTTP QR Code + 3-Step Wi-Fi Guide */}
                {(() => {
                  const host = state.lanIp || '192.168.1.100'
                  const user = lanTarget.lanUsername ?? 'anchor'
                  const pass = lanTarget.lanPassword ?? ''
                  const shareUri = `${lanQrProto}://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${host}:${lanTarget.localPort}#${encodeURIComponent(lanTarget.name)}`
                  const qrMatrix = encodeQrMatrix(shareUri)
                  return (
                    <div
                      style={{
                        display: 'grid',
                        gridTemplateColumns: qrMatrix ? '132px minmax(0, 1fr)' : '1fr',
                        gap: 12,
                        alignItems: 'center',
                        background: 'var(--gh-subtle)',
                        border: '1px solid var(--gh-border-muted)',
                        borderRadius: 8,
                        padding: 10,
                      }}
                    >
                      {qrMatrix && (
                        <div
                          style={{
                            background: '#ffffff',
                            padding: 7,
                            borderRadius: 6,
                            border: '1px solid #d0d7de',
                            display: 'grid',
                            placeItems: 'center',
                          }}
                          title={bi(
                            `标准 ${lanQrProto.toUpperCase()} 代理二维码（纯本机离线生成）`,
                            `Standard ${lanQrProto.toUpperCase()} QR (100% local offline)`,
                          )}
                        >
                          <svg
                            viewBox={`0 0 ${qrMatrix.length} ${qrMatrix.length}`}
                            style={{
                              width: 116,
                              height: 116,
                              display: 'block',
                              filter: masked ? 'blur(7px)' : undefined,
                            }}
                            shapeRendering="crispEdges"
                          >
                            <rect width={qrMatrix.length} height={qrMatrix.length} fill="#ffffff" />
                            {qrMatrix.map((row, r) =>
                              row.map((dark, c) =>
                                dark ? (
                                  <rect key={`${r}-${c}`} x={c} y={r} width={1} height={1} fill="#111827" />
                                ) : null,
                              ),
                            )}
                          </svg>
                        </div>
                      )}
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                          <strong style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            <QrCode size={14} color="var(--gh-accent)" />
                            {bi('手机一键接入指南（同 Wi-Fi 共享固定住宅 IP）', 'Mobile Quick Connect (Same Wi-Fi)')}
                          </strong>
                          <div className="segmented" role="group">
                            <button
                              type="button"
                              aria-pressed={lanQrProto === 'socks5'}
                              onClick={() => setLanQrProto('socks5')}
                            >
                              SOCKS5 QR
                            </button>
                            <button
                              type="button"
                              aria-pressed={lanQrProto === 'http'}
                              onClick={() => setLanQrProto('http')}
                            >
                              HTTP QR
                            </button>
                          </div>
                        </div>
                        <div className="muted">
                          {bi(
                            `• 扫码导入：使用支持标准 ${lanQrProto.toUpperCase()} 的手机代理工具直接扫描左侧二维码，一键填好主机、端口与账密。`,
                            `• Scan QR: Scan with any standard ${lanQrProto.toUpperCase()} proxy app on iOS/Android to auto-fill host, port & auth.`,
                          )}
                        </div>
                        <div className="muted">
                          {bi(
                            '• 系统 Wi-Fi 免装软件：打开手机「设置 → Wi-Fi → 当前网络详情 → 配置代理 → 手动」，填入下方主机、端口与用户名密码。',
                            '• Built-in Wi-Fi Proxy: Open iOS/Android Wi-Fi settings -> Configure Proxy -> Manual, and enter the fields below.',
                          )}
                        </div>
                      </div>
                    </div>
                  )
                })()}

                {lanFirewall && lanFirewall.platform === 'windows' && !lanFirewall.ruleDetected && (
                  <div
                    style={{
                      background: 'var(--gh-warn-bg)',
                      border: '1px solid var(--gh-warn-border)',
                      borderRadius: 6,
                      padding: '8px 10px',
                      fontSize: 11.5,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                      flexWrap: 'wrap',
                    }}
                  >
                    <span style={{ color: 'var(--gh-warn-fg)', fontWeight: 600 }}>
                      {bi(
                        `防火墙提示：尚未检测到端口 :${masked ? '••••' : lanTarget.localPort} 的 Windows 专用网络入站放行规则，若手机连不上可复制右侧命令在管理员 PowerShell 放行。`,
                        `Windows Firewall notice: Copy PowerShell allow rule if your phone cannot reach :${masked ? '••••' : lanTarget.localPort}.`,
                      )}
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        onCopyText(
                          lanFirewall.allowCommand,
                          bi('已复制防火墙放行命令，在管理员 PowerShell 粘贴回车即可', 'Copied firewall allow command'),
                        )
                      }
                    >
                      <Copy size={11} />
                      {bi('复制防火墙放行命令', 'Copy Firewall Cmd')}
                    </button>
                  </div>
                )}

                <div className="field-row">
                  <div className="field">
                    <label>{bi('局域网服务器 (Wi-Fi 代理主机)', 'LAN Host IP')}</label>
                    <input
                      className="input mono"
                      readOnly
                      value={maskIpDisplay(state.lanIp || '192.168.x.x', masked)}
                    />
                  </div>
                  <div className="field">
                    <label>{bi('混合端口 (HTTP & SOCKS5)', 'Mixed Port')}</label>
                    <input
                      className="input mono"
                      readOnly
                      value={masked ? '••••' : String(lanTarget.localPort)}
                    />
                  </div>
                </div>
                <div className="field-row">
                  <div className="field">
                    <label>{bi('局域网认证账号', 'LAN Username')}</label>
                    <input className="input mono" readOnly value={lanTarget.lanUsername ?? 'anchor'} />
                  </div>
                  <div className="field">
                    <label>{bi('局域网认证密码', 'LAN Password')}</label>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <input
                        className="input mono"
                        readOnly
                        type={showLanPass && !masked ? 'text' : 'password'}
                        value={lanTarget.lanPassword ?? ''}
                      />
                      {!masked && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setShowLanPass((v) => !v)}
                          title={showLanPass ? bi('隐藏密码', 'Hide') : bi('显示密码', 'Show')}
                        >
                          {showLanPass ? <EyeOff size={12} /> : <Eye size={12} />}
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                <div className="row-actions" style={{ marginTop: 4 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      const host = state.lanIp || '192.168.1.x'
                      onCopyText(
                        `http://${lanTarget.lanUsername ?? 'anchor'}:${lanTarget.lanPassword ?? ''}@${host}:${lanTarget.localPort}`,
                        bi('已复制手机/副机 HTTP 代理地址（含局域网认证凭据）', 'Copied authenticated LAN HTTP proxy URL'),
                      )
                    }}
                  >
                    <Copy size={12} />
                    {bi('复制 HTTP 代理', 'Copy HTTP URL')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      const host = state.lanIp || '192.168.1.x'
                      onCopyText(
                        `socks5://${lanTarget.lanUsername ?? 'anchor'}:${lanTarget.lanPassword ?? ''}@${host}:${lanTarget.localPort}`,
                        bi('已复制手机/副机 SOCKS5 代理地址（含局域网认证凭据）', 'Copied authenticated LAN SOCKS5 proxy URL'),
                      )
                    }}
                  >
                    <Copy size={12} />
                    {bi('复制 SOCKS5 代理', 'Copy SOCKS5 URL')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy !== null}
                    onClick={() => void onToggleLanShare(lanTarget.id, true, true)}
                  >
                    <RefreshCw size={12} />
                    {bi('重置密码', 'Rotate Pass')}
                  </button>
                </div>
              </div>
            )}

            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-sm" onClick={() => setLanTargetId(null)}>
                {bi('关闭', 'Close')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Antidetect Browser & Port-Pool Hub Modal */}
      {antidetectOpen && (
        <div
          className="gh-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={bi('指纹浏览器与端口池联动中心', 'Antidetect Browser & Port-Pool Hub')}
          onClick={() => setAntidetectOpen(false)}
        >
          <div
            className="gh-modal"
            style={{ width: 'min(680px, 95vw)' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="gh-modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <Layers size={15} color="var(--gh-accent)" />
                <strong style={{ fontSize: 14 }}>
                  {bi('端口池与指纹浏览器联动中心（AdsPower / 比特浏览器 / HubStudio）', 'Port-Pool & Antidetect Browser Hub')}
                </strong>
              </div>
              <button
                type="button"
                className="star-close-btn"
                onClick={() => setAntidetectOpen(false)}
              >
                <X size={14} />
              </button>
            </div>

            <div className="gh-modal-body" style={{ gap: 12 }}>
              <div className="muted" style={{ fontSize: 12 }}>
                {bi(
                  '指纹浏览器只隔离硬件指纹，不防代理商家偷偷换 IP；把 AnchorIP 本地端口池 (127.0.0.1:18101+) 填进指纹浏览器底层，既免填复杂代理密码，又享受毫秒级 IP 漂移断网保护与保端口无缝换 IP！',
                  'Pair AdsPower / BitBrowser with AnchorIP local ports (:18101+) to gain physical IP-drift Kill-Switch protection and zero-reconfig IP swapping.',
                )}
              </div>

              {/* 1. Local API One-Click Profile Push */}
              <div className="gh-box">
                <div className="gh-box-header">
                  <strong style={{ fontSize: 12.5 }}>
                    {bi('1. 本机指纹浏览器 Local API 一键推送创建环境', '1. One-Click Local API Profile Sync')}
                  </strong>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() => void detectAntidetectBrowsers().then(setAntidetectStatus)}
                  >
                    <RefreshCw size={11} />
                    {bi('重新探测', 'Re-detect')}
                  </button>
                </div>
                <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <span className={`gh-label ${antidetectStatus?.adspowerOnline ? 'gh-label-ok' : ''}`}>
                      <span className={`dot ${antidetectStatus?.adspowerOnline ? 'dot-ok' : 'dot-warn'}`} />
                      AdsPower API (:50325){' '}
                      {antidetectStatus?.adspowerOnline ? bi('在线', 'Online') : bi('未检测到运行', 'Offline')}
                    </span>
                    <span className={`gh-label ${antidetectStatus?.bitbrowserOnline ? 'gh-label-ok' : ''}`}>
                      <span className={`dot ${antidetectStatus?.bitbrowserOnline ? 'dot-ok' : 'dot-warn'}`} />
                      {bi('比特浏览器 API (:54345)', 'BitBrowser (:54345)')}{' '}
                      {antidetectStatus?.bitbrowserOnline ? bi('在线', 'Online') : bi('未检测到运行', 'Offline')}
                    </span>
                    <span className={`gh-label ${antidetectStatus?.hubstudioOnline ? 'gh-label-ok' : ''}`}>
                      <span className={`dot ${antidetectStatus?.hubstudioOnline ? 'dot-ok' : 'dot-warn'}`} />
                      HubStudio (:6873) {antidetectStatus?.hubstudioOnline ? bi('在线', 'Online') : bi('离线', 'Offline')}
                    </span>
                    <span className={`gh-label ${antidetectStatus?.moreloginOnline ? 'gh-label-ok' : ''}`}>
                      <span className={`dot ${antidetectStatus?.moreloginOnline ? 'dot-ok' : 'dot-warn'}`} />
                      MoreLogin (:40000) {antidetectStatus?.moreloginOnline ? bi('在线', 'Online') : bi('离线', 'Offline')}
                    </span>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto auto', gap: 8 }}>
                    <input
                      className="input mono"
                      type={masked ? 'password' : 'text'}
                      value={adsApiKey}
                      onChange={(e) => setAdsApiKey(e.target.value)}
                      placeholder={bi('可选：粘贴 AdsPower / 比特浏览器 Local API Key（未设密钥可留空）', 'Optional: Local API Key')}
                    />
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={hubBusy !== null || enabledActivePortLines.length === 0}
                      onClick={() => void handlePushToAntidetect('adspower')}
                    >
                      {hubBusy === 'adspower'
                        ? bi('推送中…', 'Pushing…')
                        : bi('一键推送到 AdsPower', 'Push to AdsPower')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={hubBusy !== null || enabledActivePortLines.length === 0}
                      onClick={() => void handlePushToAntidetect('bitbrowser')}
                    >
                      {hubBusy === 'bitbrowser'
                        ? bi('推送中…', 'Pushing…')
                        : bi('推送到比特浏览器', 'Push to BitBrowser')}
                    </button>
                  </div>

                  {hubLogs.length > 0 && (
                    <pre className="gh-code-block mono" style={{ maxHeight: 110 }}>
                      {maskFreeTextIpsAndPorts(hubLogs.join('\n'), masked)}
                    </pre>
                  )}
                </div>
              </div>

              <AntidetectAuditPanel lines={config.lines} apiKey={adsApiKey} masked={masked} bi={bi} />

              {/* 2. Sequential Port Range Planner */}
              <div className="gh-box">
                <div className="gh-box-header">
                  <strong style={{ fontSize: 12.5 }}>
                    {bi('2. 连续端口池段编排（整整齐齐对应多账号序号）', '2. Sequential Port Range Numbering')}
                  </strong>
                </div>
                <div
                  className="gh-box-body"
                  style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="muted" style={{ fontSize: 12 }}>
                      {bi('起始端口号：', 'Start Port:')}
                    </span>
                    <input
                      className="input mono"
                      style={{ width: 100 }}
                      value={poolStartPort}
                      onChange={(e) => setPoolStartPort(e.target.value)}
                    />
                    <span className="muted mono" style={{ fontSize: 11.5 }}>
                      {activePortLines.length > 0 ? (
                        <>
                          → :{masked ? '••••' : (Number(poolStartPort) || 18101)} ~ :
                          {masked
                            ? '••••'
                            : (Number(poolStartPort) || 18101) + Math.max(0, activePortLines.length - 1)}
                          {standbyLines.length > 0
                            ? bi(
                                `（共 ${activePortLines.length} 条在网专线，${standbyLines.length} 条热备不占端口）`,
                                ` (${activePortLines.length} active, ${standbyLines.length} standby excluded)`,
                              )
                            : ''}
                        </>
                      ) : (
                        bi('当前暂无在网端口专线（热备池不占端口）', 'No active port-bound lines')
                      )}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={hubBusy !== null || activePortLines.length === 0}
                    onClick={() => void handleReassignPorts()}
                  >
                    {bi('一键连续重排端口池', 'Reassign Sequential Ports')}
                  </button>
                </div>
              </div>

              {/* 3. Batch Import CSV / Template Downloads */}
              <div className="gh-box">
                <div className="gh-box-header">
                  <strong style={{ fontSize: 12.5 }}>
                    {bi('3. 下载各平台批量导入表格（自动附带真走流自检主页，零密码外泄）', '3. Download Batch Import Templates')}
                  </strong>
                </div>
                <div className="gh-box-body">
                  <div className="row-actions" style={{ gap: 8 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={enabledActivePortLines.length === 0}
                      onClick={() => void handleDownloadPoolTemplate('adspower_csv', 'csv')}
                    >
                      <Download size={12} />
                      {bi('下载 AdsPower 批量导入 CSV', 'AdsPower CSV')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={enabledActivePortLines.length === 0}
                      onClick={() => void handleDownloadPoolTemplate('bitbrowser_csv', 'csv')}
                    >
                      <Download size={12} />
                      {bi('下载比特浏览器 CSV', 'BitBrowser CSV')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={enabledActivePortLines.length === 0}
                      onClick={() =>
                        void exportPortPoolTemplate(
                          'hubstudio',
                          enabledActivePortLines.map((l) => l.id),
                        ).then((txt) =>
                          onCopyText(txt, bi('已复制 HubStudio / MoreLogin 批量代理列表', 'Copied HubStudio list')),
                        )
                      }
                    >
                      <Copy size={12} />
                      {bi('复制 HubStudio / MoreLogin 列表', 'Copy HubStudio')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={enabledActivePortLines.length === 0}
                      onClick={() => void handleDownloadPoolTemplate('mapping_table', 'tsv')}
                    >
                      <Download size={12} />
                      {bi('导出端口与出口对照表 (.tsv)', 'Port Mapping TSV')}
                    </button>
                  </div>
                </div>
              </div>
            </div>

            <div className="gh-modal-footer">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  void openExternal(`http://127.0.0.1:${config.localApiPort || 18199}/verify`)
                }
              >
                {bi('预览指纹环境启动自检页 ↗', 'Preview Verification Page ↗')}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setAntidetectOpen(false)}
              >
                {bi('完成', 'Done')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 3-Second Smart Connectivity Doctor Modal */}
      {doctorReport && (
        <div
          className="gh-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={bi('智能连不通排障报告', 'Smart Connectivity Diagnosis')}
          onClick={() => setDoctorReport(null)}
        >
          <div
            className="gh-modal"
            style={{ width: 'min(580px, 95vw)' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="gh-modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Stethoscope size={15} color="var(--gh-accent)" />
                <strong style={{ fontSize: 14 }}>
                  {bi('3 秒智能排障医生 · 逐跳链路定位', 'Hop-by-Hop Connectivity Doctor')}
                </strong>
              </div>
              <button
                type="button"
                className="star-close-btn"
                onClick={() => setDoctorReport(null)}
              >
                <X size={14} />
              </button>
            </div>

            <div className="gh-modal-body" style={{ gap: 10 }}>
              <div
                style={{
                  borderRadius: 6,
                  padding: '10px 12px',
                  fontWeight: 600,
                  fontSize: 12.5,
                  background:
                    doctorReport.rootCause === 'ok'
                      ? 'var(--gh-success-tint)'
                      : 'var(--gh-warn-bg)',
                  border: `1px solid ${
                    doctorReport.rootCause === 'ok'
                      ? 'var(--gh-success-border)'
                      : 'var(--gh-warn-border)'
                  }`,
                }}
              >
                {maskDiagFreeText(
                  isEn && doctorReport.stages && doctorReport.stages.length > 0
                    ? doctorReport.rootCause === 'ok'
                      ? 'All 4 hop-by-hop diagnostic stages passed cleanly.'
                      : doctorReport.rootCause === 'wrong_chain_mode'
                        ? 'Auto-rescue succeeded via alternate chain mode — click below to switch & fix.'
                        : 'Diagnostic pinpointed a hop bottleneck below — check the highlighted stage.'
                    : doctorReport.summary,
                  masked,
                )}
              </div>

              {doctorReport.stages && doctorReport.stages.length > 0 ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                  {doctorReport.stages.map((st) => {
                    const isOk = st.status === 'ok'
                    const isSkipped = st.status === 'skipped'
                    const isWarn = st.status === 'warning'
                    const toneColor = isOk
                      ? 'var(--gh-success-fg)'
                      : isWarn
                        ? 'var(--gh-warn-fg)'
                        : isSkipped
                          ? 'var(--gh-fg-muted)'
                          : 'var(--gh-danger-fg)'
                    const badgeCls = isOk
                      ? 'pill pill-ok'
                      : isWarn
                        ? 'pill pill-warn'
                        : isSkipped
                          ? 'pill'
                          : 'pill pill-error'
                    const badgeText = isOk
                      ? bi('正常', 'OK')
                      : isWarn
                        ? bi('注意', 'Warn')
                        : isSkipped
                          ? bi('免经此跳', 'Skipped')
                          : bi('阻断', 'Failed')
                    return (
                      <div
                        key={st.id}
                        style={{
                          border: '1px solid var(--gh-border-muted)',
                          borderRadius: 8,
                          padding: '9px 11px',
                          background: isSkipped ? 'var(--gh-subtle)' : 'var(--gh-canvas)',
                          opacity: isSkipped ? 0.76 : 1,
                          fontSize: 12,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 4,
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
                          <strong style={{ color: toneColor }}>
                            {isOk ? '✓ ' : isSkipped ? '○ ' : isWarn ? '▲ ' : '✗ '}
                            {maskDiagFreeText(isEn ? st.titleEn || st.title : st.title, masked)}
                          </strong>
                          <div className="row-actions" style={{ gap: 5 }}>
                            {st.latencyMs != null && (
                              <span className="mono muted" style={{ fontSize: 11 }}>
                                {st.latencyMs}ms
                              </span>
                            )}
                            <span className={badgeCls} style={{ fontSize: 10.5 }}>
                              {badgeText}
                            </span>
                          </div>
                        </div>
                        <div className="muted">
                          {maskDiagFreeText(isEn ? st.detailEn || st.detail : st.detail, masked)}
                        </div>
                      </div>
                    )
                  })}
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                  {doctorReport.steps.map((st, idx) => (
                    <div
                      key={idx}
                      style={{
                        border: '1px solid var(--gh-border-muted)',
                        borderRadius: 6,
                        padding: '8px 10px',
                        fontSize: 12,
                      }}
                    >
                      <div style={{ fontWeight: 600, color: st.ok ? 'var(--gh-success-fg)' : 'var(--gh-danger-fg)' }}>
                        {st.ok ? '✓ ' : '✗ '}
                        {st.title}
                      </div>
                      <div className="muted" style={{ marginTop: 2 }}>
                        {maskDiagFreeText(st.detail, masked)}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="gh-modal-footer">
              {doctorReport.suggestedChainMode && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => {
                    const target = config.lines.find((l) => l.id === doctorReport.lineId)
                    const nextMode = doctorReport.suggestedChainMode!
                    setDoctorReport(null)
                    if (target) {
                      void onUpsertLine({ ...target, chainMode: nextMode }, target)
                        .then(() => onProbeLine(target.id))
                        .catch(() => {})
                    }
                  }}
                >
                  {bi(
                    `一键切换为「${doctorReport.suggestedChainMode === 'upstreamChain' ? '常规两跳' : '直连模式'}」并立即复测`,
                    'Auto-Fix Connection Mode & Re-Test',
                  )}
                </button>
              )}
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setDoctorReport(null)}
              >
                {bi('关闭', 'Close')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Safe Delete Confirmation Modal when Line Has Attached Workspaces / PAC / App Routes */}
      {deleteTarget && (
        <div className="modal-backdrop" onClick={() => setDeleteTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0, color: 'var(--rose)' }}>
              <AlertTriangle size={16} style={{ verticalAlign: -2, marginRight: 6 }} />
              {bi(`确认删除固定专线 · ${deleteTarget.name}`, `Confirm Delete Line · ${deleteTarget.name}`)}
            </h3>
            <div className="muted">
              {deleteTarget.standby || deleteTarget.localPort <= 0
                ? bi(
                    '该热备代理当前仍被以下资产引用，删除后它们将失去绑定关系：',
                    'This standby entry is still referenced by active bindings below:',
                  )
                : bi(
                    `该专线（:${masked ? '••••' : deleteTarget.localPort}）当前仍被以下资产绑定，删除后它们将失去固定出口；如果只是更换住宅 IP，建议使用「换IP」保留原端口！`,
                    `Line :${masked ? '••••' : deleteTarget.localPort} is still referenced by active bindings below. Use "Swap" instead if you only want to replace the residential IP.`,
                  )}
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12.5 }}>
              {(lineBindings.get(deleteTarget.id)?.workspaces.length ?? 0) > 0 && (
                <div>
                  <strong>{bi('受影响工作空间：', 'Affected Workspaces: ')}</strong>
                  {lineBindings.get(deleteTarget.id)!.workspaces.join('、')}
                </div>
              )}
              {(lineBindings.get(deleteTarget.id)?.pacDomains.length ?? 0) > 0 && (
                <div>
                  <strong>{bi('受影响 PAC 域名：', 'Affected PAC Domains: ')}</strong>
                  <span className="mono">{lineBindings.get(deleteTarget.id)!.pacDomains.join(', ')}</span>
                </div>
              )}
              {(lineBindings.get(deleteTarget.id)?.apps.length ?? 0) > 0 && (
                <div>
                  <strong>{bi('受影响桌面进程路由：', 'Affected App Routes: ')}</strong>
                  {lineBindings.get(deleteTarget.id)!.apps.join('、')}
                </div>
              )}
            </div>
            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              {!deleteTarget.standby && deleteTarget.localPort > 0 && (
                <button
                  type="button"
                  className="btn btn-emerald btn-sm"
                  onClick={() => {
                    const t = deleteTarget
                    setDeleteTarget(null)
                    openSwapModal(t)
                  }}
                >
                  <ArrowLeftRight size={12} />
                  {bi('改为保端口换 IP', 'Swap Exit Instead')}
                </button>
              )}
              <button type="button" className="btn btn-sm" onClick={() => setDeleteTarget(null)}>
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-danger btn-sm"
                onClick={() => {
                  const id = deleteTarget.id
                  setDeleteTarget(null)
                  void onDeleteLine(id)
                }}
              >
                {bi('仍要删除', 'Delete Anyway')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Batch Import Modal */}
      {batchOpen && (
        <div className="modal-backdrop" onClick={() => setBatchOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>{bi('批量导入住宅代理至端口池', 'Batch Import to Port Pool')}</h3>
            <div className="muted">
              {bi('每行一条，支持 ip:port:user:pass、user:pass@ip:port、socks5://...#备注、http://...，自动分配本地端口 :18101+。', 'One proxy per line; automatically allocates :18101+ local ports.')}
            </div>
            <div className="field">
              <label>{bi('批量链路模式', 'Chain Mode')}</label>
              <select className="select" value={batchChainMode} onChange={(e) => setBatchChainMode(e.target.value as ChainMode)}>
                <option value="upstreamChain">{bi('经由本机上游代理两跳（免 VPS 推荐）', '2-Hop via Local Upstream')}</option>
                <option value="direct">{bi('直连静态住宅代理', 'Direct to Static Proxy')}</option>
              </select>
            </div>
            <textarea
              className="textarea"
              value={batchText}
              onChange={(e) => setBatchText(e.target.value)}
              placeholder={bi(
                'socks5://user:pass@203.0.113.18:12321#美国01\n198.51.100.42:12322:user:pass',
                'socks5://user:pass@203.0.113.18:12321#US01\n198.51.100.42:12322:user:pass',
              )}
            />
            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn" onClick={() => setBatchOpen(false)}>
                {bi('取消', 'Cancel')}
              </button>
              <button type="button" className="btn btn-primary" disabled={!batchText.trim()} onClick={() => void handleBatchSubmit()}>
                {bi('导入并分配本地端口', 'Import & Allocate Ports')}
              </button>
            </div>
          </div>
        </div>
      )}
      <BatchVerifyModal
        open={batchVerifyOpen}
        defaultChainMode={upstreamOk ? 'upstreamChain' : 'direct'}
        privacyMasked={masked}
        bi={bi}
        onClose={() => setBatchVerifyOpen(false)}
        onImportSelected={async (raw, cm, opts) => {
          await onBatchImport(raw, cm, opts)
        }}
      />
      {benchmarkTarget && (
        <LineBenchmarkModal
          line={benchmarkTarget}
          masked={masked}
          bi={bi}
          onClose={() => setBenchmarkTarget(null)}
          onNotify={onNotify}
        />
      )}
      {stickyRollTarget && (
        <StickyRollModal
          line={stickyRollTarget}
          masked={masked}
          bi={bi}
          onClose={() => setStickyRollTarget(null)}
          onCompleted={onRefreshState}
          onNotify={onNotify}
        />
      )}
      <VpsDeployModal
        open={vpsDeployOpen}
        initialHost={jumpHost}
        initialSocksPort={Number(jumpPort) || 20880}
        upstreamReachable={upstreamOk}
        masked={masked}
        bi={bi}
        onClose={() => setVpsDeployOpen(false)}
        onDeployed={(res) => {
          setJumpProto('socks5')
          setJumpHost(res.host)
          setJumpPort(String(res.port))
          setJumpUser(res.username)
          setJumpPass(res.password)
          onNotify(
            'ok',
            bi(
              `跳板机 (${maskIpDisplay(res.host, masked)}:${masked ? '••••' : res.port}) 标准 SOCKS5 已部署完成并自动填入三跳配置！`,
              `Jump VPS (${maskIpDisplay(res.host, masked)}:${masked ? '••••' : res.port}) SOCKS5 deployed & auto-filled!`,
            ),
          )
        }}
      />
    </div>
  )
}
