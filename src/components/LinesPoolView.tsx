import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Eye,
  EyeOff,
  FlaskConical,
  Layers,
  Lock,
  Pause,
  Pencil,
  Play,
  Plus,
  QrCode,
  RefreshCw,
  Search,
  ShieldCheck,
  Stethoscope,
  Trash2,
  Upload,
  Wifi,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import {
  checkLanFirewallStatus,
  detectAntidetectBrowsers,
  diagnoseLineConnectivity,
  exportPortPoolTemplate,
  openExternal,
  pushLinesToAntidetectBrowser,
  reassignPoolPorts,
} from '../api'
import { maskIpDisplay } from '../data/geo-places'
import type {
  AntidetectStatus,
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
} from '../types'
import { encodeQrMatrix } from '../utils/qrcode'
import { AntidetectAuditPanel } from './AntidetectAuditPanel'
import { BatchVerifyModal } from './BatchVerifyModal'
import { ChainModePicker, parseQuickProxy, recommendChainMode } from './ChainModePicker'
import { PurityScorecard } from './PurityScorecard'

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
  onCopyText,
  onNotify,
}: {
  state: DashboardState
  bi: (zh: string, en: string) => string
  busy: string | null
  masked?: boolean
  focusLineId?: string | null
  onConsumeFocusLine?: () => void
  onUpsertLine: (line: FixedLineConfig) => Promise<void>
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
  onCopyText: (text: string, label: string) => void
  onNotify: (kind: 'ok' | 'error', text: string) => void
}) {
  const { config, snapshots, probes } = state
  const [lineModalOpen, setLineModalOpen] = useState(false)
  const [editingLine, setEditingLine] = useState<FixedLineConfig | null>(null)
  const [batchOpen, setBatchOpen] = useState(false)
  const [batchVerifyOpen, setBatchVerifyOpen] = useState(false)
  const [selectedTag, setSelectedTag] = useState<string>('all')
  const [expandedLineId, setExpandedLineId] = useState<string | null>(config.lines[0]?.id ?? null)
  const [detailTab, setDetailTab] = useState<'purity' | 'health' | 'connect'>('purity')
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

  // Pool filter, multi-format export, safe delete guard, LAN Share modal & More action menus
  const [searchQuery, setSearchQuery] = useState('')
  const [deleteTarget, setDeleteTarget] = useState<FixedLineConfig | null>(null)
  const [lanTargetId, setLanTargetId] = useState<string | null>(null)
  const [showLanPass, setShowLanPass] = useState(false)
  const [lanFirewall, setLanFirewall] = useState<LanFirewallStatus | null>(null)
  const [lineMenu, setLineMenu] = useState<{ lineId: string; top: number; left: number } | null>(null)
  const [poolToolsMenu, setPoolToolsMenu] = useState<{ top: number; left: number } | null>(null)

  // Port-Pool & Antidetect Browser Hub state
  const [antidetectOpen, setAntidetectOpen] = useState(false)
  const [antidetectStatus, setAntidetectStatus] = useState<AntidetectStatus | null>(null)
  const [adsApiKey, setAdsApiKey] = useState('')
  const [poolStartPort, setPoolStartPort] = useState('18101')
  const [hubBusy, setHubBusy] = useState<string | null>(null)
  const [hubLogs, setHubLogs] = useState<string[]>([])

  // 3-Second Smart Connectivity Doctor state
  const [doctorBusyId, setDoctorBusyId] = useState<string | null>(null)
  const [doctorReport, setDoctorReport] = useState<LineDiagnosisReport | null>(null)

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
      await reassignPoolPorts(p)
      onNotify(
        'ok',
        bi(
          `端口池已按 :${p} ~ :${p + Math.max(0, activePortLines.length - 1)} 连续重排并无缝生效${
            config.lines.length > activePortLines.length
              ? `（${config.lines.length - activePortLines.length} 条热备池保持不占端口）`
              : ''
          }`,
          `Reassigned ${activePortLines.length} sequential port(s) starting from :${p}`,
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
      setExpandedLineId(focusLineId)
      setDetailTab('connect')
    }
    onConsumeFocusLine?.()
  }, [focusLineId, config.lines, onConsumeFocusLine])

  useEffect(() => {
    if (!lineMenu && !poolToolsMenu) return
    const close = () => {
      setLineMenu(null)
      setPoolToolsMenu(null)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close()
    }
    window.addEventListener('click', close)
    window.addEventListener('scroll', close, true)
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('click', close)
      window.removeEventListener('scroll', close, true)
      window.removeEventListener('keydown', onKey)
    }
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
    const rect = e.currentTarget.getBoundingClientRect()
    const menuWidth = 236
    const left = Math.max(12, Math.min(rect.right - menuWidth, window.innerWidth - menuWidth - 12))
    const top = rect.bottom + 6
    setPoolToolsMenu({ top, left })
  }

  const openLineMenu = (e: React.MouseEvent<HTMLButtonElement>, lineId: string) => {
    e.stopPropagation()
    setPoolToolsMenu(null)
    if (lineMenu?.lineId === lineId) {
      setLineMenu(null)
      return
    }
    const rect = e.currentTarget.getBoundingClientRect()
    const menuWidth = 216
    const menuEstHeight = 230
    const left = Math.max(12, Math.min(rect.right - menuWidth, window.innerWidth - menuWidth - 12))
    const top =
      rect.bottom + menuEstHeight > window.innerHeight - 12
        ? Math.max(12, rect.top - menuEstHeight - 4)
        : rect.bottom + 4
    setLineMenu({ lineId, top, left })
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
    for (const line of config.lines) {
      const p = probes[line.id]
      if (!p) continue
      if (p.ok && p.exitIp) {
        okCount += 1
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
      } else {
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

  const openAddModal = () => {
    setEditingLine(null)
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
    setNote('')
    setLineModalOpen(true)
  }

  const openEditModal = (line: FixedLineConfig) => {
    setEditingLine(line)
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
    setQuickPaste(val)
    const parsed = parseQuickProxy(val)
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
      }
    }
  }

  const handleSaveAdhocToPool = async () => {
    const parsed = parseQuickProxy(adhocInput)
    if (!parsed || !adhocReport?.ok || adhocReport.rotationDetected) return
    const res = await onCreateAndProbeLine({
      id: '',
      name:
        parsed.label ||
        [adhocReport.countryCode, adhocReport.city].filter(Boolean).join(' ') ||
        `${parsed.host}:${parsed.port}`,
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
    if (res?.line) {
      setAdhocOpen(false)
      setAdhocInput('')
      setAdhocReport(null)
      setAdhocSites(undefined)
      setExpandedLineId(res.line.id)
    }
  }

  const handleRunAdhoc = async () => {
    if (!adhocInput.trim()) return
    setAdhocBusy(true)
    setAdhocSites(undefined)
    try {
      const report = await onProbeAdhoc(adhocInput, adhocChainMode)
      setAdhocReport(report)
    } catch (err) {
      onNotify('error', String(err))
    } finally {
      setAdhocBusy(false)
    }
  }

  const handleRunAdhocSites = async (suite: string, customUrl?: string) => {
    if (!adhocInput.trim()) return
    setAdhocSiteBusy(true)
    try {
      const res = await onProbeAdhocSites({
        rawProxy: adhocInput,
        chainMode: adhocChainMode,
        suite,
        customUrls: customUrl ? [customUrl] : null,
      })
      setAdhocSites(res)
      const okCount = res.filter((r) => r.status === 'reachable').length
      onNotify(
        'ok',
        bi(
          `新购样本目标站直通拨测完成：${okCount}/${res.length} 可直通（已同步至 PNG 验收单）`,
          `Sample reachability check: ${okCount}/${res.length} reachable`,
        ),
      )
    } catch (err) {
      onNotify('error', String(err))
    } finally {
      setAdhocSiteBusy(false)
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

  const jumpValid = chainMode !== 'jumpChain' || (Boolean(jumpHost.trim()) && Number(jumpPort) > 0)

  const handleSaveLine = async () => {
    const parsedPort = Number(port)
    if (!host.trim() || !parsedPort || !jumpValid) return
    const parsedGuardRules = domainGuardRulesText
      .split(/[\r\n,，]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (domainGuardMode === 'strictWhitelist' && parsedGuardRules.length === 0) {
      onNotify(
        'error',
        bi(
          '开启「严格白名单」模式时，请至少填写 1 条允许访问的域名或 IPv4 网段',
          'Strict Whitelist mode requires at least 1 allowed domain or IPv4 CIDR rule',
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

    const parsedLocal = standby ? 0 : Number(localPort)
    const payload: FixedLineConfig = {
      id: editingLine?.id ?? '',
      name: name.trim() || `${host.trim()}:${parsedPort}`,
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
        chainMode === 'jumpChain'
          ? {
              protocol: jumpProto,
              host: jumpHost.trim(),
              port: Number(jumpPort),
              username: jumpUser.trim() || null,
              password: jumpPass.trim() || null,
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
      manualPaused: editingLine?.manualPaused ?? false,
      quotaPaused: editingLine?.quotaPaused ?? false,
      protectionMode: editingLine
        ? editingLine.protectionMode
        : autoLockOnAdd
          ? 'exactIpLock'
          : 'alertOnly',
      lockedIp: editingLine?.lockedIp ?? null,
      lockedCountryCode: editingLine?.lockedCountryCode ?? null,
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
      note: note.trim(),
    }
    try {
      if (editingLine) {
        await onUpsertLine(payload)
        setLineModalOpen(false)
      } else {
        const res = await onCreateAndProbeLine(payload)
        if (res?.line) {
          setExpandedLineId(res.line.id)
          setLineModalOpen(false)
        }
      }
    } catch {
      // Keep modal open when save fails so user can adjust fields without re-entering
    }
  }

  const handleConfirmSmoothSwap = async () => {
    if (!swapTarget || !swapRawProxy.trim()) return
    await onReplaceLineExit({
      lineId: swapTarget.id,
      rawProxy: swapRawProxy.trim(),
      providerName: swapProvider.trim() || null,
      expiresAt: swapExpires.trim() || null,
      monthlyCostUsd: swapCost.trim() ? Number(swapCost) || null : null,
    })
    setSwapTarget(null)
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
  const expandedUptime24h = expandedLine
    ? state.healthSummaries?.[expandedLine.id]?.h24?.uptimePct
    : undefined
  const lockedCount = config.lines.filter((l) => l.protectionMode === 'exactIpLock').length

  return (
    <div className="stack">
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

          <span
            className={`gh-label ${
              poolStats.duplicateGroupCount > 0 || poolStats.failCount > 0
                ? 'gh-label-warn'
                : 'gh-label-ok'
            }`}
          >
            <span
              className={`dot ${
                poolStats.duplicateGroupCount > 0 || poolStats.failCount > 0 ? 'dot-warn' : 'dot-ok'
              }`}
            />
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
          style={{ top: poolToolsMenu.top, left: poolToolsMenu.left, minWidth: 230 }}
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
                onChange={(e) => setAdhocInput(e.target.value)}
                placeholder="socks5://user:pass@203.0.113.18:12321 或 ip:port:user:pass"
              />
              <select
                className="select"
                value={adhocChainMode}
                onChange={(e) => setAdhocChainMode(e.target.value as ChainMode)}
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
                  <div className="pill pill-error">{adhocReport.error ?? bi('代理不可达', 'Unreachable')}</div>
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
                    style={{ height: 24, fontSize: 11, padding: '0 8px' }}
                    onClick={() => setSelectedTag(tag)}
                  >
                    #{tag}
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
                              : verifying || pausedManual
                                ? 'dot-warn'
                                : probe?.ok
                                  ? 'dot-ok'
                                  : probe
                                    ? 'dot-warn'
                                    : 'dot-blue'
                          }`}
                        />
                        <strong style={{ fontSize: 13.5, color: 'var(--gh-fg)' }}>{line.name}</strong>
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
                              onCopyText(
                                `http://127.0.0.1:${line.localPort}`,
                                bi(`已复制本地端口 127.0.0.1:${line.localPort}`, `Copied 127.0.0.1:${line.localPort}`),
                              )
                            }}
                          >
                            <Copy size={10} />
                            <span className="mono">:{masked ? '••••' : line.localPort}</span>
                          </button>
                        )}
                        {probe?.ok && (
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
                          <span key={t} className="gh-label" style={{ fontSize: 10.5 }}>
                            #{t}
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
                          <span className="muted" style={{ fontSize: 11.5 }}>{probe.error}</span>
                        </div>
                      ) : (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
                          <span className="mono" style={{ fontWeight: 700, fontSize: 13, color: 'var(--gh-fg)' }}>
                            {maskIpDisplay(probe.exitIp, masked)}
                          </span>
                          {isDup ? (
                            <span className="pill pill-error">{bi('出口重复', 'Duplicate')}</span>
                          ) : isSameSubnet ? (
                            <span className="pill pill-warn" title={sub24 ?? undefined}>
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
                            void onSetLock(
                              line.id,
                              nextMode,
                              line.lockedIp ?? probe?.exitIp ?? null,
                              line.lockedCountryCode ?? probe?.countryCode ?? null,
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
            <section className="gh-box" style={{ position: 'sticky', top: 0 }}>
              <div className="gh-box-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0, flexWrap: 'wrap' }}>
                  <h3 className="gh-box-title" style={{ minWidth: 0 }}>
                    <ShieldCheck size={14} color="var(--gh-accent)" />
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {expandedLine.name}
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
                style={{ padding: '0 14px', background: 'var(--gh-subtle)' }}
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailTab === 'purity'}
                  className={`gh-underline-tab ${detailTab === 'purity' ? 'active' : ''}`}
                  onClick={() => setDetailTab('purity')}
                >
                  {bi('纯净度与举证', 'Purity & Evidence')}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailTab === 'health'}
                  className={`gh-underline-tab ${detailTab === 'health' ? 'active' : ''}`}
                  onClick={() => setDetailTab('health')}
                >
                  <span>{bi('7×24 稳定性', '7×24 Uptime')}</span>
                  {expandedUptime24h != null && (
                    <span className="gh-counter">{expandedUptime24h.toFixed(1)}%</span>
                  )}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailTab === 'connect'}
                  className={`gh-underline-tab ${detailTab === 'connect' ? 'active' : ''}`}
                  onClick={() => setDetailTab('connect')}
                >
                  {bi('连接与手机共享', 'Connect & LAN')}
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
                    {expandedProbe && expandedProbe.ok ? (
                      <PurityScorecard
                        report={expandedProbe}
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
                          {bi(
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

                {detailTab === 'health' &&
                  (state.healthSummaries?.[expandedLine.id] ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      <div className="muted" style={{ fontSize: 12 }}>
                        {bi(
                          '电脑关机 / 休眠空窗已自动标为未观测，不计入故障时长。',
                          'Sleep/offline gaps are automatically excluded from outage duration.',
                        )}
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
                                [bi('24h', '24h'), state.healthSummaries[expandedLine.id].h24],
                                [bi('7 天', '7d'), state.healthSummaries[expandedLine.id].d7],
                                [bi('30 天', '30d'), state.healthSummaries[expandedLine.id].d30],
                              ] as const
                            ).map(([label, m]) => (
                              <tr key={label}>
                                <td>
                                  <strong>{label}</strong>
                                </td>
                                <td>
                                  <span
                                    className={`pill mono ${
                                      (m.uptimePct ?? 0) >= 99
                                        ? 'pill-ok'
                                        : (m.uptimePct ?? 0) >= 95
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
                  ) : (
                    <div className="empty-state">
                      {bi(
                        '暂无历史健康样本，运行体检或开启后台守护后会自动累计 24h / 7d / 30d 可用率。',
                        'No health samples recorded yet.',
                      )}
                    </div>
                  ))}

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
                              bi(`已复制本地 HTTP 通道 127.0.0.1:${expandedLine.localPort}`, 'Copied local HTTP channel'),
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
                              bi(`已复制本地 SOCKS5 通道 127.0.0.1:${expandedLine.localPort}`, 'Copied local SOCKS5 channel'),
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
                              `同 Wi-Fi 下手机/iPad 可连接 ${state.lanIp || '192.168.x.x'}:${masked ? '••••' : expandedLine.localPort}（账号 ${expandedLine.lanUsername ?? 'anchor'}）。`,
                              `Phones on Wi-Fi can connect to ${state.lanIp || '192.168.x.x'}:${masked ? '••••' : expandedLine.localPort}.`,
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
                  </div>
                  ))}
              </div>
            </section>
            )
          })()}
        </div>
      )}

      {/* Add / Edit Line Modal (Simple Paste First + 3 Plain Connection Cards + Collapsible Advanced) */}
      {lineModalOpen && (
        <div className="modal-backdrop" onClick={() => setLineModalOpen(false)}>
          <div
            className="modal"
            style={{ width: 'min(640px, 94vw)', maxHeight: '88vh', overflowY: 'auto' }}
            onClick={(e) => e.stopPropagation()}
          >
            <h3 style={{ margin: 0 }}>
              {editingLine
                ? bi(`编辑固定专线 · ${editingLine.name}`, `Edit Fixed Line · ${editingLine.name}`)
                : bi('添加固定住宅 IP（粘贴即用）', 'Add Fixed Residential IP')}
            </h3>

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
                placeholder="socks5://user:pass@203.0.113.18:12321#美国01 或 ip:port:user:pass"
              />
              {quickPaste.trim() && (
                <div style={{ marginTop: 4 }}>
                  {parseQuickProxy(quickPaste) ? (
                    <span className="pill pill-ok">
                      <CheckCircle2 size={11} />
                      {bi(
                        `已自动识别：${protocol.toUpperCase()} · ${host}:${port} · ${username ? '带账号密码' : '无账密（白名单型）'}`,
                        `Parsed: ${protocol.toUpperCase()} · ${host}:${port}`,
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
                <div style={{ fontWeight: 700, fontSize: 12.5, color: 'var(--accent)' }}>
                  {bi('固定跳板机配置（Jump VPS · 请先把跳板机公网 IP 加入住宅商家白名单）', 'Jump VPS Proxy (Add Jump IP to Residential Whitelist)')}
                </div>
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
                  ? bi('收起分项填写 / 到期提醒与成本', 'Hide separate fields & expiry')
                  : bi('看不懂整串格式？点此展开逐格填写 IP / 端口 / 账号 / 密码（及到期提醒）', 'Expand separate IP, Port, Username, Password & Expiry fields')}
              </button>
            </div>

            {showAdvancedFields && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, paddingTop: 4, borderTop: '1px solid var(--border)' }}>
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
                    <label>{bi('服务商（可选，用于到期账本）', 'Provider (optional)')}</label>
                    <input className="input" value={providerName} onChange={(e) => setProviderName(e.target.value)} placeholder="IPDeep / Cliproxy" />
                  </div>
                </div>
                <div className="field-row">
                  <div className="field">
                    <label>{bi('服务器地址 (IP 或域名)', 'Host / IP')}</label>
                    <input className="input mono" value={host} onChange={(e) => setHost(e.target.value)} placeholder="203.0.113.18" />
                  </div>
                  <div className="field">
                    <label>{bi('端口', 'Port')}</label>
                    <input className="input mono" value={port} onChange={(e) => setPort(e.target.value)} placeholder="12321" />
                  </div>
                </div>
                <div className="field-row">
                  <div className="field">
                    <label>{bi('账号（可选）', 'Username')}</label>
                    <input className="input mono" value={username} onChange={(e) => setUsername(e.target.value)} />
                  </div>
                  <div className="field">
                    <label>{bi('密码（可选）', 'Password')}</label>
                    <input className="input mono" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
                  </div>
                </div>
                <div className="field-row">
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
                        rows={3}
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

                <div className="field">
                  <label>{bi('备注（可选）', 'Note (optional)')}</label>
                  <input className="input" value={note} onChange={(e) => setNote(e.target.value)} placeholder={bi('例如：主力 Claude Code / 美区小店', 'e.g. Primary Claude / US Store')} />
                </div>
              </div>
            )}

            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn" onClick={() => setLineModalOpen(false)}>
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={!host.trim() || !Number(port) || !jumpValid}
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
                `固定本地端口 127.0.0.1:${swapTarget.localPort} 以及绑定的全部工作空间、AdsPower 环境、.anchor-ip.yaml 和 PAC 规则均保持不变。系统将先在独立临时端口实测新住宅代理，双源核验通过后才原子替换并刷新锁定基准；若新代理不可用则自动放弃、绝不影响当前专线。`,
                `Local port 127.0.0.1:${swapTarget.localPort} and all attached Workspaces, PAC rules & AdsPower profiles remain untouched. The candidate proxy is verified on an isolated port first before atomic cutover.`,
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
                placeholder="socks5://user:pass@203.0.113.99:12321 或 ip:port:user:pass"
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
          style={{ top: lineMenu.top, left: lineMenu.left }}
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
                {/* Local Standard SOCKS5 QR Code + 3-Step Wi-Fi Guide */}
                {(() => {
                  const host = state.lanIp || '192.168.1.100'
                  const user = lanTarget.lanUsername ?? 'anchor'
                  const pass = lanTarget.lanPassword ?? ''
                  const socksUri = `socks5://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${host}:${lanTarget.localPort}#${encodeURIComponent(lanTarget.name)}`
                  const qrMatrix = encodeQrMatrix(socksUri)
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
                          title={bi('标准 SOCKS5 代理二维码（纯本机离线生成）', 'Standard SOCKS5 QR (100% local offline)')}
                        >
                          <svg
                            viewBox={`0 0 ${qrMatrix.length} ${qrMatrix.length}`}
                            style={{ width: 116, height: 116, display: 'block' }}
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
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12 }}>
                        <strong style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <QrCode size={14} color="var(--gh-accent)" />
                          {bi('手机一键接入指南（同 Wi-Fi 共享固定住宅 IP）', 'Mobile Quick Connect (Same Wi-Fi)')}
                        </strong>
                        <div className="muted">
                          {bi(
                            '• 扫码导入：使用支持标准 SOCKS5 的手机代理软件直接扫描左侧二维码即可一键填好主机、端口与账密。',
                            '• Scan QR: Scan with any standard SOCKS5 proxy app on iOS/Android to auto-fill host, port & auth.',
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
                        `防火墙提示：尚未检测到端口 :${lanTarget.localPort} 的 Windows 专用网络入站放行规则，若手机连不上可复制右侧命令在管理员 PowerShell 放行。`,
                        `Windows Firewall notice: Copy PowerShell allow rule if your phone cannot reach :${lanTarget.localPort}.`,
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
                    <input className="input mono" readOnly value={state.lanIp || '192.168.x.x'} />
                  </div>
                  <div className="field">
                    <label>{bi('混合端口 (HTTP & SOCKS5)', 'Mixed Port')}</label>
                    <input className="input mono" readOnly value={String(lanTarget.localPort)} />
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
                        type={showLanPass ? 'text' : 'password'}
                        value={lanTarget.lanPassword ?? ''}
                      />
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setShowLanPass((v) => !v)}
                        title={showLanPass ? bi('隐藏密码', 'Hide') : bi('显示密码', 'Show')}
                      >
                        {showLanPass ? <EyeOff size={12} /> : <Eye size={12} />}
                      </button>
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
                      {hubLogs.join('\n')}
                    </pre>
                  )}
                </div>
              </div>

              <AntidetectAuditPanel lines={config.lines} apiKey={adsApiKey} bi={bi} />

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
                          → :{Number(poolStartPort) || 18101} ~ :
                          {(Number(poolStartPort) || 18101) + Math.max(0, activePortLines.length - 1)}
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
            style={{ width: 'min(520px, 94vw)' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="gh-modal-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Stethoscope size={15} color="var(--gh-accent)" />
                <strong style={{ fontSize: 14 }}>
                  {bi('3 秒智能排障医生 · 连不通原因定位', '3-Second Connectivity Doctor')}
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
                {doctorReport.summary}
              </div>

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
                      {st.detail}
                    </div>
                  </div>
                ))}
              </div>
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
                      void onUpsertLine({ ...target, chainMode: nextMode })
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
                    `该专线（:${deleteTarget.localPort}）当前仍被以下资产绑定，删除后它们将失去固定出口；如果只是更换住宅 IP，建议使用「换IP」保留原端口！`,
                    `Line :${deleteTarget.localPort} is still referenced by active bindings below. Use "Swap" instead if you only want to replace the residential IP.`,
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
              placeholder={`socks5://user:pass@203.0.113.18:12321#美国01\n198.51.100.42:12322:user:pass`}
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
    </div>
  )
}
