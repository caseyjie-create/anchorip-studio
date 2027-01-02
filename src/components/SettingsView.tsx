import {
  AlertCircle,
  BellRing,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  ExternalLink,
  FileText,
  KeyRound,
  Puzzle,
  Radio,
  RotateCcw,
  Save,
  Send,
  Shield,
  SlidersHorizontal,
  Smartphone,
  Terminal,
  Upload,
  Zap,
} from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type {
  AlertChannelKind,
  AlertSettings,
  DashboardState,
  LatestReleaseInfo,
  ProxyEndpoint,
  ProxyProtocol,
  StudioConfig,
  UpstreamSettings,
} from '../types'
import {
  CHROME_STORE_URL,
  EDGE_STORE_URL,
  FIREFOX_STORE_URL,
  installIdeMcpConfig,
  openExternal,
  saveMcpControlSettings,
} from '../api'
import { maskIpDisplay } from '../data/geo-places'
import { buildShellProxySnippet, isMacDesktop } from '../utils/platform'
import { RemotePanelCard } from './RemotePanelCard'
import { SyncDirCard, type SyncUpdateReason } from './SyncDirCard'
import { ExtensionStoreInstallBar, type ExtensionStoreBrowser } from './ExtensionStoreInstallBar'

type SettingsSectionId =
  | 'upstream'
  | 'browserExt'
  | 'alerts'
  | 'daemon'
  | 'remote'
  | 'ai'
  | 'backup'
  | 'security'

function parseHour(s: string, fb: number): number {
  const t = s.trim()
  if (!t) return fb
  const n = Number(t)
  return Number.isFinite(n) ? Math.max(0, Math.min(23, Math.trunc(n))) : fb
}

function buildSettingsSignature(cfg: StudioConfig, nonce: number): string {
  return JSON.stringify({
    restoreNonce: nonce,
    u: cfg.upstream,
    a: cfg.alerts,
    g: cfg.guardEnabled,
    gi: cfg.guardIntervalSecs,
    si: cfg.sentinelIntervalSecs ?? 30,
    mt: cfg.minimizeToTray,
    ll: cfg.launchAtLogin,
    sm: cfg.startMinimized,
    rw: cfg.reprobeOnWake,
    bh: cfg.bypassHeavyDomains,
    dg: cfg.domainGuardEnabled ?? false,
    rs: cfg.ruleSuggestionsEnabled ?? true,
    pc: cfg.proxycheckApiKey,
    iq: cfg.ipqsApiKey,
  })
}

function SwitchRow({
  title,
  desc,
  checked,
  onChange,
}: {
  title: string
  desc?: string
  checked: boolean
  onChange: (next: boolean) => void
}) {
  return (
    <div className="s-row">
      <div className="s-row-info">
        <strong>{title}</strong>
        {desc && <span>{desc}</span>}
      </div>
      <label className="ui-switch">
        <input
          type="checkbox"
          checked={checked}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span className="ui-switch-track" />
      </label>
    </div>
  )
}

export function SettingsView({
  state,
  masked = false,
  bi,
  busy,
  appVersion = '1.3.5',
  latestRelease,
  hasUpdate = false,
  focusSection = null,
  onConsumeFocusSection,
  onStartBrowserPairing,
  onInstallFromStore,
  onCheckUpdate,
  onOpenUpdateModal,
  onSaveSettings,
  onTestWebhook,
  onExportBackup,
  onImportBackup,
  onConfigSynced,
  onCopyDiagnostic,
  onCopyText,
  onNotify,
}: {
  state: DashboardState
  masked?: boolean
  bi: (zh: string, en: string) => string
  busy: string | null
  appVersion?: string
  latestRelease?: LatestReleaseInfo | null
  hasUpdate?: boolean
  focusSection?: string | null
  onConsumeFocusSection?: () => void
  onStartBrowserPairing?: () => void
  onInstallFromStore?: (kind: ExtensionStoreBrowser, viaFixedLine?: boolean) => void
  onCheckUpdate?: () => void
  onOpenUpdateModal?: () => void
  onSaveSettings: (patch: {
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
    proxycheckApiKey?: string | null
    ipqsApiKey?: string | null
    upstream?: UpstreamSettings
    alerts?: AlertSettings
  }) => Promise<void>
  onTestWebhook: (alertsCfg: AlertSettings) => void
  onExportBackup: (passphrase: string) => Promise<void>
  onImportBackup: (bundleJson: string, passphrase: string) => Promise<void>
  onConfigSynced?: (cfg?: StudioConfig, reason?: SyncUpdateReason) => void
  onCopyDiagnostic: () => void
  onCopyText: (text: string, label: string) => void
  onNotify?: (kind: 'ok' | 'error', text: string) => void
}) {
  const { config, upstreamHealth } = state
  const [activeSection, setActiveSection] = useState<SettingsSectionId>('upstream')

  const [autoDetect, setAutoDetect] = useState(config.upstream.autoDetect)
  const [pProto, setPProto] = useState<ProxyProtocol>(config.upstream.primary?.protocol ?? 'http')
  const [pHost, setPHost] = useState(config.upstream.primary?.host ?? '')
  const [pPort, setPPort] = useState(
    config.upstream.primary?.port ? String(config.upstream.primary.port) : '',
  )
  const [bProto, setBProto] = useState<ProxyProtocol>(config.upstream.backup?.protocol ?? 'http')
  const [bHost, setBHost] = useState(config.upstream.backup?.host ?? '')
  const [bPort, setBPort] = useState(
    config.upstream.backup?.port ? String(config.upstream.backup.port) : '',
  )
  const [alertRegion, setAlertRegion] = useState(config.upstream.alertOnRegionChange)
  const [guardEnabled, setGuardEnabled] = useState(config.guardEnabled)
  const [guardMinutes, setGuardMinutes] = useState(String(Math.round(config.guardIntervalSecs / 60)))
  const [sentinelSecs, setSentinelSecs] = useState(String(config.sentinelIntervalSecs ?? 30))
  const [minimizeToTray, setMinimizeToTray] = useState(config.minimizeToTray ?? true)
  const [launchAtLogin, setLaunchAtLogin] = useState(config.launchAtLogin ?? false)
  const [startMinimized, setStartMinimized] = useState(config.startMinimized ?? false)
  const [reprobeOnWake, setReprobeOnWake] = useState(config.reprobeOnWake ?? true)
  const [bypassHeavyDomains, setBypassHeavyDomains] = useState(config.bypassHeavyDomains ?? true)
  const [domainGuardEnabled, setDomainGuardEnabled] = useState(config.domainGuardEnabled ?? false)
  const [ruleSuggestionsEnabled, setRuleSuggestionsEnabled] = useState(
    config.ruleSuggestionsEnabled ?? true,
  )
  const [proxycheckKey, setProxycheckKey] = useState(config.proxycheckApiKey ?? '')
  const [ipqsKey, setIpqsKey] = useState(config.ipqsApiKey ?? '')

  // Remote Webhook Alerts state
  const [alertsEnabled, setAlertsEnabled] = useState(config.alerts.enabled)
  const [alertChannel, setAlertChannel] = useState<AlertChannelKind>(config.alerts.channel)
  const [webhookUrl, setWebhookUrl] = useState(config.alerts.webhookUrl)
  const [telegramChatId, setTelegramChatId] = useState(config.alerts.telegramChatId ?? '')
  const [useUpstreamFallback, setUseUpstreamFallback] = useState(
    config.alerts.useUpstreamFallback ?? true,
  )
  const [onLockPause, setOnLockPause] = useState(config.alerts.onLockPause)
  const [onUpstreamDown, setOnUpstreamDown] = useState(config.alerts.onUpstreamDown)
  const [onUpstreamDrift, setOnUpstreamDrift] = useState(config.alerts.onUpstreamDrift)
  const [onExpirySoon, setOnExpirySoon] = useState(config.alerts.onExpirySoon ?? true)
  const [quietHoursEnabled, setQuietHoursEnabled] = useState(
    config.alerts.quietHoursEnabled ?? false,
  )
  const [quietStartHour, setQuietStartHour] = useState(String(config.alerts.quietStartHour ?? 23))
  const [quietEndHour, setQuietEndHour] = useState(String(config.alerts.quietEndHour ?? 8))
  const [quietAllowLockPause, setQuietAllowLockPause] = useState(
    config.alerts.quietAllowLockPause ?? true,
  )
  const [dailyDigestEnabled, setDailyDigestEnabled] = useState(
    config.alerts.dailyDigestEnabled ?? false,
  )
  const [dailyDigestHour, setDailyDigestHour] = useState(
    String(config.alerts.dailyDigestHour ?? 9),
  )

  // Encrypted Backup & Collapsible Developer Tools state
  const [backupPass, setBackupPass] = useState('')
  const [importJson, setImportJson] = useState('')
  const [importOpen, setImportOpen] = useState(false)
  const [devToolsOpen, setDevToolsOpen] = useState(false)
  const [mcpInstallMsg, setMcpInstallMsg] = useState<string | null>(null)
  const [mcpInstallErr, setMcpInstallErr] = useState<string | null>(null)
  const [mcpAllowOrch, setMcpAllowOrch] = useState(
    Boolean(config.mcpControl?.allowBrowserOrchestration),
  )
  const [mcpAllowedWsIds, setMcpAllowedWsIds] = useState<string[]>(
    config.mcpControl?.allowedWorkspaceIds ?? [],
  )
  const [mcpBudgetMb, setMcpBudgetMb] = useState(
    String(config.mcpControl?.defaultBudgetMb ?? 200),
  )
  const [mcpTtlMins, setMcpTtlMins] = useState(
    String(config.mcpControl?.defaultTtlMins ?? 60),
  )
  const [mcpSaving, setMcpSaving] = useState(false)
  const mcpBusy = mcpSaving || busy === 'settings'
  const [restoreNonce, setRestoreNonce] = useState(0)

  const applyConfigToDraft = useCallback((cfg: typeof config) => {
    setAutoDetect(cfg.upstream.autoDetect)
    setPProto(cfg.upstream.primary?.protocol ?? 'http')
    setPHost(cfg.upstream.primary?.host ?? '')
    setPPort(cfg.upstream.primary?.port ? String(cfg.upstream.primary.port) : '')
    setBProto(cfg.upstream.backup?.protocol ?? 'http')
    setBHost(cfg.upstream.backup?.host ?? '')
    setBPort(cfg.upstream.backup?.port ? String(cfg.upstream.backup.port) : '')
    setAlertRegion(cfg.upstream.alertOnRegionChange)
    setGuardEnabled(cfg.guardEnabled)
    setGuardMinutes(String(Math.round(cfg.guardIntervalSecs / 60)))
    setSentinelSecs(String(cfg.sentinelIntervalSecs ?? 30))
    setMinimizeToTray(cfg.minimizeToTray ?? true)
    setLaunchAtLogin(cfg.launchAtLogin ?? false)
    setStartMinimized(cfg.startMinimized ?? false)
    setReprobeOnWake(cfg.reprobeOnWake ?? true)
    setBypassHeavyDomains(cfg.bypassHeavyDomains ?? true)
    setDomainGuardEnabled(cfg.domainGuardEnabled ?? false)
    setRuleSuggestionsEnabled(cfg.ruleSuggestionsEnabled ?? true)
    setProxycheckKey(cfg.proxycheckApiKey ?? '')
    setIpqsKey(cfg.ipqsApiKey ?? '')
    setAlertsEnabled(cfg.alerts.enabled)
    setAlertChannel(cfg.alerts.channel)
    setWebhookUrl(cfg.alerts.webhookUrl)
    setTelegramChatId(cfg.alerts.telegramChatId ?? '')
    setUseUpstreamFallback(cfg.alerts.useUpstreamFallback ?? true)
    setOnLockPause(cfg.alerts.onLockPause)
    setOnUpstreamDown(cfg.alerts.onUpstreamDown)
    setOnUpstreamDrift(cfg.alerts.onUpstreamDrift)
    setOnExpirySoon(cfg.alerts.onExpirySoon ?? true)
    setQuietHoursEnabled(cfg.alerts.quietHoursEnabled ?? false)
    setQuietStartHour(String(cfg.alerts.quietStartHour ?? 23))
    setQuietEndHour(String(cfg.alerts.quietEndHour ?? 8))
    setQuietAllowLockPause(cfg.alerts.quietAllowLockPause ?? true)
    setDailyDigestEnabled(cfg.alerts.dailyDigestEnabled ?? false)
    setDailyDigestHour(String(cfg.alerts.dailyDigestHour ?? 9))
  }, [])

  const applyMcpDraft = useCallback((mcp: StudioConfig['mcpControl']) => {
    setMcpAllowOrch(Boolean(mcp?.allowBrowserOrchestration))
    setMcpAllowedWsIds(mcp?.allowedWorkspaceIds ?? [])
    setMcpBudgetMb(String(mcp?.defaultBudgetMb ?? 200))
    setMcpTtlMins(String(mcp?.defaultTtlMins ?? 60))
  }, [])

  const mcpControlSig = JSON.stringify([restoreNonce, config.mcpControl])
  const lastMcpSigRef = useRef(mcpControlSig)
  useEffect(() => {
    if (lastMcpSigRef.current === mcpControlSig) return
    lastMcpSigRef.current = mcpControlSig
    applyMcpDraft(config.mcpControl)
  }, [mcpControlSig, config.mcpControl, applyMcpDraft])

  const settingsSignature = useMemo(
    () => buildSettingsSignature(config, restoreNonce),
    [config, restoreNonce],
  )
  const lastSyncedSigRef = useRef(settingsSignature)
  useEffect(() => {
    if (lastSyncedSigRef.current !== settingsSignature) {
      lastSyncedSigRef.current = settingsSignature
      applyConfigToDraft(config)
    }
  }, [settingsSignature, config, applyConfigToDraft])

  const jumpToSection = useCallback((id: SettingsSectionId) => {
    setActiveSection(id)
    if (id === 'ai') setDevToolsOpen(true)
    const el = document.getElementById(`settings-${id}`)
    el?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }, [])

  useEffect(() => {
    if (!focusSection) return
    const allowed: SettingsSectionId[] = [
      'upstream',
      'browserExt',
      'alerts',
      'daemon',
      'remote',
      'ai',
      'backup',
      'security',
    ]
    const target = allowed.includes(focusSection as SettingsSectionId)
      ? (focusSection as SettingsSectionId)
      : null
    if (target) {
      window.setTimeout(() => jumpToSection(target), 40)
    }
    onConsumeFocusSection?.()
  }, [focusSection, jumpToSection, onConsumeFocusSection])

  const currentAlertsPayload = (): AlertSettings => ({
    enabled: alertsEnabled,
    channel: alertChannel,
    webhookUrl: webhookUrl.trim(),
    telegramChatId: telegramChatId.trim(),
    useUpstreamFallback,
    onLockPause,
    onUpstreamDown,
    onUpstreamDrift,
    onExpirySoon,
    quietHoursEnabled,
    quietStartHour: parseHour(quietStartHour, 23),
    quietEndHour: parseHour(quietEndHour, 8),
    quietAllowLockPause,
    dailyDigestEnabled,
    dailyDigestHour: parseHour(dailyDigestHour, 9),
  })

  const isMcpDirty = useMemo(() => {
    const savedOrch = Boolean(config.mcpControl?.allowBrowserOrchestration)
    const savedIds = [...(config.mcpControl?.allowedWorkspaceIds ?? [])].sort().join(',')
    const curIds = [...mcpAllowedWsIds].sort().join(',')
    const savedBudget = String(config.mcpControl?.defaultBudgetMb ?? 200)
    const savedTtl = String(config.mcpControl?.defaultTtlMins ?? 60)
    return (
      mcpAllowOrch !== savedOrch ||
      curIds !== savedIds ||
      mcpBudgetMb.trim() !== savedBudget ||
      mcpTtlMins.trim() !== savedTtl
    )
  }, [config.mcpControl, mcpAllowOrch, mcpAllowedWsIds, mcpBudgetMb, mcpTtlMins])

  const isDirty = useMemo(() => {
    const savedPrimaryHost = config.upstream.primary?.host ?? ''
    const savedPrimaryPort = config.upstream.primary?.port
      ? String(config.upstream.primary.port)
      : ''
    const savedPrimaryProto = config.upstream.primary?.protocol ?? 'http'
    const savedBackupHost = config.upstream.backup?.host ?? ''
    const savedBackupPort = config.upstream.backup?.port ? String(config.upstream.backup.port) : ''
    const savedBackupProto = config.upstream.backup?.protocol ?? 'http'

    return (
      isMcpDirty ||
      autoDetect !== config.upstream.autoDetect ||
      (Boolean(pHost.trim() || savedPrimaryHost) && pProto !== savedPrimaryProto) ||
      pHost.trim() !== savedPrimaryHost ||
      pPort.trim() !== savedPrimaryPort ||
      (Boolean(bHost.trim() || savedBackupHost) && bProto !== savedBackupProto) ||
      bHost.trim() !== savedBackupHost ||
      bPort.trim() !== savedBackupPort ||
      alertRegion !== config.upstream.alertOnRegionChange ||
      guardEnabled !== config.guardEnabled ||
      guardMinutes !== String(Math.round(config.guardIntervalSecs / 60)) ||
      sentinelSecs !== String(config.sentinelIntervalSecs ?? 30) ||
      minimizeToTray !== (config.minimizeToTray ?? true) ||
      launchAtLogin !== (config.launchAtLogin ?? false) ||
      startMinimized !== (config.startMinimized ?? false) ||
      reprobeOnWake !== (config.reprobeOnWake ?? true) ||
      bypassHeavyDomains !== (config.bypassHeavyDomains ?? true) ||
      domainGuardEnabled !== (config.domainGuardEnabled ?? false) ||
      ruleSuggestionsEnabled !== (config.ruleSuggestionsEnabled ?? true) ||
      proxycheckKey.trim() !== (config.proxycheckApiKey ?? '').trim() ||
      ipqsKey.trim() !== (config.ipqsApiKey ?? '').trim() ||
      alertsEnabled !== config.alerts.enabled ||
      alertChannel !== config.alerts.channel ||
      webhookUrl.trim() !== (config.alerts.webhookUrl ?? '').trim() ||
      telegramChatId.trim() !== (config.alerts.telegramChatId ?? '').trim() ||
      useUpstreamFallback !== (config.alerts.useUpstreamFallback ?? true) ||
      onLockPause !== config.alerts.onLockPause ||
      onUpstreamDown !== config.alerts.onUpstreamDown ||
      onUpstreamDrift !== config.alerts.onUpstreamDrift ||
      onExpirySoon !== (config.alerts.onExpirySoon ?? true) ||
      quietHoursEnabled !== (config.alerts.quietHoursEnabled ?? false) ||
      quietStartHour !== String(config.alerts.quietStartHour ?? 23) ||
      quietEndHour !== String(config.alerts.quietEndHour ?? 8) ||
      quietAllowLockPause !== (config.alerts.quietAllowLockPause ?? true) ||
      dailyDigestEnabled !== (config.alerts.dailyDigestEnabled ?? false) ||
      dailyDigestHour !== String(config.alerts.dailyDigestHour ?? 9)
    )
  }, [
    config,
    autoDetect,
    pProto,
    pHost,
    pPort,
    bProto,
    bHost,
    bPort,
    alertRegion,
    guardEnabled,
    guardMinutes,
    sentinelSecs,
    minimizeToTray,
    launchAtLogin,
    startMinimized,
    reprobeOnWake,
    bypassHeavyDomains,
    domainGuardEnabled,
    ruleSuggestionsEnabled,
    proxycheckKey,
    ipqsKey,
    alertsEnabled,
    alertChannel,
    webhookUrl,
    telegramChatId,
    useUpstreamFallback,
    onLockPause,
    onUpstreamDown,
    onUpstreamDrift,
    onExpirySoon,
    quietHoursEnabled,
    quietStartHour,
    quietEndHour,
    quietAllowLockPause,
    dailyDigestEnabled,
    dailyDigestHour,
    isMcpDirty,
  ])

  const handleResetDraft = () => {
    applyConfigToDraft(config)
    applyMcpDraft(config.mcpControl)
  }

  const saveMcpDraft = async () => {
    setMcpSaving(true)
    try {
      const nextCfg = await saveMcpControlSettings({
        allowBrowserOrchestration: mcpAllowOrch,
        allowedWorkspaceIds: mcpAllowedWsIds,
        defaultBudgetMb: Math.max(10, Math.round(Number(mcpBudgetMb) || 200)),
        defaultTtlMins: Math.max(5, Math.round(Number(mcpTtlMins) || 60)),
        requirePreflightPass: config.mcpControl?.requirePreflightPass ?? true,
      })
      onConfigSynced?.(nextCfg)
      return nextCfg
    } finally {
      setMcpSaving(false)
    }
  }

  const handleSaveAll = async () => {
    const resolveEndpointDraft = (
      proto: ProxyProtocol,
      rawHost: string,
      rawPort: string,
      existing: ProxyEndpoint | null | undefined,
      slotLabel: string,
    ): ProxyEndpoint | null => {
      let h = rawHost.trim()
      let pStr = rawPort.trim()
      if (!h && !pStr) return null

      // Auto-unwrap pasted `http://127.0.0.1:7897` or `127.0.0.1:7897` in the host input
      let effectiveProto = proto
      if (/^socks5h?:\/\//i.test(h)) {
        effectiveProto = 'socks5'
        h = h.replace(/^socks5h?:\/\//i, '').trim()
      } else if (/^https?:\/\//i.test(h)) {
        effectiveProto = 'http'
        h = h.replace(/^https?:\/\//i, '').trim()
      }
      h = h.split('/')[0]?.trim() ?? ''
      if (h.startsWith('[')) {
        const closeIdx = h.indexOf(']')
        if (closeIdx > 0) {
          const after = h.slice(closeIdx + 1)
          h = h.slice(1, closeIdx)
          if (after.startsWith(':') && after.slice(1).trim()) {
            pStr = after.slice(1).trim()
          }
        }
      } else if ((h.match(/:/g) ?? []).length === 1) {
        const [splitH, splitP] = h.split(':')
        h = (splitH ?? '').trim()
        if (splitP && splitP.trim()) pStr = splitP.trim()
      }

      // Default host to 127.0.0.1 when the user only typed a port number
      if (!h && pStr) {
        h = '127.0.0.1'
      }
      if (h && !pStr) {
        throw new Error(
          bi(
            `${slotLabel}已填写地址 ${h}，请补充端口号（1-65535），或清空地址以关闭手动指定`,
            `${slotLabel} host "${h}" requires a port number (1-65535)`,
          ),
        )
      }
      if (!/^\d+$/.test(pStr)) {
        throw new Error(
          bi(`${slotLabel}端口号须为 1-65535 的整数`, `${slotLabel} port must be an integer 1-65535`),
        )
      }
      const portNum = Number(pStr)
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        throw new Error(
          bi(`${slotLabel}端口号超出范围（1-65535）`, `${slotLabel} port must be between 1 and 65535`),
        )
      }
      const isLoopback =
        h === '127.0.0.1' || h.toLowerCase() === 'localhost' || h === '::1' || h === '[::1]'
      const studioReserved =
        (portNum >= 18100 && portNum <= 18999) ||
        portNum === (config.localApiPort || 18199) ||
        config.lines.some((l) => l.localPort === portNum)
      if (isLoopback && studioReserved) {
        throw new Error(
          bi(
            `${slotLabel}不可指向 AnchorIP Studio 自身监听端口 (:${portNum})，请填写你原有的本地代理端口（如 7897 / 10808）`,
            `${slotLabel} cannot point to AnchorIP Studio's own port (:${portNum})`,
          ),
        )
      }

      // Hidden credentials belong only to the endpoint they were configured for.
      const sameEndpoint = existing && existing.protocol === effectiveProto &&
        existing.port === portNum && existing.host.toLowerCase() === h.toLowerCase()
      return {
        protocol: effectiveProto,
        host: h,
        port: portNum,
        username: sameEndpoint ? existing.username ?? null : null,
        password: sameEndpoint ? existing.password ?? null : null,
      }
    }

    const nextPrimary = resolveEndpointDraft(
      pProto,
      pHost,
      pPort,
      config.upstream.primary,
      bi('主上网通道', 'Primary Local Proxy'),
    )
    const nextBackup = resolveEndpointDraft(
      bProto,
      bHost,
      bPort,
      config.upstream.backup,
      bi('备用上网通道', 'Backup Local Proxy'),
    )
    if (nextPrimary) {
      setPProto(nextPrimary.protocol)
      setPHost(nextPrimary.host)
      setPPort(String(nextPrimary.port))
    }
    if (nextBackup) {
      setBProto(nextBackup.protocol)
      setBHost(nextBackup.host)
      setBPort(String(nextBackup.port))
    }

    await onSaveSettings({
      guardEnabled,
      guardIntervalSecs: Math.max(1, Number(guardMinutes) || 5) * 60,
      sentinelIntervalSecs: Number(sentinelSecs) || 0,
      minimizeToTray,
      launchAtLogin,
      startMinimized,
      reprobeOnWake,
      bypassHeavyDomains,
      domainGuardEnabled,
      ruleSuggestionsEnabled,
      proxycheckApiKey: proxycheckKey.trim(),
      ipqsApiKey: ipqsKey.trim(),
      upstream: {
        autoDetect,
        primary: nextPrimary,
        backup: nextBackup,
        alertOnRegionChange: alertRegion,
        expectedCountryCode: config.upstream.expectedCountryCode ?? null,
      },
      alerts: currentAlertsPayload(),
    })

    if (isMcpDirty) await saveMcpDraft()
  }

  const mcpServerScript = state.runtimePaths?.mcpServerPath
  const cliScript = state.runtimePaths?.cliBinPath
  const firstActiveLine =
    config.lines.find((l) => l.enabled && !l.standby && l.localPort > 0) ??
    config.lines.find((l) => !l.standby && l.localPort > 0)
  const apiPort = config.localApiPort || 18199

  const mcpConfigJson = JSON.stringify(
    {
      mcpServers: {
        'anchorip-studio': mcpServerScript
          ? {
              command: 'node',
              args: [mcpServerScript],
              env: {
                ANCHORIP_STUDIO_PORT: String(apiPort),
                ANCHORIP_STUDIO_TOKEN: config.apiToken,
              },
            }
          : {
              command: 'npx',
              args: ['-y', 'anchorip-studio-mcp'],
              env: {
                ANCHORIP_STUDIO_PORT: String(apiPort),
                ANCHORIP_STUDIO_TOKEN: config.apiToken,
              },
            },
      },
    },
    null,
    2,
  )

  const cliPairCommand = cliScript
    ? `node "${cliScript}" pair ${apiPort}:${config.apiToken}`
    : `anchor pair ${apiPort}:${config.apiToken}`

  const shellEnvSnippet = firstActiveLine
    ? buildShellProxySnippet(
        firstActiveLine.localPort,
        isMacDesktop() ? 'posix' : 'powershell',
        firstActiveLine.name,
      )
    : bi(
        '# 请先在「固定 IP 池」添加或启用一条非热备固定专线',
        '# Please add or enable an active (non-standby) Fixed IP line first',
      )

  const gitProxySnippet = firstActiveLine
    ? `git config --local http.proxy http://127.0.0.1:${firstActiveLine.localPort}`
    : `git config --local http.proxy http://127.0.0.1:18101`

  const secretModeLabel =
    state.runtimePaths?.secretStorageMode === 'windows-dpapi'
      ? bi('系统级本机加密保存（Windows DPAPI）', 'Windows DPAPI At-Rest Encryption')
      : bi('本机密钥加密保存（AES-256-GCM）', 'Local AES-256-GCM At-Rest Encryption')

  const navItems: { id: SettingsSectionId; label: string; icon: React.ReactNode }[] = [
    { id: 'upstream', label: bi('本机上网通道', 'Local Gateway'), icon: <Radio size={14} /> },
    { id: 'browserExt', label: bi('浏览器扩展配对', 'Browser Extension'), icon: <Puzzle size={14} /> },
    { id: 'alerts', label: bi('远程异常推送', 'Remote Alerts'), icon: <BellRing size={14} /> },
    {
      id: 'daemon',
      label: bi('常驻守护与外观', 'Daemon & Theme'),
      icon: <SlidersHorizontal size={14} />,
    },
    { id: 'remote', label: bi('遥控与安全急停', 'Remote & Panic'), icon: <Smartphone size={14} /> },
    { id: 'ai', label: bi('AI 与开发者接入', 'AI Agent & Dev'), icon: <Bot size={14} /> },
    { id: 'backup', label: bi('加密备份与同步', 'Backup & Sync'), icon: <KeyRound size={14} /> },
    { id: 'security', label: bi('风控与纯净承诺', 'Intel & Security'), icon: <Shield size={14} /> },
  ]

  return (
    <div className="stack">
      <div className="settings-grid">
        {/* Left Sticky GitHub Settings Anchor Nav */}
        <nav className="settings-nav" aria-label={bi('设置分组', 'Settings sections')}>
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`settings-nav-btn ${activeSection === item.id ? 'active' : ''}`}
              onClick={() => jumpToSection(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        {/* Right Crisp GitHub Primer Setting Boxes */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14, minWidth: 0 }}>
          {/* 1. Upstream Local Proxy */}
          <section id="settings-upstream" className="gh-box">
            <div className="gh-box-header">
              <h3 className="gh-box-title">
                <Radio size={14} color="var(--gh-accent)" />
                {bi('本机上网通道（常规两跳模式的第一跳）', 'Local Network Gateway (1st Hop for 2-Hop Mode)')}
              </h3>
              <span className="gh-label">{bi('严格只读嗅探', 'Read-Only Detect')}</span>
            </div>

            <SwitchRow
              title={bi('自动读取本机当前代理端口', 'Auto-detect OS local proxy port')}
              desc={
                upstreamHealth?.detectedOsProxy.endpoint
                  ? bi(
                      `严格只读，永不改写系统代理 · ${
                        upstreamHealth.detectedOsProxy.source === 'loopback-port-readonly'
                          ? 'TUN / 回环端口自动识别到'
                          : '系统代理嗅探到'
                      } ${upstreamHealth.detectedOsProxy.endpoint.protocol}://${maskIpDisplay(upstreamHealth.detectedOsProxy.endpoint.host, masked)}:${masked ? '••••' : upstreamHealth.detectedOsProxy.endpoint.port}`,
                      `Strictly read-only · Detected ${upstreamHealth.detectedOsProxy.endpoint.protocol}://${maskIpDisplay(upstreamHealth.detectedOsProxy.endpoint.host, masked)}:${masked ? '••••' : upstreamHealth.detectedOsProxy.endpoint.port}`,
                    )
                  : upstreamHealth?.directOnline
                    ? bi(
                        '当前系统未开系统代理，但本机网络已直接连通（TUN / 软路由 / 海外直连）。直连专线可直接使用，常规两跳可在此手动指定本地代理端口',
                        'OS system proxy is OFF, but direct/TUN internet is online. Direct lines work immediately; specify a local port below for 2-Hop lines.',
                      )
                    : bi('只读读取系统代理与常见本地回环端口，绝不改写系统代理、DNS 或路由表', 'Read-only OS & loopback proxy sniffing; never modifies system proxy, DNS or routes')
              }
              checked={autoDetect}
              onChange={setAutoDetect}
            />

            <div className="gh-box-body" style={{ borderBottom: '1px solid var(--gh-border-muted)' }}>
              <div className="field-row settings-gateway-fields">
                <div className="field">
                  <label>{bi('主上网通道（兜底或手动指定）', 'Primary Local Proxy')}</label>
                  <div className="settings-endpoint">
                    <select
                      className="select"
                      value={pProto}
                      onChange={(e) => setPProto(e.target.value as ProxyProtocol)}
                    >
                      <option value="http">HTTP</option>
                      <option value="socks5">SOCKS5</option>
                    </select>
                    <input
                      className="input mono"
                      type={masked ? 'password' : 'text'}
                      value={pHost}
                      onChange={(e) => setPHost(e.target.value)}
                      placeholder="127.0.0.1"
                    />
                    <input
                      className="input mono"
                      type={masked ? 'password' : 'text'}
                      value={pPort}
                      onChange={(e) => setPPort(e.target.value)}
                      placeholder="7897"
                    />
                  </div>
                </div>

                <div className="field">
                  <label>{bi('备用上网通道（主通道断开自动无缝接管）', 'Backup Local Proxy (Auto-Failover)')}</label>
                  <div className="settings-endpoint">
                    <select
                      className="select"
                      value={bProto}
                      onChange={(e) => setBProto(e.target.value as ProxyProtocol)}
                    >
                      <option value="http">HTTP</option>
                      <option value="socks5">SOCKS5</option>
                    </select>
                    <input
                      className="input mono"
                      type={masked ? 'password' : 'text'}
                      value={bHost}
                      onChange={(e) => setBHost(e.target.value)}
                      placeholder="127.0.0.1"
                    />
                    <input
                      className="input mono"
                      type={masked ? 'password' : 'text'}
                      value={bPort}
                      onChange={(e) => setBPort(e.target.value)}
                      placeholder="10808"
                    />
                  </div>
                </div>
              </div>
            </div>

            <SwitchRow
              title={bi('本机通道地区切换时提醒', 'Alert when local proxy region changes')}
              desc={bi('提醒你第一跳线路发生切换，最终静态住宅出口仍保持锁定不变', 'Notifies on 1st-hop region change while final static exit stays locked')}
              checked={alertRegion}
              onChange={setAlertRegion}
            />
          </section>

          {/* 1.5. Browser Extension Pairing & Local API */}
          <section id="settings-browserExt" className="gh-box">
            <div className="gh-box-header" style={{ flexWrap: 'wrap', gap: 8 }}>
              <h3 className="gh-box-title">
                <Puzzle size={14} color="var(--gh-accent)" />
                {bi('浏览器扩展配对与本地 API', 'Browser Extension Pairing & Local API')}
              </h3>
              <span className={`pill ${state.extensionStatus?.online ? 'pill-ok' : 'pill-warn'}`}>
                {state.extensionStatus?.online
                  ? bi('扩展已在线', 'Extension Online')
                  : bi('暂未检测到扩展连接', 'Not Connected')}
              </span>
            </div>
            <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
              <div className="muted" style={{ fontSize: 12, lineHeight: 1.55 }}>
                {bi(
                  '日常 Chrome / Edge / Firefox 浏览器只需安装官方扩展并点一次「一键免码配对」，即可自动同步「日常浏览器分流」中勾选的网站规则。本机 API 严格仅监听 127.0.0.1 回环地址。',
                  'Install the official Chrome / Edge / Firefox extension and click 1-Click Pair to sync all Website & IP routing rules automatically. Local API listens on 127.0.0.1 only.',
                )}
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                {onStartBrowserPairing && state.extensionStatus?.online && (
                  <button
                    type="button"
                    className="btn btn-emerald btn-sm"
                    disabled={busy !== null}
                    onClick={onStartBrowserPairing}
                  >
                    <Zap size={12} />
                    {bi('重新配对浏览器', 'Re-pair Browser')}
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    onCopyText(
                      `${apiPort}:${config.apiToken}`,
                      bi('已复制浏览器扩展手动配对码（端口:令牌）', 'Copied manual pairing code (port:token)'),
                    )
                  }
                >
                  <Copy size={12} />
                  {bi('复制手动配对码', 'Copy Manual Code')}
                </button>
                <span className="mono muted" style={{ fontSize: 11.5 }}>
                  {masked ? '127.0.0.1:••••' : `127.0.0.1:${apiPort}`} · {masked ? 'ast_••••' : 'ast_***'}
                </span>
              </div>

              {onInstallFromStore && !state.extensionStatus?.online ? (
                <ExtensionStoreInstallBar
                  state={state}
                  bi={bi}
                  busy={busy}
                  onInstallFromStore={onInstallFromStore}
                  onStartBrowserPairing={onStartBrowserPairing}
                />
              ) : (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() =>
                      onInstallFromStore
                        ? onInstallFromStore('chrome', false)
                        : void openExternal(CHROME_STORE_URL)
                    }
                  >
                    <ExternalLink size={11} />
                    {bi('Chrome 官方商店', 'Chrome Web Store')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() =>
                      onInstallFromStore
                        ? onInstallFromStore('edge', false)
                        : void openExternal(EDGE_STORE_URL)
                    }
                  >
                    <ExternalLink size={11} />
                    {bi('Edge 官方商店', 'Edge Add-ons')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() =>
                      onInstallFromStore
                        ? onInstallFromStore('firefox', false)
                        : void openExternal(FIREFOX_STORE_URL)
                    }
                  >
                    <ExternalLink size={11} />
                    {bi('Firefox 官方商店 (AMO)', 'Firefox AMO')}
                  </button>
                </div>
              )}
              {state.extensionStatus?.connectedBrowsers && state.extensionStatus.connectedBrowsers.length > 0 && (
                <div className="muted mono" style={{ fontSize: 11 }}>
                  {bi('已连接客户端：', 'Connected clients: ')}
                  {state.extensionStatus.connectedBrowsers.join(', ')}
                </div>
              )}
            </div>
          </section>

          {/* 2. Remote Webhook Alerts */}
          <section id="settings-alerts" className="gh-box">
            <div className="gh-box-header">
              <h3 className="gh-box-title">
                <BellRing size={14} color="var(--gh-accent)" />
                {bi(
                  '远程设备异常推送（飞书 / 钉钉 / 企微 / Telegram / Discord / Slack / Bark）',
                  'Remote Anomaly Alerts (Feishu / Telegram / Discord / Slack / Bark)',
                )}
              </h3>
              <span className="gh-label gh-label-ok">
                {bi('仅推送状态元数据 · 零凭据上传', 'Metadata Only · Zero Secrets')}
              </span>
            </div>

            <SwitchRow
              title={bi('启用远程异常通知', 'Enable remote anomaly alerts')}
              desc={bi('离开电脑也能秒收固定 IP 漂移断网、流量超额熔断与到期提醒', 'Receive instant drift Kill-Switch, traffic budget & expiry reminders remotely')}
              checked={alertsEnabled}
              onChange={setAlertsEnabled}
            />

            <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
              <div style={{ display: 'grid', gridTemplateColumns: '172px minmax(0,1fr) auto', gap: 8 }}>
                <select
                  className="select"
                  value={alertChannel}
                  onChange={(e) => setAlertChannel(e.target.value as AlertChannelKind)}
                >
                  <option value="feishu">{bi('飞书群机器人', 'Feishu Bot')}</option>
                  <option value="dingtalk">{bi('钉钉群机器人', 'DingTalk Bot')}</option>
                  <option value="wecom">{bi('企业微信机器人', 'WeCom Bot')}</option>
                  <option value="telegram">{bi('Telegram 机器人', 'Telegram Bot')}</option>
                  <option value="discord">{bi('Discord Webhook', 'Discord Webhook')}</option>
                  <option value="slack">{bi('Slack Webhook', 'Slack Webhook')}</option>
                  <option value="bark">{bi('Bark (iOS 推送)', 'Bark (iOS Push)')}</option>
                  <option value="genericWebhook">{bi('通用 JSON Webhook', 'Generic Webhook')}</option>
                </select>
                <input
                  className="input mono"
                  type={masked ? 'password' : 'text'}
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder={
                    alertChannel === 'telegram'
                      ? bi('填写 Bot Token（如 123456:ABC...）或完整 sendMessage URL', 'Bot Token (123456:ABC...) or full sendMessage URL')
                      : alertChannel === 'discord'
                        ? 'https://discord.com/api/webhooks/...'
                        : alertChannel === 'slack'
                          ? 'https://hooks.slack.com/services/...'
                          : alertChannel === 'bark'
                            ? 'https://api.day.app/<your-device-key>'
                            : 'https://open.feishu.cn/open-apis/bot/v2/hook/...'
                  }
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={
                    busy !== null ||
                    !webhookUrl.trim() ||
                    (alertChannel === 'telegram' && !telegramChatId.trim())
                  }
                  onClick={() => onTestWebhook(currentAlertsPayload())}
                >
                  <Send size={12} />
                  {busy === 'testWebhook' ? bi('发送中…', 'Sending…') : bi('发送测试', 'Test')}
                </button>
              </div>

              {alertChannel === 'telegram' && (
                <div className="field-row">
                  <div className="field">
                    <label>{bi('Telegram Chat ID（向 @userinfobot 获取，群组以 -100 开头）', 'Telegram Chat ID')}</label>
                    <input
                      className="input mono"
                      type={masked ? 'password' : 'text'}
                      value={telegramChatId}
                      onChange={(e) => setTelegramChatId(e.target.value)}
                      placeholder="-1001234567890"
                    />
                  </div>
                </div>
              )}

              <div className="row-actions" style={{ gap: 14 }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={onLockPause}
                    onChange={(e) => setOnLockPause(e.target.checked)}
                  />
                  <span>{bi('固定 IP 变动自动断网时', 'On IP Drift Auto-Block')}</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={onUpstreamDown}
                    onChange={(e) => setOnUpstreamDown(e.target.checked)}
                  />
                  <span>{bi('本机上网通道离线时', 'On Local Proxy Offline')}</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={onUpstreamDrift}
                    onChange={(e) => setOnUpstreamDrift(e.target.checked)}
                  />
                  <span>{bi('本机通道地区切换时', 'On Local Proxy Region Change')}</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={onExpirySoon}
                    onChange={(e) => setOnExpirySoon(e.target.checked)}
                  />
                  <span>{bi('专线到期前 7 天提醒', 'Expiry Reminder (7d)')}</span>
                </label>
              </div>

              <div
                style={{
                  marginLeft: -16,
                  marginRight: -16,
                  borderTop: '1px solid var(--gh-border-muted)',
                }}
              >
                <SwitchRow
                  title={bi('直连失败时自动经本地上游重试发送告警', 'Fallback via local upstream proxy when direct alert fails')}
                  desc={bi('方便国内网络稳定推送 Telegram / Discord，绝不经由业务住宅 IP 专线发送', 'Improves Telegram / Discord reachability without touching residential exit lines')}
                  checked={useUpstreamFallback}
                  onChange={setUseUpstreamFallback}
                />
                <SwitchRow
                  title={bi('启用夜间静默免打扰时段', 'Enable quiet hours')}
                  desc={bi('静默时段内暂缓非致命提醒，支持跨午夜（例如 23:00 至次日 08:00）', 'Suppresses non-critical alerts during quiet hours (supports cross-midnight windows)')}
                  checked={quietHoursEnabled}
                  onChange={setQuietHoursEnabled}
                />
                {quietHoursEnabled && (
                  <div style={{ padding: '8px 16px 12px', display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', fontSize: 12 }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span>{bi('开始(时)', 'Start')}</span>
                      <input
                        className="input mono"
                        type="number"
                        min={0}
                        max={23}
                        style={{ width: 68 }}
                        value={quietStartHour}
                        onChange={(e) => setQuietStartHour(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span>{bi('结束(时)', 'End')}</span>
                      <input
                        className="input mono"
                        type="number"
                        min={0}
                        max={23}
                        style={{ width: 68 }}
                        value={quietEndHour}
                        onChange={(e) => setQuietEndHour(e.target.value)}
                      />
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={quietAllowLockPause}
                        onChange={(e) => setQuietAllowLockPause(e.target.checked)}
                      />
                      <span>{bi('IP 漂移物理熔断仍强制推送', 'Allow IP-drift Kill-Switch during quiet hours')}</span>
                    </label>
                  </div>
                )}
                <SwitchRow
                  title={bi('启用每日守护简报', 'Enable daily guard digest')}
                  desc={bi('每天在指定整点后推送一次运行专线、流量消耗与 7 天到期摘要', 'Sends one daily summary of active lines, traffic usage, and upcoming renewals')}
                  checked={dailyDigestEnabled}
                  onChange={setDailyDigestEnabled}
                />
                {dailyDigestEnabled && (
                  <div style={{ padding: '6px 16px 12px', display: 'flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
                    <span>{bi('每日简报推送时刻（本机小时 0-23）', 'Daily digest hour (local 0-23)')}</span>
                    <input
                      className="input mono"
                      type="number"
                      min={0}
                      max={23}
                      style={{ width: 68 }}
                      value={dailyDigestHour}
                      onChange={(e) => setDailyDigestHour(e.target.value)}
                    />
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* 3. Background Guard, Tray Lifecycle & Appearance */}
          <section id="settings-daemon" className="gh-box">
            <div className="gh-box-header">
              <h3 className="gh-box-title">
                <SlidersHorizontal size={14} color="var(--gh-accent)" />
                {bi('桌面常驻守护、休眠复检与外观', 'Tray Daemon, Wake Guard & Appearance')}
              </h3>
            </div>

            <div className="s-row">
              <div className="s-row-info">
                <strong>
                  {bi('软件版本与在线升级', 'Software Version & Online Updates')}{' '}
                  <span className="pill mono" style={{ marginLeft: 6 }}>
                    v{appVersion}
                  </span>
                  {hasUpdate && latestRelease && (
                    <span className="pill pill-ok mono" style={{ marginLeft: 6 }}>
                      {bi(`可升级 v${latestRelease.version}`, `v${latestRelease.version} Ready`)}
                    </span>
                  )}
                </strong>
                <span>
                  {hasUpdate && latestRelease
                    ? bi(
                        `检测到新版本 v${latestRelease.version}，点击右侧按钮即可查看更新说明并一键覆盖升级（原配置与空间 100% 保留）`,
                        `New version v${latestRelease.version} is available — click to upgrade while preserving all local profiles & rules`,
                      )
                    : bi(
                        '有新版本发布时会自动在右上角与弹窗提醒，也可随时手动检查更新',
                        'Automatically notifies you when a new release is published, or check manually anytime',
                      )}
                </span>
              </div>
              <div className="row-actions-nowrap" style={{ gap: 8 }}>
                {hasUpdate && latestRelease && onOpenUpdateModal && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={onOpenUpdateModal}
                  >
                    {bi(`立即升级 v${latestRelease.version}`, `Upgrade v${latestRelease.version}`)}
                  </button>
                )}
                {onCheckUpdate && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy !== null}
                    onClick={onCheckUpdate}
                  >
                    {busy === 'checkUpdate'
                      ? bi('检查中…', 'Checking…')
                      : bi('检查更新', 'Check Updates')}
                  </button>
                )}
              </div>
            </div>

            <div className="s-row">
              <div className="s-row-info">
                <strong>{bi('后台定时巡检与防漂移守卫', 'Continuous background drift guard')}</strong>
                <span>{bi('按周期核验全部固定出口 IP，异常即触发物理断网保护', 'Periodically verifies all fixed exits and triggers Fail-Closed lock on drift')}</span>
              </div>
              <div className="row-actions-nowrap" style={{ gap: 10 }}>
                <select
                  className="select"
                  style={{ width: 112, minHeight: 28, fontSize: 12 }}
                  value={guardMinutes}
                  onChange={(e) => setGuardMinutes(e.target.value)}
                >
                  <option value="1">{bi('每 1 分钟', 'Every 1m')}</option>
                  <option value="3">{bi('每 3 分钟', 'Every 3m')}</option>
                  <option value="5">{bi('每 5 分钟', 'Every 5m')}</option>
                  <option value="10">{bi('每 10 分钟', 'Every 10m')}</option>
                </select>
                <label className="ui-switch">
                  <input
                    type="checkbox"
                    checked={guardEnabled}
                    onChange={(e) => setGuardEnabled(e.target.checked)}
                  />
                  <span className="ui-switch-track" />
                </label>
              </div>
            </div>

            <div className="s-row">
              <div className="s-row-info">
                <strong>{bi('30 秒极速轻量出口哨兵（压缩漂移盲窗）', '30s Fast Lightweight Exit Sentinel')}</strong>
                <span>
                  {bi(
                    '经自有零日志边缘极速复核已锁专线的真实出口 IP（单次 <500 B，不烧第三方额度），将漂移发现延迟从 5 分钟压至 30 秒',
                    'Checks locked exits via zero-logging edge (<500 B/check) to cut drift detection latency from 5m down to 30s',
                  )}
                </span>
              </div>
              <select
                className="select"
                style={{ width: 130, minHeight: 28, fontSize: 12 }}
                value={sentinelSecs}
                onChange={(e) => setSentinelSecs(e.target.value)}
              >
                <option value="30">{bi('每 30 秒 (推荐)', 'Every 30s (Rec)')}</option>
                <option value="60">{bi('每 60 秒', 'Every 60s')}</option>
                <option value="0">{bi('关闭快哨兵', 'Disabled')}</option>
              </select>
            </div>

            <div className="s-row">
              <div className="s-row-info">
                <strong>{bi('界面语言与主题外观', 'Language & Theme Appearance')}</strong>
                <span>{bi('切换即生效，深色模式自动适配 Obsidian Radar 暗夜观测风格', 'Applies immediately with Obsidian Radar dark theme')}</span>
              </div>
              <div className="row-actions" style={{ gap: 8 }}>
                <div className="segmented">
                  <button
                    type="button"
                    aria-pressed={config.language === 'zh'}
                    onClick={() => void onSaveSettings({ language: 'zh' })}
                  >
                    简体中文
                  </button>
                  <button
                    type="button"
                    aria-pressed={config.language === 'en'}
                    onClick={() => void onSaveSettings({ language: 'en' })}
                  >
                    English
                  </button>
                </div>
                <div className="segmented">
                  <button
                    type="button"
                    aria-pressed={config.theme === 'light'}
                    onClick={() => void onSaveSettings({ theme: 'light' })}
                  >
                    {bi('浅色', 'Light')}
                  </button>
                  <button
                    type="button"
                    aria-pressed={config.theme === 'dark'}
                    onClick={() => void onSaveSettings({ theme: 'dark' })}
                  >
                    {bi('深色', 'Dark')}
                  </button>
                  <button
                    type="button"
                    aria-pressed={config.theme === 'system'}
                    onClick={() => void onSaveSettings({ theme: 'system' })}
                  >
                    {bi('跟随系统', 'System')}
                  </button>
                </div>
              </div>
            </div>

            <SwitchRow
              title={bi('关闭窗口时最小化到系统托盘', 'Minimize to tray on close')}
              desc={bi('保持全部固定端口监听与后台防漂移守护持续运行', 'Keeps local fixed ports & drift guard active in background')}
              checked={minimizeToTray}
              onChange={setMinimizeToTray}
            />
            <SwitchRow
              title={bi('设备休眠唤醒后立即复检全部固定 IP', 'Re-verify immediately on wake')}
              desc={bi('笔记本开盖或休眠恢复后立刻复测通道连通性与出口一致性', 'Re-probes gateway & fixed exits right after system wake')}
              checked={reprobeOnWake}
              onChange={setReprobeOnWake}
            />
            <SwitchRow
              title={bi('开机自动启动 AnchorIP Studio', 'Launch at login')}
              desc={bi('登录系统后自动拉起端口池与守护进程，打开浏览器即走固定 IP', 'Starts fixed ports & guard daemon automatically on login')}
              checked={launchAtLogin}
              onChange={setLaunchAtLogin}
            />
            <SwitchRow
              title={bi('启动时静默收起到系统托盘', 'Start minimized to tray')}
              desc={bi('开机自启后不弹出主窗口，需要时点击托盘图标唤出', 'Starts silently in the system tray without stealing focus')}
              checked={startMinimized}
              onChange={setStartMinimized}
            />
            <SwitchRow
              title={bi('自动省流排除系统 / 浏览器大文件更新域', 'Auto-bypass OS & browser update domains')}
              desc={bi('PAC 与智能总口自动直连 gvt1 / windowsupdate / Apple 更新域，不浪费按量住宅流量', 'Routes heavy OS/Chrome updater hosts direct to save residential traffic')}
              checked={bypassHeavyDomains}
              onChange={setBypassHeavyDomains}
            />
            <SwitchRow
              title={bi('启用网关级「专线域名防火墙」总开关（默认关闭）', 'Enable Gateway Per-Line Domain Guard (Default OFF)')}
              desc={bi('开启后各专线可独立配置黑名单防串号、严格白名单或网关省流拦更新；关闭此总开关可一键全局旁路排障，热生效不断连', 'Opt-in master switch for per-line blacklist/whitelist/update-blocking at gateway level; hot-reloads with zero tunnel drops')}
              checked={domainGuardEnabled}
              onChange={setDomainGuardEnabled}
            />
            <SwitchRow
              title={bi('允许浏览器扩展显示「提交公共规则建议」按钮', 'Show opt-in "Suggest Public Rule" button in browser extension')}
              desc={bi('永远不会后台自动上传任何访问域名；仅在您手动点击并预览确认后，提交官方 38 套件 ID 与单个公共域名', 'Never auto-uploads browsing history; sends only { presetId, candidateDomain } upon explicit user click & confirmation')}
              checked={ruleSuggestionsEnabled}
              onChange={setRuleSuggestionsEnabled}
            />
          </section>

          {/* 4. Mobile LAN Remote Panel (:18198) & Global Emergency Panic Hotkey */}
          <section id="settings-remote" className="gh-box">
            <div className="gh-box-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h3 className="gh-box-title">
                  <Smartphone size={14} color="var(--gh-accent)" />
                  {bi('手机局域网遥控台 & 全局紧急物理熔断热键', 'Mobile LAN Remote Panel & Global Panic Hotkey')}
                </h3>
                {config.remotePanel?.enabled && (
                  <span className="gh-label gh-label-ok mono">
                    :{masked ? '••••' : config.remotePanel.listenPort || 18198}
                  </span>
                )}
              </div>
              <span className="gh-label">{bi('应急与离席控制', 'Remote & Kill-Switch')}</span>
            </div>
            <div className="gh-box-body">
              <RemotePanelCard
                state={state}
                masked={masked}
                bi={bi}
                onConfigSynced={() => onConfigSynced?.()}
                onNotify={onNotify}
              />
            </div>
          </section>

          {/* 5. AI Agent Orchestration & Developer Integrations */}
          <section id="settings-ai" className="gh-box">
            <div className="gh-box-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h3 className="gh-box-title">
                  <Bot size={14} color="var(--gh-accent)" />
                  {bi('AI Agent 浏览器编排授权 & IDE / CLI 开发者接入', 'AI Agent Orchestration & Developer Tools')}
                </h3>
                {config.mcpControl?.allowBrowserOrchestration ? (
                  <span className="gh-label gh-label-ok">
                    {bi(
                      `已授权 ${config.mcpControl.allowedWorkspaceIds.length} 个空间`,
                      `${config.mcpControl.allowedWorkspaceIds.length} Allowlisted`,
                    )}
                  </span>
                ) : (
                  <span className="gh-label">{bi('默认只读', 'Read-Only Default')}</span>
                )}
              </div>
              <div className="row-actions" style={{ gap: 6 }}>
                <button type="button" className="btn btn-sm" onClick={onCopyDiagnostic}>
                  <FileText size={12} />
                  {bi('复制脱敏诊断报告', 'Diagnostics')}
                </button>
              </div>
            </div>

            <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {/* Opt-in AI Agent / MCP Browser Orchestration Dual-Gate */}
              <div
                style={{
                  border: '1px solid var(--gh-border)',
                  borderRadius: 9,
                  padding: '10px 12px',
                  background: 'var(--gh-subtle)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 8,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                  <div>
                    <strong style={{ fontSize: 13 }}>
                      {bi('AI Agent / MCP 浏览器编排授权（默认只读关闭）', 'AI Agent / MCP Browser Orchestration (Default Read-Only OFF)')}
                    </strong>
                    <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                      {bi(
                        '仅当同时开启总开关并勾选白名单工作空间时，Claude Code / Cursor / OpenClaw 方可通过 MCP lease_workspace 租借专属限流沙盒浏览器（本机生效，绝不跨机同步）。',
                        'Allows MCP lease_workspace only when master toggle is ON AND workspace is explicitly allowlisted (strictly machine-local, never synced).',
                      )}
                    </div>
                  </div>
                  <label className="ui-switch">
                    <input
                      type="checkbox"
                      checked={mcpAllowOrch}
                      disabled={mcpBusy}
                      onChange={(e) => setMcpAllowOrch(e.target.checked)}
                    />
                    <span className="ui-switch-track" />
                  </label>
                </div>

                {mcpAllowOrch && (
                  <>
                    <div className="field-row">
                      <div className="field">
                        <label>{bi('默认单次任务流量预算 (MB)', 'Default Lease Traffic Budget (MB)')}</label>
                        <input
                          type="number"
                          className="input mono"
                          min={10}
                          max={50000}
                          value={mcpBudgetMb}
                          disabled={mcpBusy}
                          onChange={(e) => setMcpBudgetMb(e.target.value)}
                        />
                      </div>
                      <div className="field">
                        <label>{bi('默认租借过期时间 (分钟)', 'Default Lease TTL (mins)')}</label>
                        <input
                          type="number"
                          className="input mono"
                          min={5}
                          max={720}
                          value={mcpTtlMins}
                          disabled={mcpBusy}
                          onChange={(e) => setMcpTtlMins(e.target.value)}
                        />
                      </div>
                    </div>
                    <div className="field">
                      <label>{bi('允许 AI Agent 编排的浏览器工作空间白名单', 'Allowlisted Browser Workspaces')}</label>
                      {config.workspaces.filter((w) => w.kind === 'browser').length === 0 ? (
                        <div className="muted" style={{ fontSize: 11.5 }}>
                          {bi('请先在「隔离工作空间」创建至少一个浏览器工作空间。', 'Create a browser workspace first.')}
                        </div>
                      ) : (
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                          {config.workspaces
                            .filter((w) => w.kind === 'browser')
                            .map((ws) => {
                              const checked = mcpAllowedWsIds.includes(ws.id)
                              return (
                                <label
                                  key={ws.id}
                                  style={{
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: 6,
                                    padding: '4px 9px',
                                    borderRadius: 7,
                                    border: '1px solid var(--gh-border)',
                                    background: 'var(--gh-canvas)',
                                    fontSize: 12,
                                    cursor: 'pointer',
                                  }}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    disabled={mcpBusy}
                                    onChange={(e) =>
                                      setMcpAllowedWsIds((prev) =>
                                        e.target.checked
                                          ? [...prev, ws.id]
                                          : prev.filter((id) => id !== ws.id),
                                      )
                                    }
                                  />
                                  <span>{ws.name}</span>
                                </label>
                              )
                            })}
                        </div>
                      )}
                    </div>
                  </>
                )}

                <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={mcpBusy}
                    onClick={() => {
                      void saveMcpDraft()
                        .then((nextCfg) => {
                          onNotify?.(
                            'ok',
                            bi(
                              `已保存 AI Agent 编排授权（${nextCfg.mcpControl?.allowBrowserOrchestration ? `已授权 ${nextCfg.mcpControl.allowedWorkspaceIds.length} 个工作空间` : '已恢复只读关闭'}）`,
                              'Saved AI Agent MCP orchestration policy',
                            ),
                          )
                        })
                        .catch((e) => onNotify?.('error', String(e)))
                    }}
                  >
                    <Save size={12} />
                    {mcpSaving ? bi('保存中…', 'Saving…') : bi('保存 MCP 编排权限', 'Save MCP Policy')}
                  </button>
                </div>
              </div>

              {/* Compact Collapsible IDE MCP / CLI / Shell / Git Snippets */}
              <div
                style={{
                  border: '1px solid var(--gh-border)',
                  borderRadius: 9,
                  padding: '10px 12px',
                  background: 'var(--gh-canvas)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 9,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                    <Terminal size={13} color="var(--gh-accent)" />
                    <strong style={{ fontSize: 12.5 }}>
                      {bi('Claude Code / Cursor MCP 一键写入 & anchor CLI 接入', 'Claude Code / Cursor MCP & anchor CLI Setup')}
                    </strong>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-expanded={devToolsOpen}
                    onClick={() => setDevToolsOpen((v) => !v)}
                  >
                    {devToolsOpen ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                    {devToolsOpen ? bi('收起命令', 'Hide') : bi('展开一键接入', 'Expand Setup')}
                  </button>
                </div>

                {devToolsOpen && (
                  <>
                    <div className="muted" style={{ fontSize: 12 }}>
                      {bi(
                        '一键写入 Claude Code / Cursor MCP 配置，或使用 anchor run -- claude 自动读取 .anchor-ip.yaml 并在执行前做 Fail-Closed 防漂移核验。',
                        'One-click install MCP into Claude Code / Cursor, or run `anchor run -- claude` for Fail-Closed project CLI routing.',
                      )}
                    </div>
                    <div className="row-actions" style={{ gap: 6, flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          onCopyText(
                            mcpConfigJson,
                            bi('已复制 Claude Code / Cursor MCP 配置 JSON（动态路径）', 'Copied MCP server config JSON'),
                          )
                        }
                      >
                        <Copy size={12} />
                        {bi('复制 MCP 配置', 'Copy MCP Config')}
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => {
                          setMcpInstallMsg(null)
                          setMcpInstallErr(null)
                          void installIdeMcpConfig('claude')
                            .then((r) =>
                              setMcpInstallMsg(
                                bi(
                                  `${r.message}${r.backupPath ? `（备份：${r.backupPath}）` : ''}`,
                                  `Installed AnchorIP Studio MCP to Claude Code (${r.configPath})${r.backupPath ? ` — backup: ${r.backupPath}` : ''}`,
                                ),
                              ),
                            )
                            .catch((e) => setMcpInstallErr(String(e)))
                        }}
                      >
                        <Terminal size={12} />
                        {bi('一键写入 Claude Code MCP', 'Install to Claude Code')}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setMcpInstallMsg(null)
                          setMcpInstallErr(null)
                          void installIdeMcpConfig('cursor')
                            .then((r) =>
                              setMcpInstallMsg(
                                bi(
                                  `${r.message}${r.backupPath ? `（备份：${r.backupPath}）` : ''}`,
                                  `Installed AnchorIP Studio MCP to Cursor (${r.configPath})${r.backupPath ? ` — backup: ${r.backupPath}` : ''}`,
                                ),
                              ),
                            )
                            .catch((e) => setMcpInstallErr(String(e)))
                        }}
                      >
                        <Terminal size={12} />
                        {bi('一键写入 Cursor MCP', 'Install to Cursor')}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          onCopyText(
                            cliPairCommand,
                            bi('已复制 anchor CLI 配对命令，在终端执行后即可使用 anchor run -- claude', 'Copied anchor CLI pair command'),
                          )
                        }
                      >
                        <Copy size={12} />
                        {bi('复制 CLI 配对命令', 'Copy CLI Pair')}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          onCopyText(
                            shellEnvSnippet,
                            bi('已复制当前主力专线 PowerShell 代理变量', 'Copied PowerShell proxy env'),
                          )
                        }
                      >
                        <Copy size={12} />
                        {bi('复制终端变量', 'Copy Env')}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          onCopyText(
                            gitProxySnippet,
                            bi('已复制当前项目 Git 固定出口命令', 'Copied Git local proxy command'),
                          )
                        }
                      >
                        <Copy size={12} />
                        {bi('复制 Git 代理', 'Copy Git Proxy')}
                      </button>
                    </div>
                    <div className="muted mono" style={{ fontSize: 11 }}>
                      Local API: http://127.0.0.1:{masked ? '••••' : apiPort}
                      {mcpServerScript ? ` · MCP: ${mcpServerScript}` : ''}
                    </div>
                    {mcpInstallMsg && (
                      <div className="gh-callout gh-callout-info" style={{ fontSize: 12 }}>
                        <CheckCircle2 size={13} /> {mcpInstallMsg}
                      </div>
                    )}
                    {mcpInstallErr && (
                      <div className="gh-callout gh-callout-danger" style={{ fontSize: 12 }}>
                        <AlertCircle size={13} /> {mcpInstallErr}
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          </section>

          {/* 6. Encrypted Backup */}
          <section id="settings-backup" className="gh-box">
            <div className="gh-box-header">
              <h3 className="gh-box-title">
                <KeyRound size={14} color="var(--gh-success-fg)" />
                {bi('加密备份与换电脑迁移', 'Encrypted Cross-Machine Backup')}
              </h3>
              <span className="gh-label mono">AES-256-GCM</span>
            </div>
            <div className="gh-box-body">
              <div className="muted" style={{ marginBottom: 10 }}>
                {bi(
                  '换电脑（Windows ↔ macOS）时设置口令加密导出全部专线、工作空间与分流规则，备份文件不含任何明文密码。',
                  'Export/import all lines, workspaces & PAC rules encrypted with your passphrase across Windows & macOS.',
                )}
              </div>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'minmax(0, 280px) auto auto',
                  gap: 8,
                  alignItems: 'center',
                }}
              >
                <input
                  className="input mono"
                  type="password"
                  value={backupPass}
                  onChange={(e) => setBackupPass(e.target.value)}
                  placeholder={bi('输入至少 6 位加密口令…', 'Passphrase (min 6 chars)…')}
                />
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={backupPass.trim().length < 6}
                  onClick={() => void onExportBackup(backupPass)}
                >
                  <Download size={12} />
                  {bi('导出加密备份', 'Export Backup')}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setImportOpen((v) => !v)}
                >
                  <Upload size={12} />
                  {bi('从备份恢复', 'Restore Backup')}
                </button>
              </div>
              {importOpen && (
                <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <textarea
                    className="textarea"
                    style={{ minHeight: 80 }}
                    value={importJson}
                    onChange={(e) => setImportJson(e.target.value)}
                    placeholder={bi('粘贴 .anchorstudio.json 加密备份内容…', 'Paste encrypted backup JSON…')}
                  />
                  <div>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={!importJson.trim() || backupPass.trim().length < 6}
                      onClick={() =>
                        void onImportBackup(importJson, backupPass)
                          .then(() => {
                            setImportJson('')
                            setImportOpen(false)
                            setRestoreNonce((n) => n + 1)
                          })
                          .catch(() => {})
                      }
                    >
                      {bi('解密并恢复配置', 'Decrypt & Restore')}
                    </button>
                  </div>
                </div>
              )}

              <SyncDirCard
                config={config}
                bi={bi}
                onConfigUpdated={(nextCfg, reason) => {
                  onConfigSynced?.(nextCfg, reason)
                  if (reason === 'pulled') {
                    lastSyncedSigRef.current = buildSettingsSignature(nextCfg, restoreNonce)
                    applyConfigToDraft(nextCfg)
                    applyMcpDraft(nextCfg.mcpControl)
                  }
                }}
              />
            </div>
          </section>

          {/* 7. Third-Party Fraud Engines & Clean-Room Security Commitment */}
          <section
            id="settings-security"
            className="gh-box"
            style={{ borderColor: 'var(--gh-success-border)' }}
          >
            <div
              className="gh-box-header"
              style={{
                background: 'var(--gh-success-tint)',
                borderBottomColor: 'var(--gh-success-border)',
              }}
            >
              <h3 className="gh-box-title" style={{ color: 'var(--gh-success-fg)' }}>
                <Shield size={14} />
                {bi('第三方风控 API Key & AnchorIP Studio 净室安全承诺', 'Fraud-Score APIs & Clean-Room Architecture')}
              </h3>
              <span className="gh-label gh-label-ok">{secretModeLabel}</span>
            </div>
            <div
              className="gh-box-body"
              style={{ borderBottom: '1px solid var(--gh-border-muted)' }}
            >
              <div className="field-row">
                <div className="field">
                  <label>
                    {bi('ProxyCheck.io API Key（可选 · 体检时附带第三方欺诈分）', 'ProxyCheck.io API Key (Optional Fraud Score)')}
                  </label>
                  <input
                    className="input mono"
                    type="password"
                    value={proxycheckKey}
                    onChange={(e) => setProxycheckKey(e.target.value)}
                    placeholder={bi('留空则使用默认免费双源体检', 'Optional — DPAPI encrypted locally')}
                  />
                </div>
                <div className="field">
                  <label>
                    {bi('IPQualityScore API Key（可选 · 次选欺诈分复核引擎）', 'IPQualityScore (IPQS) API Key (Optional)')}
                  </label>
                  <input
                    className="input mono"
                    type="password"
                    value={ipqsKey}
                    onChange={(e) => setIpqsKey(e.target.value)}
                    placeholder={bi('留空跳过 · 本机 DPAPI 加密保存', 'Optional — DPAPI encrypted locally')}
                  />
                </div>
              </div>
            </div>
            <div
              className="gh-box-body muted"
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                gap: 8,
              }}
            >
              <div>
                <CheckCircle2 size={12} color="var(--gh-success-fg)" style={{ verticalAlign: -1, marginRight: 5 }} />
                {bi('纯标准本地转发通道（不内置任何跨境加密隧道协议或虚拟网卡）', 'Pure local standard proxy forwarding (zero VPN core)')}
              </div>
              <div>
                <CheckCircle2 size={12} color="var(--gh-success-fg)" style={{ verticalAlign: -1, marginRight: 5 }} />
                {bi('绝不修改你的系统代理、DNS 或系统路由表', 'Never hijacks system proxy, DNS, or routing tables')}
              </div>
              <div>
                <CheckCircle2 size={12} color="var(--gh-success-fg)" style={{ verticalAlign: -1, marginRight: 5 }} />
                {bi('IP 变动瞬间自动断网拦截，绝不降级直连暴露真实 IP', 'Fail-Closed instant Kill-Switch, zero direct fallback')}
              </div>
              <div>
                <CheckCircle2 size={12} color="var(--gh-success-fg)" style={{ verticalAlign: -1, marginRight: 5 }} />
                {bi(`所有代理密码仅在本机加密存储 · ${secretModeLabel}`, `100% local encrypted credentials · ${secretModeLabel}`)}
              </div>
            </div>
          </section>
        </div>
      </div>

      {/* Sticky Unsaved Changes Bar */}
      {isDirty && (
        <div className="dirty-save-bar" role="status">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 600 }}>
            <AlertCircle size={15} color="var(--gh-accent)" />
            <span>{bi('你有尚未保存的设置更改，离开页面前请点击保存', 'You have unsaved setting changes')}</span>
          </div>
          <div className="row-actions">
            <button type="button" className="btn btn-sm" disabled={mcpBusy} onClick={handleResetDraft}>
              <RotateCcw size={12} />
              {bi('放弃修改', 'Discard')}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy !== null || mcpSaving}
              onClick={() =>
                void handleSaveAll().catch((err) => {
                  const msg = err instanceof Error ? err.message : String(err)
                  onNotify?.('error', msg)
                })
              }
            >
              <Save size={12} />
              {bi('立即保存设置', 'Save Changes')}
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
