import {
  AlertCircle,
  BellRing,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileText,
  KeyRound,
  Radio,
  RotateCcw,
  Save,
  Send,
  Shield,
  SlidersHorizontal,
  Terminal,
  Upload,
} from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type {
  AlertChannelKind,
  AlertSettings,
  DashboardState,
  LatestReleaseInfo,
  ProxyProtocol,
  UpstreamSettings,
} from '../types'

type SettingsSectionId = 'upstream' | 'alerts' | 'daemon' | 'backup' | 'dev' | 'security'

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
  bi,
  busy,
  appVersion = '1.0.0',
  latestRelease,
  hasUpdate = false,
  onCheckUpdate,
  onOpenUpdateModal,
  onSaveSettings,
  onTestWebhook,
  onExportBackup,
  onImportBackup,
  onCopyDiagnostic,
  onCopyText,
}: {
  state: DashboardState
  bi: (zh: string, en: string) => string
  busy: string | null
  appVersion?: string
  latestRelease?: LatestReleaseInfo | null
  hasUpdate?: boolean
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
    proxycheckApiKey?: string | null
    ipqsApiKey?: string | null
    upstream?: UpstreamSettings
    alerts?: AlertSettings
  }) => Promise<void>
  onTestWebhook: (alertsCfg: AlertSettings) => void
  onExportBackup: (passphrase: string) => Promise<void>
  onImportBackup: (bundleJson: string, passphrase: string) => Promise<void>
  onCopyDiagnostic: () => void
  onCopyText: (text: string, label: string) => void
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
  const [launchAtLogin, setLaunchAtLogin] = useState(config.launchAtLogin ?? true)
  const [startMinimized, setStartMinimized] = useState(config.startMinimized ?? false)
  const [reprobeOnWake, setReprobeOnWake] = useState(config.reprobeOnWake ?? true)
  const [bypassHeavyDomains, setBypassHeavyDomains] = useState(config.bypassHeavyDomains ?? true)
  const [proxycheckKey, setProxycheckKey] = useState(config.proxycheckApiKey ?? '')
  const [ipqsKey, setIpqsKey] = useState(config.ipqsApiKey ?? '')

  // Remote Webhook Alerts state
  const [alertsEnabled, setAlertsEnabled] = useState(config.alerts.enabled)
  const [alertChannel, setAlertChannel] = useState<AlertChannelKind>(config.alerts.channel)
  const [webhookUrl, setWebhookUrl] = useState(config.alerts.webhookUrl)
  const [onLockPause, setOnLockPause] = useState(config.alerts.onLockPause)
  const [onUpstreamDown, setOnUpstreamDown] = useState(config.alerts.onUpstreamDown)
  const [onUpstreamDrift, setOnUpstreamDrift] = useState(config.alerts.onUpstreamDrift)
  const [onExpirySoon, setOnExpirySoon] = useState(config.alerts.onExpirySoon ?? true)

  // Encrypted Backup & Collapsible Developer Tools state
  const [backupPass, setBackupPass] = useState('')
  const [importJson, setImportJson] = useState('')
  const [importOpen, setImportOpen] = useState(false)
  const [devToolsOpen, setDevToolsOpen] = useState(false)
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
    setLaunchAtLogin(cfg.launchAtLogin ?? true)
    setStartMinimized(cfg.startMinimized ?? false)
    setReprobeOnWake(cfg.reprobeOnWake ?? true)
    setBypassHeavyDomains(cfg.bypassHeavyDomains ?? true)
    setProxycheckKey(cfg.proxycheckApiKey ?? '')
    setIpqsKey(cfg.ipqsApiKey ?? '')
    setAlertsEnabled(cfg.alerts.enabled)
    setAlertChannel(cfg.alerts.channel)
    setWebhookUrl(cfg.alerts.webhookUrl)
    setOnLockPause(cfg.alerts.onLockPause)
    setOnUpstreamDown(cfg.alerts.onUpstreamDown)
    setOnUpstreamDrift(cfg.alerts.onUpstreamDrift)
    setOnExpirySoon(cfg.alerts.onExpirySoon ?? true)
  }, [])

  const settingsSignature = useMemo(
    () =>
      JSON.stringify({
        restoreNonce,
        u: config.upstream,
        a: config.alerts,
        g: config.guardEnabled,
        gi: config.guardIntervalSecs,
        si: config.sentinelIntervalSecs ?? 30,
        mt: config.minimizeToTray,
        ll: config.launchAtLogin,
        sm: config.startMinimized,
        rw: config.reprobeOnWake,
        bh: config.bypassHeavyDomains,
        pc: config.proxycheckApiKey,
        iq: config.ipqsApiKey,
      }),
    [
      restoreNonce,
      config.upstream,
      config.alerts,
      config.guardEnabled,
      config.guardIntervalSecs,
      config.sentinelIntervalSecs,
      config.minimizeToTray,
      config.launchAtLogin,
      config.startMinimized,
      config.reprobeOnWake,
      config.bypassHeavyDomains,
      config.proxycheckApiKey,
      config.ipqsApiKey,
    ],
  )
  const lastSyncedSigRef = useRef(settingsSignature)
  useEffect(() => {
    if (lastSyncedSigRef.current !== settingsSignature) {
      lastSyncedSigRef.current = settingsSignature
      applyConfigToDraft(config)
    }
  }, [settingsSignature, config, applyConfigToDraft])

  const jumpToSection = (id: SettingsSectionId) => {
    setActiveSection(id)
    if (id === 'dev') setDevToolsOpen(true)
    const el = document.getElementById(`settings-${id}`)
    el?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  const currentAlertsPayload = (): AlertSettings => ({
    enabled: alertsEnabled,
    channel: alertChannel,
    webhookUrl: webhookUrl.trim(),
    onLockPause,
    onUpstreamDown,
    onUpstreamDrift,
    onExpirySoon,
  })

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
      launchAtLogin !== (config.launchAtLogin ?? true) ||
      startMinimized !== (config.startMinimized ?? false) ||
      reprobeOnWake !== (config.reprobeOnWake ?? true) ||
      bypassHeavyDomains !== (config.bypassHeavyDomains ?? true) ||
      proxycheckKey.trim() !== (config.proxycheckApiKey ?? '').trim() ||
      ipqsKey.trim() !== (config.ipqsApiKey ?? '').trim() ||
      alertsEnabled !== config.alerts.enabled ||
      alertChannel !== config.alerts.channel ||
      webhookUrl.trim() !== (config.alerts.webhookUrl ?? '').trim() ||
      onLockPause !== config.alerts.onLockPause ||
      onUpstreamDown !== config.alerts.onUpstreamDown ||
      onUpstreamDrift !== config.alerts.onUpstreamDrift ||
      onExpirySoon !== (config.alerts.onExpirySoon ?? true)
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
    proxycheckKey,
    ipqsKey,
    alertsEnabled,
    alertChannel,
    webhookUrl,
    onLockPause,
    onUpstreamDown,
    onUpstreamDrift,
    onExpirySoon,
  ])

  const handleResetDraft = () => {
    applyConfigToDraft(config)
  }

  const handleSaveAll = async () => {
    const parsedPrimaryPort = Number(pPort)
    const parsedBackupPort = Number(bPort)
    await onSaveSettings({
      guardEnabled,
      guardIntervalSecs: Math.max(1, Number(guardMinutes) || 5) * 60,
      sentinelIntervalSecs: Number(sentinelSecs) || 0,
      minimizeToTray,
      launchAtLogin,
      startMinimized,
      reprobeOnWake,
      bypassHeavyDomains,
      proxycheckApiKey: proxycheckKey.trim(),
      ipqsApiKey: ipqsKey.trim(),
      upstream: {
        autoDetect,
        primary:
          pHost.trim() && parsedPrimaryPort > 0
            ? {
                protocol: pProto,
                host: pHost.trim(),
                port: parsedPrimaryPort,
                username: config.upstream.primary?.username ?? null,
                password: config.upstream.primary?.password ?? null,
              }
            : null,
        backup:
          bHost.trim() && parsedBackupPort > 0
            ? {
                protocol: bProto,
                host: bHost.trim(),
                port: parsedBackupPort,
                username: config.upstream.backup?.username ?? null,
                password: config.upstream.backup?.password ?? null,
              }
            : null,
        alertOnRegionChange: alertRegion,
        expectedCountryCode: config.upstream.expectedCountryCode ?? null,
      },
      alerts: currentAlertsPayload(),
    })
  }

  const mcpServerScript = state.runtimePaths?.mcpServerPath
  const cliScript = state.runtimePaths?.cliBinPath
  const firstActiveLine = config.lines.find((l) => l.enabled) ?? config.lines[0]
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
    ? `# PowerShell (${firstActiveLine.name} :${firstActiveLine.localPort})\n$env:HTTP_PROXY='http://127.0.0.1:${firstActiveLine.localPort}'; $env:HTTPS_PROXY='http://127.0.0.1:${firstActiveLine.localPort}'; $env:ALL_PROXY='socks5h://127.0.0.1:${firstActiveLine.localPort}'; $env:NO_PROXY='127.0.0.1,localhost'`
    : `# 请先在「固定 IP 池」添加一条固定专线`

  const gitProxySnippet = firstActiveLine
    ? `git config --local http.proxy http://127.0.0.1:${firstActiveLine.localPort}`
    : `git config --local http.proxy http://127.0.0.1:18101`

  const secretModeLabel =
    state.runtimePaths?.secretStorageMode === 'windows-dpapi'
      ? bi('系统级本机加密保存（Windows DPAPI）', 'Windows DPAPI At-Rest Encryption')
      : bi('本机密钥加密保存（AES-256-GCM）', 'Local AES-256-GCM At-Rest Encryption')

  const navItems: { id: SettingsSectionId; label: string; icon: React.ReactNode }[] = [
    { id: 'upstream', label: bi('本机上网通道', 'Local Gateway'), icon: <Radio size={14} /> },
    { id: 'alerts', label: bi('远程异常推送', 'Remote Alerts'), icon: <BellRing size={14} /> },
    {
      id: 'daemon',
      label: bi('常驻守护与外观', 'Daemon & Theme'),
      icon: <SlidersHorizontal size={14} />,
    },
    { id: 'backup', label: bi('加密备份与迁移', 'Encrypted Backup'), icon: <KeyRound size={14} /> },
    { id: 'dev', label: bi('开发者接入', 'Developer Tools'), icon: <Terminal size={14} /> },
    { id: 'security', label: bi('安全与纯净承诺', 'Security & Clean-Room'), icon: <Shield size={14} /> },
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
                      `严格只读，永不改写系统代理 · 当前嗅探到 ${upstreamHealth.detectedOsProxy.endpoint.protocol}://${upstreamHealth.detectedOsProxy.endpoint.host}:${upstreamHealth.detectedOsProxy.endpoint.port}`,
                      `Strictly read-only · Detected ${upstreamHealth.detectedOsProxy.endpoint.protocol}://${upstreamHealth.detectedOsProxy.endpoint.host}:${upstreamHealth.detectedOsProxy.endpoint.port}`,
                    )
                  : bi('只读读取系统当前代理端口，绝不改写系统代理、DNS 或路由表', 'Read-only OS proxy sniffing; never modifies system proxy, DNS or routes')
              }
              checked={autoDetect}
              onChange={setAutoDetect}
            />

            <div className="gh-box-body" style={{ borderBottom: '1px solid var(--gh-border-muted)' }}>
              <div className="field-row">
                <div className="field">
                  <label>{bi('主上网通道（兜底或手动指定）', 'Primary Local Proxy')}</label>
                  <div style={{ display: 'grid', gridTemplateColumns: '92px 1fr 84px', gap: 6 }}>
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
                      value={pHost}
                      onChange={(e) => setPHost(e.target.value)}
                      placeholder="127.0.0.1"
                    />
                    <input
                      className="input mono"
                      value={pPort}
                      onChange={(e) => setPPort(e.target.value)}
                      placeholder="7897"
                    />
                  </div>
                </div>

                <div className="field">
                  <label>{bi('备用上网通道（主通道断开自动无缝接管）', 'Backup Local Proxy (Auto-Failover)')}</label>
                  <div style={{ display: 'grid', gridTemplateColumns: '92px 1fr 84px', gap: 6 }}>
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
                      value={bHost}
                      onChange={(e) => setBHost(e.target.value)}
                      placeholder="127.0.0.1"
                    />
                    <input
                      className="input mono"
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

          {/* 2. Remote Webhook Alerts */}
          <section id="settings-alerts" className="gh-box">
            <div className="gh-box-header">
              <h3 className="gh-box-title">
                <BellRing size={14} color="var(--gh-accent)" />
                {bi('远程设备异常推送（飞书 / 钉钉 / 企业微信 / Webhook）', 'Remote Anomaly Alerts')}
              </h3>
              <span className="gh-label gh-label-ok">
                {bi('仅推送状态元数据 · 零凭据上传', 'Metadata Only · Zero Secrets')}
              </span>
            </div>

            <SwitchRow
              title={bi('启用远程异常通知', 'Enable remote anomaly alerts')}
              desc={bi('离开电脑也能秒收固定 IP 漂移断网、每日流量超额熔断与到期提醒', 'Receive instant drift Kill-Switch, traffic budget & expiry reminders remotely')}
              checked={alertsEnabled}
              onChange={setAlertsEnabled}
            />

            <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
              <div style={{ display: 'grid', gridTemplateColumns: '166px minmax(0,1fr) auto', gap: 8 }}>
                <select
                  className="select"
                  value={alertChannel}
                  onChange={(e) => setAlertChannel(e.target.value as AlertChannelKind)}
                >
                  <option value="feishu">{bi('飞书群机器人', 'Feishu Bot')}</option>
                  <option value="dingtalk">{bi('钉钉群机器人', 'DingTalk Bot')}</option>
                  <option value="wecom">{bi('企业微信机器人', 'WeCom Bot')}</option>
                  <option value="genericWebhook">{bi('通用 JSON Webhook', 'Generic Webhook')}</option>
                </select>
                <input
                  className="input mono"
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy !== null || !webhookUrl.trim()}
                  onClick={() => onTestWebhook(currentAlertsPayload())}
                >
                  <Send size={12} />
                  {busy === 'testWebhook' ? bi('发送中…', 'Sending…') : bi('发送测试', 'Test')}
                </button>
              </div>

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
          </section>

          {/* 4. Encrypted Backup */}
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
                        void onImportBackup(importJson, backupPass).then(() => {
                          setImportJson('')
                          setImportOpen(false)
                          setRestoreNonce((n) => n + 1)
                        })
                      }
                    >
                      {bi('解密并恢复配置', 'Decrypt & Restore')}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* 5. Collapsible Developer Tools */}
          <section id="settings-dev" className="gh-box">
            <div className="gh-box-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h3 className="gh-box-title">
                  <Terminal size={14} color="var(--gh-accent)" />
                  {bi('高级与开发者工具（MCP / anchor CLI / 终端变量 / 诊断）', 'Advanced & Developer Tools')}
                </h3>
                <span className="gh-label">{bi('开发者按需展开', 'Optional')}</span>
              </div>
              <div className="row-actions" style={{ gap: 6 }}>
                <button type="button" className="btn btn-sm" onClick={onCopyDiagnostic}>
                  <FileText size={12} />
                  {bi('复制脱敏诊断报告', 'Diagnostics')}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  aria-expanded={devToolsOpen}
                  onClick={() => setDevToolsOpen((v) => !v)}
                >
                  {devToolsOpen ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                  {devToolsOpen ? bi('收起', 'Collapse') : bi('展开接入', 'Expand')}
                </button>
              </div>
            </div>

            {devToolsOpen && (
              <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="muted">
                  {bi(
                    '接入 Claude Code / Cursor MCP 只读查出口，或使用 anchor run -- claude 自动读取 .anchor-ip.yaml 并在执行前做 Fail-Closed 防漂移核验。',
                    'Connect Claude Code / Cursor via read-only MCP, or run `anchor run -- claude` for Fail-Closed project CLI routing.',
                  )}
                </div>
                <div className="row-actions" style={{ gap: 6 }}>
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
                  Local API: http://127.0.0.1:{apiPort}
                  {mcpServerScript ? ` · MCP: ${mcpServerScript}` : ''}
                </div>

                <div
                  style={{
                    marginTop: 4,
                    marginLeft: -16,
                    marginRight: -16,
                    borderTop: '1px solid var(--gh-border-muted)',
                  }}
                >
                  <SwitchRow
                    title={bi('自动省流排除系统 / 浏览器大文件更新域', 'Auto-bypass OS & browser update domains')}
                    desc={bi('PAC 自动直连 gvt1 / windowsupdate / Apple 更新域，不浪费按量住宅流量', 'Routes heavy OS/Chrome updater hosts direct in PAC to save residential traffic')}
                    checked={bypassHeavyDomains}
                    onChange={setBypassHeavyDomains}
                  />
                </div>

                <div style={{ paddingTop: 4 }}>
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
              </div>
            )}
          </section>

          {/* 6. Clean-Room Security Commitment */}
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
                {bi('AnchorIP Studio 架构安全与纯净承诺', 'AnchorIP Studio Clean-Room Architecture')}
              </h3>
              <span className="gh-label gh-label-ok">{secretModeLabel}</span>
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
            <button type="button" className="btn btn-sm" onClick={handleResetDraft}>
              <RotateCcw size={12} />
              {bi('放弃修改', 'Discard')}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy !== null}
              onClick={() => void handleSaveAll()}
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
