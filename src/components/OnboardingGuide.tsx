import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Compass,
  Copy,
  Eye,
  EyeOff,
  Globe,
  Layers,
  Play,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Store,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import {
  evaluateSitePresetStatus,
  SITE_ROUTING_PRESETS,
  type SiteRoutingPreset,
} from '../data/routing-presets'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from '../data/geo-places'
import { BrandIcon, WORKSPACE_PRESETS } from '../data/workspace-presets'
import type {
  ChainMode,
  DashboardState,
  FixedLineConfig,
  ProbeReport,
  ProxyProtocol,
  WorkspaceConfig,
} from '../types'
import { meetsLineProtection } from '../utils/line-verification'
import { ChainModePicker, parseQuickProxy, recommendChainMode } from './ChainModePicker'
import { ExtensionStoreInstallBar, type ExtensionStoreBrowser } from './ExtensionStoreInstallBar'

const QUICK_SCENARIO_IDS = ['claude-web', 'chatgpt', 'gemini', 'tiktok', 'amazon', 'stripe']
const QUICK_SITE_IDS = ['site-chatgpt', 'site-claude', 'site-gemini', 'site-tiktok', 'site-amazon', 'site-stripe']

export function OnboardingGuide({
  state,
  bi,
  busy,
  masked = false,
  canDismiss,
  onDismiss,
  onCheckUpstream,
  onCreateAndProbeLine,
  onCreateWorkspace,
  onLaunchWorkspace,
  onBatchUpsertPacRules,
  onBatchDeletePacRules,
  onToggleLaunchAtLogin,
  onCopyText,
  onGoProviders,
  onGoRoutingSites,
  onGoLines,
  onStartBrowserPairing,
  onInstallFromStore,
  onGoAiApps,
}: {
  state: DashboardState
  bi: (zh: string, en: string) => string
  busy: string | null
  masked?: boolean
  canDismiss: boolean
  onDismiss: () => void
  onCheckUpstream: () => void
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
  onGoProviders: () => void
  onGoRoutingSites: () => void
  onGoLines: () => void
  onStartBrowserPairing?: () => void
  onInstallFromStore?: (kind: ExtensionStoreBrowser, viaFixedLine?: boolean) => void
  onGoAiApps?: () => void
}) {
  const { upstreamHealth, config, probes, browsers } = state
  const upstreamOk = Boolean(upstreamHealth?.reachable)

  const activePoolLines = useMemo(
    () => config.lines.filter((l) => !l.standby && l.localPort > 0),
    [config.lines],
  )

  const [step, setStep] = useState<1 | 2 | 3>(() =>
    config.lines.some((l) => !l.standby && l.localPort > 0) ? 3 : 1,
  )
  const [step3Mode, setStep3Mode] = useState<'sites' | 'browser'>('sites')
  const [rawProxy, setRawProxy] = useState('')
  const [lineName, setLineName] = useState('')
  const [chainMode, setChainMode] = useState<ChainMode>(() => recommendChainMode(upstreamOk, null))
  const [chainTouched, setChainTouched] = useState(false)
  const [autoLock, setAutoLock] = useState(true)
  const [enableAutostartOnSave, setEnableAutostartOnSave] = useState(true)
  const [jumpProto, setJumpProto] = useState<ProxyProtocol>('socks5')
  const [jumpHost, setJumpHost] = useState('')
  const [jumpPort, setJumpPort] = useState('1080')
  const [jumpUser, setJumpUser] = useState('')
  const [jumpPass, setJumpPass] = useState('')
  const [createdLineId, setCreatedLineId] = useState<string | null>(null)
  const [createdWsId, setCreatedWsId] = useState<string | null>(null)
  const [step2Issue, setStep2Issue] = useState<string | null>(null)

  // Standalone step-by-step IP / Port / Credentials dialog state for beginners
  const [manualDialogOpen, setManualDialogOpen] = useState(false)
  const [mProto, setMProto] = useState<ProxyProtocol>('socks5')
  const [mHost, setMHost] = useState('')
  const [mPort, setMPort] = useState('12321')
  const [mUser, setMUser] = useState('')
  const [mPass, setMPass] = useState('')
  const [mName, setMName] = useState('')
  const [showMPass, setShowMPass] = useState(false)

  const parsed = useMemo(() => parseQuickProxy(rawProxy), [rawProxy])

  const openManualDialog = () => {
    setMProto(parsed?.protocol ?? 'socks5')
    setMHost(parsed?.host ?? '')
    setMPort(parsed?.port ?? '12321')
    setMUser(parsed?.username ?? '')
    setMPass(parsed?.password ?? '')
    setMName(lineName || parsed?.label || '')
    setShowMPass(false)
    setManualDialogOpen(true)
  }

  const handleManualHostInput = (val: string) => {
    // Smart guard: if a beginner pastes a full `ip:port:user:pass` string into the IP field, split it automatically
    const maybeFull = val.includes(':') ? parseQuickProxy(val) : null
    if (maybeFull) {
      setMProto(maybeFull.protocol)
      setMHost(maybeFull.host)
      setMPort(maybeFull.port)
      setMUser(maybeFull.username)
      setMPass(maybeFull.password)
      if (maybeFull.label && !mName.trim()) setMName(maybeFull.label)
      return
    }
    setMHost(val)
  }

  const manualPortNum = Number(mPort.trim())
  const manualFormValid =
    Boolean(mHost.trim()) &&
    Number.isInteger(manualPortNum) &&
    manualPortNum > 0 &&
    manualPortNum <= 65535

  const handleApplyManualDialog = () => {
    if (!manualFormValid) return
    const cleanHost = mHost.trim().replace(/^\[|\]$/g, '')
    const hostPart = cleanHost.includes(':') ? `[${cleanHost}]` : cleanHost
    const cleanUser = mUser.trim()
    const cleanPass = mPass.trim()
    const authPart =
      cleanUser || cleanPass
        ? `${encodeURIComponent(cleanUser)}:${encodeURIComponent(cleanPass)}@`
        : ''
    setRawProxy(`${mProto}://${authPart}${hostPart}:${manualPortNum}`)
    if (mName.trim()) {
      setLineName(mName.trim())
    }
    setManualDialogOpen(false)
  }
  const hasAuth = parsed ? Boolean(parsed.username || parsed.password) : null
  const recommended = useMemo(
    () => recommendChainMode(upstreamOk, hasAuth),
    [upstreamOk, hasAuth],
  )

  useEffect(() => {
    if (!chainTouched) setChainMode(recommended)
  }, [recommended, chainTouched])

  const activeLine = createdLineId
    ? activePoolLines.find((l) => l.id === createdLineId)
    : activePoolLines[0]
  const activeProbe = activeLine ? probes[activeLine.id] : undefined
  const probeIssue = Boolean(activeLine && !meetsLineProtection(activeLine, activeProbe))
  const activeWs = activeLine && config.workspaces.find((w) =>
    w.kind === 'browser' && w.lineId === activeLine.id && (!createdWsId || w.id === createdWsId),
  )

  const quickPresets = useMemo(
    () =>
      QUICK_SCENARIO_IDS.map((id) => WORKSPACE_PRESETS.find((p) => p.id === id)).filter(
        (p): p is NonNullable<typeof p> => Boolean(p),
      ),
    [],
  )

  const quickSites = useMemo(
    () =>
      QUICK_SITE_IDS.map((id) => SITE_ROUTING_PRESETS.find((p) => p.id === id)).filter(
        (p): p is SiteRoutingPreset => Boolean(p),
      ),
    [],
  )

  const pacByDomain = useMemo(
    () =>
      new Map(
        config.pacRules
          .filter((r) => r.enabled)
          .map((r) => [r.domain.trim().toLowerCase(), r] as const),
      ),
    [config.pacRules],
  )

  const configuredDomains = useMemo(
    () => new Set(config.pacRules.map((r) => r.domain.trim().toLowerCase())),
    [config.pacRules],
  )
  const handleToggleQuickSite = async (site: SiteRoutingPreset) => {
    if (!activeLine) return
    const status = evaluateSitePresetStatus(site, pacByDomain, activeLine.id)
    if (status.state === 'checked') {
      await onBatchDeletePacRules(site.domains, bi(site.nameZh, site.nameEn), site.id)
    } else {
      const missing = site.domains.filter((d) => !configuredDomains.has(d.toLowerCase()))
      const complete = missing.length > 0 && missing.length < site.domains.length
      await onBatchUpsertPacRules(
        complete ? missing : site.domains,
        activeLine.id,
        bi(site.nameZh, site.nameEn),
        complete,
        site.id,
      )
    }
  }

  const jumpValid = chainMode !== 'jumpChain' || (Boolean(jumpHost.trim()) && Number(jumpPort) > 0)

  const handleStep2Submit = async () => {
    if (!parsed || !jumpValid) return
    setStep2Issue(null)
    const existingDraft =
      createdLineId ? config.lines.find((l) => l.id === createdLineId) : undefined
    if (createdLineId && !existingDraft) {
      setStep2Issue(bi('未找到刚保存的专线，请在固定 IP 池检查。', 'Saved line not found. Check the Fixed IP Pool.'))
      return
    }
    const res = await onCreateAndProbeLine({
      ...(existingDraft ?? {}),
      id: existingDraft?.id ?? '',
      name:
        lineName.trim() ||
        existingDraft?.name ||
        parsed.label ||
        bi('主力固定 IP 01', 'Primary Fixed IP 01'),
      regionTag: existingDraft?.regionTag ?? '',
      localPort: existingDraft?.localPort ?? 0,
      enabled: true,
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
        protocol: parsed.protocol,
        host: parsed.host,
        port: Number(parsed.port),
        username: parsed.username || null,
        password: parsed.password || null,
      },
      lanShare: existingDraft?.lanShare ?? false,
      lanUsername: existingDraft?.lanUsername ?? null,
      lanPassword: existingDraft?.lanPassword ?? null,
      protectionMode: existingDraft?.protectionMode ?? (autoLock ? 'exactIpLock' : 'alertOnly'),
      lockedIp: existingDraft?.lockedIp ?? null,
      lockedCountryCode: existingDraft?.lockedCountryCode ?? null,
      providerName: existingDraft?.providerName ?? null,
      expiresAt: existingDraft?.expiresAt ?? null,
      monthlyCostUsd: existingDraft?.monthlyCostUsd ?? null,
      note: existingDraft?.note ?? '',
    })
    if (res?.line) {
      setCreatedLineId(res.line.id)
      const rep = res.report
      if (meetsLineProtection(res.line, rep)) {
        setStep2Issue(null)
        if (enableAutostartOnSave && !config.launchAtLogin && onToggleLaunchAtLogin) {
          try {
            await onToggleLaunchAtLogin(true)
          } catch {
            // Never block onboarding completion if OS autostart registration is declined
          }
        }
        setStep(3)
      } else {
        setStep2Issue(
          rep?.lockMessage ||
            rep?.error ||
            (rep?.ok && !rep.dualSourceMatch && !rep.rotationDetected
              ? bi(
                  '专线已保存，尚未完成多源核验。请重试后再启用锁定。',
                  'Line saved. Retest to confirm the exit with multiple sources before locking.',
                )
              : bi(
                  '当前代理尚未连通或未通过静态出口核验：请核对连接方式（国内网络请选常规两跳）与账号密码后重新点击验货锁定。',
                  'Verification failed — check connection mode and proxy credentials, then retry.',
                )),
        )
      }
    }
  }

  const handleQuickScenario = async (preset: (typeof quickPresets)[number]) => {
    if (!activeLine) return
    const ws = await onCreateWorkspace({
      id: '',
      name: bi(preset.nameZh, preset.nameEn),
      kind: 'browser',
      lineId: activeLine.id,
      presetId: preset.id,
      category: preset.category,
      browser: preset.defaultBrowser ?? browsers[0]?.kind ?? 'chrome',
      startupUrls: preset.startupUrls,
      projectDir: null,
      appCommand: null,
      preflightCheck: true,
      blockWebrtcLeak: true,
      alignTimezoneLang: true,
      createdAt: new Date().toISOString(),
    })
    if (ws) setCreatedWsId(ws.id)
  }

  return (
    <div className="onboarding-card">
      <div className="card-header" style={{ marginBottom: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
          <div
            style={{
              width: 30,
              height: 30,
              borderRadius: 8,
              background: 'var(--accent)',
              color: '#fff',
              display: 'grid',
              placeItems: 'center',
              flexShrink: 0,
            }}
          >
            <Compass size={16} />
          </div>
          <div>
            <h3 className="card-title" style={{ fontSize: 15.5 }}>
              {bi('60 秒快速上手 · 配好你的第一条固定住宅 IP', '60-Second Quick Start · Set Up Your First Fixed IP')}
            </h3>
            <div className="muted" style={{ fontSize: 12 }}>
              {bi(
                '不需要改系统代理，也不用折腾复杂配置，按下面 3 步就能打开隔离防串号浏览器。',
                'No system proxy changes needed — follow 3 quick steps to launch an isolated fixed-IP browser.',
              )}
            </div>
          </div>
        </div>
        <div className="row-actions">
          <button type="button" className="btn btn-sm" onClick={onGoLines}>
            {bi('已有经验，直接去管理专线', 'Skip to Lines')}
          </button>
          {canDismiss && (
            <button type="button" className="btn btn-sm" onClick={onDismiss} title={bi('收起引导', 'Close guide')}>
              <X size={13} />
            </button>
          )}
        </div>
      </div>

      {/* 3-Step Indicator */}
      <div className="onboarding-steps">
        {(
          [
            [1, bi('1. 确认网络环境', '1. Check Network')],
            [2, bi('2. 粘贴并锁定固定 IP', '2. Paste & Lock IP')],
            [3, bi('3. 勾选网站或开隔离浏览器', '3. Tick Sites or Launch Browser')],
          ] as const
        ).map(([num, label]) => (
          <button
            key={num}
            type="button"
            className={`onboarding-step ${step === num ? 'active' : step > num ? 'done' : ''}`}
            onClick={() => {
              if (num === 3 && (!activeLine || (createdLineId && probeIssue))) return
              setStep(num)
            }}
          >
            {step > num ? <CheckCircle2 size={13} /> : <span className="step-dot">{num}</span>}
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* Step 1: Network Environment */}
      {step === 1 && (
        <div className="onboarding-body">
          {upstreamOk ? (
            <div
              style={{
                background: 'var(--emerald-soft)',
                border: '1px solid color-mix(in srgb, var(--emerald) 35%, var(--border))',
                borderRadius: 10,
                padding: '12px 14px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 12,
                flexWrap: 'wrap',
              }}
            >
              <div>
                <div style={{ fontWeight: 700, color: 'var(--emerald)', display: 'flex', alignItems: 'center', gap: 6 }}>
                  <CheckCircle2 size={15} />
                  {bi('已自动发现你的本机上网通道，可直接免服务器使用！', 'Local network gateway detected — ready for No-VPS 2-Hop!')}
                </div>
                <div className="muted" style={{ marginTop: 4 }}>
                  {bi(
                    `当前只读识别到本机代理端口（${upstreamHealth?.country ?? upstreamHealth?.countryCode ?? '在线'} · 延迟 ${upstreamHealth?.latencyMs ?? 0}ms）。接下来只需粘贴带账号密码的静态住宅 IP，系统会自动走「常规两跳」，不需要额外买跳板服务器。`,
                    `Detected local proxy (${upstreamHealth?.countryCode ?? 'OK'}, ${upstreamHealth?.latencyMs ?? 0}ms). Just paste a username/password residential IP next.`,
                  )}
                </div>
              </div>
              <button type="button" className="btn btn-primary" onClick={() => setStep(2)}>
                {bi('下一步：添加我的第一条固定 IP', 'Next: Add First Fixed IP')}
                <ArrowRight size={14} />
              </button>
            </div>
          ) : (
            <div
              style={{
                background: 'var(--surface)',
                border: '1px solid var(--border)',
                borderRadius: 10,
                padding: '12px 14px',
                display: 'flex',
                flexDirection: 'column',
                gap: 10,
              }}
            >
              <div style={{ fontWeight: 700 }}>
                {bi('当前未检测到本机上网通道（两种常见情况，按需任选其一）：', 'No local proxy detected yet — pick whichever fits your network:')}
              </div>
              <div className="grid-2">
                <div style={{ background: 'var(--surface-subtle)', borderRadius: 9, padding: '10px 12px' }}>
                  <div style={{ fontWeight: 700, fontSize: 13 }}>
                    {bi('情况 A · 国内网络（常用）', 'Case A · Using Local Proxy Tool')}
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                    {bi(
                      '先打开你平时使用的上网工具，然后点右侧「重新检测」。AnchorIP 仅只读借用它作为第一跳，绝不改你的系统代理。',
                      'Start your regular local proxy first, then click Re-Detect. AnchorIP only reads its port without modifying system settings.',
                    )}
                  </div>
                </div>
                <div style={{ background: 'var(--surface-subtle)', borderRadius: 9, padding: '10px 12px' }}>
                  <div style={{ fontWeight: 700, fontSize: 13 }}>
                    {bi('情况 B · 海外 / 可直连住宅 IP', 'Case B · Overseas / Direct Proxy')}
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                    {bi(
                      '如果你身在海外，或所购静态住宅 IP 可以直接连通，不需要本机上游通道，直接点「下一步」选「直连模式」即可。',
                      'If your static residential IP is directly reachable, skip this check and choose Direct Mode in Step 2.',
                    )}
                  </div>
                </div>
              </div>
              <div className="row-actions" style={{ justifyContent: 'space-between' }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy !== null}
                  onClick={onCheckUpstream}
                >
                  <RefreshCw size={13} />
                  {busy === 'upstream' ? bi('检测中…', 'Detecting…') : bi('重新检测本机通道', 'Re-Detect Local Proxy')}
                </button>
                <button type="button" className="btn btn-primary btn-sm" onClick={() => setStep(2)}>
                  {bi('下一步：粘贴固定住宅 IP', 'Next: Paste Residential IP')}
                  <ArrowRight size={13} />
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Step 2: Paste First Residential IP + Standalone Separate Fields Dialog + 3 Plain Connection Cards */}
      {step === 2 && (
        <div className="onboarding-body">
          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto 195px', gap: 10, alignItems: 'end' }}>
            <div className="field">
              <label>{bi('方式一：直接粘贴整串静态住宅 IP 地址（自动识别格式）', 'Option 1: Paste Full Static Residential Proxy String')}</label>
              <input
                className="input mono"
                value={rawProxy}
                onChange={(e) => setRawProxy(e.target.value)}
                placeholder={bi(
                  'socks5://user:pass@203.0.113.18:12321 或 ip:port:user:pass',
                  'socks5://user:pass@203.0.113.18:12321 or ip:port:user:pass',
                )}
              />
            </div>
            <button
              type="button"
              className="btn btn-accent"
              style={{ minHeight: 30 }}
              onClick={openManualDialog}
            >
              <SlidersHorizontal size={13} />
              {bi('分项填写 IP / 账号密码', 'Fill IP & Auth Separately')}
            </button>
            <div className="field">
              <label>{bi('起个好记的名字（可选）', 'Friendly Name (optional)')}</label>
              <input
                className="input"
                value={lineName}
                onChange={(e) => setLineName(e.target.value)}
                placeholder={bi('例如：美国主力 01', 'e.g. US Primary 01')}
              />
            </div>
          </div>

          {rawProxy.trim() ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              {parsed ? (
                <>
                  <span className="pill pill-ok">
                    <CheckCircle2 size={11} />
                    {bi(
                      `已识别：${parsed.protocol.toUpperCase()} · IP ${maskIpDisplay(parsed.host, masked)} · 端口 ${masked ? '••••' : parsed.port} · ${parsed.username ? `账号 ${parsed.username}` : '无账密（白名单型）'}`,
                      `Parsed: ${parsed.protocol.toUpperCase()} · ${maskIpDisplay(parsed.host, masked)}:${masked ? '••••' : parsed.port} · ${parsed.username ? `user ${parsed.username}` : 'no auth (whitelist)'}`,
                    )}
                  </span>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={openManualDialog}
                  >
                    {bi('打开对话框逐项修改', 'Edit in separate fields')}
                  </button>
                </>
              ) : (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="pill pill-error">
                    {bi(
                      '格式未识别：可点右侧「分项填写 IP / 账号密码」逐格输入',
                      'Unrecognized string — click "Fill IP & Auth Separately" to enter step by step',
                    )}
                  </span>
                  <button type="button" className="btn btn-sm" onClick={openManualDialog}>
                    {bi('打开分项填写对话框', 'Open Separate Fields Dialog')}
                  </button>
                </div>
              )}
            </div>
          ) : (
            <div className="muted" style={{ fontSize: 12 }}>
              {bi(
                '提示：如果服务商后台给出的是分开的 IP、端口、用户名、密码，看不懂整串格式，请直接点击上方「分项填写 IP / 账号密码」。',
                'Tip: If your provider gives separate IP, Port, Username, and Password fields, click "Fill IP & Auth Separately" above.',
              )}
            </div>
          )}

          <div className="field">
            <label>{bi('选择连接方式（看你是否在国内、以及 IP 有没有账号密码）', 'Choose Connection Mode')}</label>
            <ChainModePicker
              value={chainMode}
              onChange={(m) => {
                setChainTouched(true)
                setChainMode(m)
              }}
              recommended={recommended}
              bi={bi}
            />
          </div>

          {chainMode === 'jumpChain' && (
            <div
              style={{
                border: '1px solid color-mix(in srgb, var(--accent) 40%, var(--border))',
                background: 'var(--surface)',
                borderRadius: 9,
                padding: '10px 12px',
                display: 'grid',
                gridTemplateColumns: '95px 1fr 84px 1fr 1fr',
                gap: 8,
              }}
            >
              <select className="select" value={jumpProto} onChange={(e) => setJumpProto(e.target.value as ProxyProtocol)}>
                <option value="socks5">SOCKS5</option>
                <option value="http">HTTP</option>
              </select>
              <input className="input mono" value={jumpHost} onChange={(e) => setJumpHost(e.target.value)} placeholder={bi('跳板机 IP', 'Jump Host')} />
              <input className="input mono" value={jumpPort} onChange={(e) => setJumpPort(e.target.value)} placeholder="1080" />
              <input className="input mono" value={jumpUser} onChange={(e) => setJumpUser(e.target.value)} placeholder={bi('跳板账号(可选)', 'User (opt)')} />
              <input className="input mono" type="password" value={jumpPass} onChange={(e) => setJumpPass(e.target.value)} placeholder={bi('跳板密码(可选)', 'Pass (opt)')} />
            </div>
          )}

          {step2Issue && (
            <div
              style={{
                background: 'var(--gh-danger-bg)',
                border: '1px solid var(--gh-danger-border)',
                color: 'var(--gh-danger-fg)',
                borderRadius: 8,
                padding: '9px 12px',
                fontSize: 12,
                display: 'flex',
                alignItems: 'center',
                gap: 8,
              }}
            >
              <AlertTriangle size={14} style={{ flexShrink: 0 }} />
              <span>{maskFreeTextIpsAndPorts(step2Issue, masked)}</span>
            </div>
          )}

          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              {createdLineId ? (
                <span className="muted">
                  {bi('重试将保留已保存的保护模式，可在固定 IP 池调整。', 'Retry keeps the saved protection mode. Change it in the Fixed IP Pool.')}
                </span>
              ) : (
                <label style={{ display: 'flex', alignItems: 'center', gap: 7, cursor: 'pointer', fontSize: 12.5 }}>
                  <input type="checkbox" checked={autoLock} onChange={(e) => setAutoLock(e.target.checked)} />
                  <strong>{bi('添加后立即检测真伪，并自动开启「IP 变动断网保护」', 'Verify immediately & auto-enable IP Drift Kill-Switch')}</strong>
                </label>
              )}
              {!config.launchAtLogin && onToggleLaunchAtLogin && (
                <label style={{ display: 'flex', alignItems: 'center', gap: 7, cursor: 'pointer', fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={enableAutostartOnSave}
                    onChange={(e) => setEnableAutostartOnSave(e.target.checked)}
                  />
                  <span className="muted">
                    {bi(
                      '同时开启「开机自动守护」（重启电脑后自动拉起固定 IP 端口，可随时在设置中关闭）',
                      'Also enable Launch at Login (auto-restores fixed-IP ports after reboot; toggle anytime in Settings)',
                    )}
                  </span>
                </label>
              )}
              <button
                type="button"
                className="btn btn-sm"
                style={{ alignSelf: 'flex-start', border: 'none', background: 'transparent', color: 'var(--accent)', padding: 0 }}
                onClick={onGoProviders}
              >
                <Store size={12} />
                {bi('还没有静态住宅 IP？点此查看精选服务商（支持支付宝 / 微信）→', 'Need a static residential IP? View recommended providers →')}
              </button>
            </div>

            <div className="row-actions">
              <button type="button" className="btn btn-sm" onClick={() => setStep(1)}>
                {bi('上一步', 'Back')}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy !== null || !parsed || !jumpValid}
                onClick={() => void handleStep2Submit()}
              >
                <ShieldCheck size={14} />
                {busy ? bi('保存并验货中…', 'Verifying…') : bi('保存并立即验货锁定', 'Save, Verify & Lock')}
              </button>
            </div>
          </div>

          {/* Standalone Separate-Fields Dialog for Beginners */}
          {manualDialogOpen && (
            <div
              className="gh-modal-backdrop"
              role="dialog"
              aria-modal="true"
              aria-label={bi('分项填写固定住宅 IP 信息', 'Enter Fixed Residential IP Details')}
              onClick={() => setManualDialogOpen(false)}
            >
              <div
                className="gh-modal"
                style={{ width: 'min(490px, 94vw)' }}
                onClick={(e) => e.stopPropagation()}
              >
                <div className="gh-modal-header">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <SlidersHorizontal size={14} color="var(--gh-accent)" />
                    <strong style={{ fontSize: 14 }}>
                      {bi('分项填写固定住宅 IP（照着商家后台逐项填）', 'Enter Fixed Residential IP Step by Step')}
                    </strong>
                  </div>
                  <button
                    type="button"
                    className="star-close-btn"
                    onClick={() => setManualDialogOpen(false)}
                    aria-label={bi('关闭', 'Close')}
                  >
                    <X size={14} />
                  </button>
                </div>

                <div className="gh-modal-body" style={{ gap: 11 }}>
                  <div className="muted" style={{ fontSize: 12 }}>
                    {bi(
                      '打开你购买静态住宅 IP 的服务商后台，把对应的 IP、端口、账号、密码逐格复制到下面即可：',
                      'Copy the IP address, port, username, and password from your proxy provider dashboard into each box below:',
                    )}
                  </div>

                  <div className="field-row">
                    <div className="field">
                      <label>{bi('代理协议类型', 'Proxy Protocol')}</label>
                      <select
                        className="select"
                        value={mProto}
                        onChange={(e) => setMProto(e.target.value as ProxyProtocol)}
                      >
                        <option value="socks5">{bi('SOCKS5（推荐 · 兼容性最好）', 'SOCKS5 (Recommended)')}</option>
                        <option value="http">{bi('HTTP / HTTPS', 'HTTP / HTTPS')}</option>
                      </select>
                    </div>
                    <div className="field">
                      <label>{bi('起个好记的名字（选填）', 'Friendly Name (optional)')}</label>
                      <input
                        className="input"
                        value={mName}
                        onChange={(e) => setMName(e.target.value)}
                        placeholder={bi('例如：美国主力 01', 'e.g. US Primary 01')}
                      />
                    </div>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) 130px', gap: 10 }}>
                    <div className="field">
                      <label>{bi('服务器 IP 地址（或主机域名） *', 'Server IP / Host *')}</label>
                      <input
                        className="input mono"
                        autoFocus
                        value={mHost}
                        onChange={(e) => handleManualHostInput(e.target.value)}
                        placeholder={bi('例如 203.0.113.18', 'e.g. 203.0.113.18')}
                      />
                    </div>
                    <div className="field">
                      <label>{bi('端口号 *', 'Port *')}</label>
                      <input
                        className="input mono"
                        value={mPort}
                        onChange={(e) => setMPort(e.target.value.replace(/\s+/g, ''))}
                        placeholder="12321"
                      />
                    </div>
                  </div>

                  <div className="field-row">
                    <div className="field">
                      <label>{bi('代理账号 / 用户名（无则留空）', 'Username (optional)')}</label>
                      <input
                        className="input mono"
                        value={mUser}
                        onChange={(e) => setMUser(e.target.value)}
                        placeholder={bi('商家提供的用户名', 'Proxy username')}
                      />
                    </div>
                    <div className="field">
                      <label>{bi('代理密码（无则留空）', 'Password (optional)')}</label>
                      <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
                        <input
                          className="input mono"
                          style={{ paddingRight: 32 }}
                          type={showMPass && !masked ? 'text' : 'password'}
                          value={mPass}
                          onChange={(e) => setMPass(e.target.value)}
                          placeholder={bi('商家提供的密码', 'Proxy password')}
                        />
                        {!masked && (
                          <button
                            type="button"
                            className="star-close-btn"
                            style={{ position: 'absolute', right: 6 }}
                            onClick={() => setShowMPass((v) => !v)}
                            title={showMPass ? bi('隐藏密码', 'Hide password') : bi('查看明文核对是否填错', 'Show password')}
                          >
                            {showMPass ? <EyeOff size={13} /> : <Eye size={13} />}
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="gh-modal-footer">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setManualDialogOpen(false)}
                  >
                    {bi('取消', 'Cancel')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={!manualFormValid}
                    onClick={handleApplyManualDialog}
                  >
                    <Check size={13} />
                    {bi('确认填入', 'Confirm & Fill')}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Step 3: Equal 2-Choice — Lightweight Website Checklist vs Isolated Anti-Leak Browser */}
      {step === 3 && (
        <div className="onboarding-body">
          {activeLine &&
            (() => {
              return (
                <div
                  style={{
                    background: probeIssue ? 'var(--gh-warn-bg)' : 'var(--emerald-soft)',
                    border: probeIssue
                      ? '1px solid var(--gh-warn-border)'
                      : '1px solid color-mix(in srgb, var(--emerald) 35%, var(--border))',
                    borderRadius: 9,
                    padding: '9px 12px',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 10,
                    flexWrap: 'wrap',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    {probeIssue ? (
                      <AlertTriangle size={15} color="var(--gh-warn-fg)" />
                    ) : (
                      <Sparkles size={15} color="var(--emerald)" />
                    )}
                    <strong>{activeLine.name}</strong>
                    <span className="pill pill-info mono">
                      :{masked ? '••••' : activeLine.localPort}
                    </span>
                    {probeIssue ? (
                      <span className="pill pill-warn">
                        {activeProbe?.rotationDetected
                          ? bi('检出轮换跳变 · 已防漏拦截', 'Rotating Exit · Blocked')
                          : activeProbe?.lockTriggered
                            ? bi('出口变动 · 已防漂移拦截', 'Drift Locked')
                            : activeProbe?.ok
                              ? bi('锁定条件未满足，请复测', 'Lock unconfirmed. Retest.')
                              : bi('待核验连通性', 'Verification pending')}
                      </span>
                    ) : activeProbe?.ok && activeProbe.exitIp ? (
                      <span className="pill pill-ok mono">
                        {maskIpDisplay(activeProbe.exitIp, masked)} · {activeProbe.grade} (
                        {activeProbe.score}
                        {bi('分', 'pt')})
                      </span>
                    ) : (
                      <span className="pill">{bi('已创建本地通道', 'Channel Ready')}</span>
                    )}
                  </div>
                  {probeIssue ? (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => (createdLineId ? setStep(2) : onGoLines())}
                    >
                      {bi('返回上一步排查修改', 'Back to Fix Line')}
                    </button>
                  ) : step3Mode === 'browser' && activeWs ? (
                    <button
                      type="button"
                      className="btn btn-emerald btn-sm"
                      disabled={busy !== null}
                      onClick={() => onLaunchWorkspace(activeWs.id)}
                    >
                      <Play size={12} />
                      {bi(`立即打开「${activeWs.name}」`, `Launch "${activeWs.name}"`)}
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-emerald btn-sm"
                      onClick={() =>
                        onCopyText(
                          `${config.localApiPort || 18199}:${config.apiToken}`,
                          bi(
                            '已复制浏览器助手连接码！粘贴进 Chrome/Edge 插件即可自动生效',
                            'Copied Extension Code',
                          ),
                        )
                      }
                    >
                      <Copy size={12} />
                      {bi('复制浏览器插件连接码', 'Copy Extension Code')}
                    </button>
                  )}
                </div>
              )
            })()}

          {/* Equal 2-Mode Toggle */}
          <div className="grid-2" style={{ gap: 9 }}>
            <button
              type="button"
              className={`chain-card ${step3Mode === 'sites' ? 'selected' : ''}`}
              onClick={() => setStep3Mode('sites')}
            >
              <div className="chain-card-head">
                <strong style={{ fontSize: 13, display: 'flex', alignItems: 'center', gap: 6 }}>
                  <Layers size={14} color="var(--emerald)" />
                  {bi('方式 A · 直接勾选网站 / IP（最轻 · 推荐）', 'Option A · Tick Websites / IPs (Lightest)')}
                </strong>
                <span className="pill pill-ok" style={{ fontSize: 10.5, padding: '1px 6px' }}>
                  {bi('免开额外窗口', 'No Extra Window')}
                </span>
              </div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                {bi('继续用你平时的 Chrome/Edge，只让勾中的网站或 IP 走固定出口，其他网站完全不受影响。', 'Keep using your regular browser; only ticked sites/IPs use your fixed IP.')}
              </div>
            </button>

            <button
              type="button"
              className={`chain-card ${step3Mode === 'browser' ? 'selected' : ''}`}
              onClick={() => setStep3Mode('browser')}
            >
              <div className="chain-card-head">
                <strong style={{ fontSize: 13, display: 'flex', alignItems: 'center', gap: 6 }}>
                  <Globe size={14} color="var(--accent)" />
                  {bi('方式 B · 开独立隔离浏览器（多账号防串号）', 'Option B · Isolated Browser (Multi-Account)')}
                </strong>
              </div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                {bi('为跨境店铺或同平台多账号开独立窗口，自带独立 Cookie、WebRTC 防漏与时区自动对齐。', 'Separate Cookies, WebRTC protection & aligned timezone for multi-store/account setups.')}
              </div>
            </button>
          </div>

          {step3Mode === 'sites' ? (
            <div className="check-wall">
              {quickSites.map((site) => {
                const st = evaluateSitePresetStatus(site, pacByDomain, activeLine?.id)
                const checked = st.state === 'checked'
                const onOther = st.state === 'other-line' || st.state === 'partial'
                const configured = site.domains.filter((d) => configuredDomains.has(d.toLowerCase())).length
                return (
                  <button
                    key={site.id}
                    type="button"
                    role="checkbox"
                    aria-checked={checked}
                    disabled={busy !== null || !activeLine}
                    className={`check-card ${checked ? 'checked' : onOther ? 'other-line' : ''}`}
                    onClick={() => void handleToggleQuickSite(site)}
                  >
                    <span className="check-box">{checked && <Check size={12} strokeWidth={3} />}</span>
                    {site.iconId ? (
                      <BrandIcon presetId={site.iconId} size={16} />
                    ) : (
                      <span className="mono-badge" style={{ background: site.badgeBg, color: site.badgeFg }}>
                        {site.shortCode}
                      </span>
                    )}
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 700, fontSize: 12.5 }}>{bi(site.nameZh, site.nameEn)}</div>
                      <div className="muted" style={{ fontSize: 11 }}>
                        {!checked && configured > 0
                          ? configured < site.domains.length
                            ? bi('仅补缺失域名', 'Add missing only')
                            : bi('点击统一改绑', 'Reassign all')
                          : bi(`${site.domains.length} 个关联域名`, `${site.domains.length} domains`)}
                      </div>
                    </div>
                  </button>
                )
              })}
            </div>
          ) : (
            <div className="preset-grid">
              {quickPresets.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className="preset-card"
                  style={{ cursor: 'pointer', textAlign: 'left' }}
                  disabled={busy !== null || !activeLine}
                  onClick={() => void handleQuickScenario(p)}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
                    <BrandIcon presetId={p.id} size={18} />
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 700, fontSize: 13 }}>{bi(p.nameZh, p.nameEn)}</div>
                      <div className="muted" style={{ fontSize: 11.5 }}>{bi('一键建好隔离浏览器', 'Create isolated browser')}</div>
                    </div>
                  </div>
                  <ArrowRight size={13} color="var(--accent)" />
                </button>
              ))}
            </div>
          )}

          {onToggleLaunchAtLogin && (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
                flexWrap: 'wrap',
                padding: '7px 10px',
                borderRadius: 8,
                background: 'var(--surface-subtle)',
                border: '1px solid var(--border)',
                fontSize: 12,
              }}
            >
              <label style={{ display: 'flex', alignItems: 'center', gap: 7, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  disabled={busy !== null}
                  checked={Boolean(config.launchAtLogin)}
                  onChange={(e) => void onToggleLaunchAtLogin(e.target.checked)}
                />
                <span>
                  {config.launchAtLogin
                    ? bi('已开启开机自动守护（重启电脑后固定 IP 端口池自动恢复）', 'Launch at login enabled (fixed-IP pool restores automatically after reboot)')
                    : bi('推荐勾选：开启开机自动守护（重启电脑后免手动启动，直接走固定 IP）', 'Recommended: Enable Launch at Login (auto-starts fixed-IP pool after reboot)')}
                </span>
              </label>
            </div>
          )}

          {(onStartBrowserPairing || onInstallFromStore) && (
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
                padding: '9px 11px',
                borderRadius: 8,
                background: state.extensionStatus?.online ? 'var(--emerald-soft)' : 'var(--gh-warn-bg)',
                border: state.extensionStatus?.online
                  ? '1px solid var(--gh-success-border)'
                  : '1px solid var(--gh-warn-border)',
                fontSize: 12,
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
                <span>
                  {state.extensionStatus?.online
                    ? bi(
                        '✓ 浏览器扩展已在线连接，上方勾选的网站规则已自动生效',
                        '✓ Browser extension connected — ticked site rules are active',
                      )
                    : state.extensionStatus?.everConnected
                      ? bi(
                          '浏览器扩展当前离线：点击右侧按钮一键免码恢复连接。',
                          'Extension offline: click below to reconnect with 1-Click Pair.',
                        )
                      : bi(
                          '首次使用请先从官方商店安装浏览器扩展，再一键免码配对，勾选的网站规则才会生效：',
                          'Install the official browser extension from the store, then 1-click pair so ticked site rules take effect:',
                        )}
                </span>
                {onGoAiApps && (
                  <button type="button" className="btn btn-sm" onClick={onGoAiApps}>
                    {bi('接管反重力 / Cursor 客户端', 'Route AI Clients')}
                  </button>
                )}
              </div>
              {!state.extensionStatus?.online && onInstallFromStore ? (
                <ExtensionStoreInstallBar
                  state={state}
                  bi={bi}
                  busy={busy}
                  compact
                  onInstallFromStore={onInstallFromStore}
                  onStartBrowserPairing={onStartBrowserPairing}
                />
              ) : !state.extensionStatus?.online && onStartBrowserPairing ? (
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-emerald btn-sm"
                    disabled={busy !== null}
                    onClick={onStartBrowserPairing}
                  >
                    {bi('⚡ 一键免码配对浏览器', '⚡ 1-Click Pair Browser')}
                  </button>
                </div>
              ) : null}
            </div>
          )}

          <div className="row-actions" style={{ justifyContent: 'space-between' }}>
            <button type="button" className="btn btn-sm" onClick={onGoRoutingSites}>
              {bi('去「日常浏览器分流」勾选全部 97 个常用网站 / 添加自定义 IP →', 'Browse all 97 website presets & custom IPs →')}
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={onDismiss}>
              <CheckCircle2 size={13} />
              {bi('完成引导，进入总览驾驶舱', 'Finish & Go to Dashboard')}
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
