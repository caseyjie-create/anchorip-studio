import {
  ChevronDown,
  ChevronUp,
  Copy,
  Eye,
  EyeOff,
  Network,
  QrCode,
  ShieldCheck,
  Terminal,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { getWslBridgeSnippet, saveSmartRouterSettings } from '../api'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from '../data/geo-places'
import type {
  SmartFallbackMode,
  SmartRouterSettings,
  SmartRouterSnapshot,
  WslBridgeSnippet,
} from '../types'
import { encodeQrMatrix } from '../utils/qrcode'

function generateLanPassword(len = 10): string {
  const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789'
  const buf = new Uint8Array(len)
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(buf)
  } else {
    for (let i = 0; i < len; i += 1) buf[i] = Math.floor(Math.random() * 256)
  }
  return Array.from(buf, (b) => alphabet[b % alphabet.length]).join('')
}

export function SmartRouterBar({
  settings,
  status,
  lanIp,
  masked = false,
  bi,
  onUpdated,
  onCopyText,
  onNotify,
}: {
  settings: SmartRouterSettings
  status?: SmartRouterSnapshot | null
  lanIp?: string | null
  masked?: boolean
  bi: (zh: string, en: string) => string
  onUpdated: () => Promise<void>
  onCopyText: (text: string, label: string) => void
  onNotify: (kind: 'ok' | 'error', msg: string) => void
}) {
  const [expanded, setExpanded] = useState(false)
  const [saving, setSaving] = useState(false)
  const [portText, setPortText] = useState(String(settings.listenPort || 18100))
  const [fallbackMode, setFallbackMode] = useState<SmartFallbackMode>(
    settings.fallbackMode || 'upstreamOrDirect',
  )
  const [bypassDomesticDirect, setBypassDomesticDirect] = useState(
    settings.bypassDomesticDirect !== false,
  )
  const [directDomainsText, setDirectDomainsText] = useState(
    (settings.directDomains ?? []).join(', '),
  )
  const [tunBypassDirect, setTunBypassDirect] = useState(
    settings.tunBypassDirect !== false,
  )
  const [allowWsl, setAllowWsl] = useState(Boolean(settings.allowWslDockerBridge))
  const [lanShare, setLanShare] = useState(Boolean(settings.lanShare))
  const [lanUser, setLanUser] = useState(settings.lanUsername || 'anchor')
  const [lanPass, setLanPass] = useState(settings.lanPassword || '')
  const [showLanPass, setShowLanPass] = useState(false)
  const [snippet, setSnippet] = useState<WslBridgeSnippet | null>(null)
  const [snippetTab, setSnippetTab] = useState<'wsl' | 'ps' | 'docker' | 'qr'>('wsl')

  useEffect(() => {
    setPortText(String(settings.listenPort || 18100))
    setFallbackMode(settings.fallbackMode || 'upstreamOrDirect')
    setBypassDomesticDirect(settings.bypassDomesticDirect !== false)
    setTunBypassDirect(settings.tunBypassDirect !== false)
    setDirectDomainsText((settings.directDomains ?? []).join(', '))
    setAllowWsl(Boolean(settings.allowWslDockerBridge))
    setLanShare(Boolean(settings.lanShare))
    setLanUser(settings.lanUsername || 'anchor')
    setLanPass(settings.lanPassword || '')
  }, [
    settings.listenPort,
    settings.fallbackMode,
    settings.bypassDomesticDirect,
    settings.tunBypassDirect,
    settings.directDomains,
    settings.allowWslDockerBridge,
    settings.lanShare,
    settings.lanUsername,
    settings.lanPassword,
  ])

  useEffect(() => {
    if (!expanded) return
    void getWslBridgeSnippet()
      .then(setSnippet)
      .catch(() => {})
  }, [expanded, settings.enabled, settings.listenPort, settings.allowWslDockerBridge])

  const effectivePort = settings.listenPort || 18100
  const dispPort = masked ? '••••' : String(effectivePort)
  const isListening = Boolean(status?.listening)

  const applySettings = async (next: SmartRouterSettings, okMsg: string) => {
    setSaving(true)
    try {
      await saveSmartRouterSettings(next)
      await onUpdated()
      onNotify('ok', okMsg)
      if (expanded) {
        getWslBridgeSnippet()
          .then(setSnippet)
          .catch(() => {})
      }
    } catch (err) {
      onNotify('error', String(err))
    } finally {
      setSaving(false)
    }
  }

  const handleToggleEnabled = async () => {
    const nextEnabled = !settings.enabled
    const parsedPort = Number(portText)
    if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
      onNotify('error', bi('总口端口须在 1024–65535 之间', 'Port must be 1024–65535'))
      return
    }
    if (lanShare && lanPass.trim().length > 0 && lanPass.trim().length < 4) {
      onNotify(
        'error',
        bi('局域网共享密码至少 4 位（或留空自动生成）', 'LAN password must be at least 4 characters (or leave empty)'),
      )
      return
    }
    const nextLanPass =
      lanShare && !lanPass.trim()
        ? generateLanPassword(10)
        : lanPass.trim()
    if (lanShare && !lanPass.trim()) {
      setLanPass(nextLanPass)
    }
    const nextDispPort = masked ? '••••' : String(parsedPort)
    const parsedDirectDomains = Array.from(
      new Set(
        directDomainsText
          .split(/[\r\n,;，；\s]+/)
          .map((d) => d.trim().toLowerCase())
          .filter(Boolean),
      ),
    )
    await applySettings(
      {
        enabled: nextEnabled,
        listenPort: parsedPort,
        fallbackMode,
        bypassDomesticDirect,
        tunBypassDirect,
        directDomains: parsedDirectDomains,
        allowWslDockerBridge: allowWsl,
        lanShare,
        lanUsername: lanShare ? lanUser.trim() || 'anchor' : settings.lanUsername ?? null,
        lanPassword: lanShare ? nextLanPass : settings.lanPassword ?? null,
      },
      nextEnabled
        ? bi(
            `已开启统一智能分流总口 :${nextDispPort}（HTTP / SOCKS5 自动按规则分线）`,
            `Smart Router enabled on :${nextDispPort}`,
          )
        : bi('已关闭统一智能分流总口', 'Smart Router disabled'),
    )
  }

  const handleSaveDetails = async () => {
    const parsedPort = Number(portText)
    if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
      onNotify('error', bi('总口端口须在 1024–65535 之间', 'Port must be 1024–65535'))
      return
    }
    if (lanShare && lanPass.trim().length > 0 && lanPass.trim().length < 4) {
      onNotify(
        'error',
        bi('局域网共享密码至少 4 位（或留空自动生成）', 'LAN password must be at least 4 characters (or leave empty)'),
      )
      return
    }
    const nextLanPass =
      lanShare && !lanPass.trim()
        ? generateLanPassword(10)
        : lanPass.trim()
    if (lanShare && !lanPass.trim()) {
      setLanPass(nextLanPass)
    }
    const parsedDirectDomains = Array.from(
      new Set(
        directDomainsText
          .split(/[\r\n,;，；\s]+/)
          .map((d) => d.trim().toLowerCase())
          .filter(Boolean),
      ),
    )
    await applySettings(
      {
        enabled: settings.enabled,
        listenPort: parsedPort,
        fallbackMode,
        bypassDomesticDirect,
        tunBypassDirect,
        directDomains: parsedDirectDomains,
        allowWslDockerBridge: allowWsl,
        lanShare,
        lanUsername: lanShare ? lanUser.trim() || 'anchor' : settings.lanUsername ?? null,
        lanPassword: lanShare ? nextLanPass : settings.lanPassword ?? null,
      },
      bi('智能分流总口配置已生效', 'Smart Router settings saved'),
    )
  }

  const qrUri =
    settings.lanShare && isListening && lanIp && settings.lanPassword?.trim()
      ? `socks5://${encodeURIComponent(settings.lanUsername?.trim() || 'anchor')}:${encodeURIComponent(settings.lanPassword.trim())}@${lanIp}:${effectivePort}`
      : null
  const qrMatrix = qrUri ? encodeQrMatrix(qrUri) : null

  return (
    <div
      className="card"
      style={{
        padding: '8px 13px',
        marginBottom: 12,
        borderColor: isListening
          ? 'color-mix(in srgb, var(--gh-accent) 45%, var(--gh-border))'
          : 'var(--gh-border)',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          flexWrap: 'wrap',
          minHeight: 28,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0, flex: 1 }}>
          <span
            className={`pill ${isListening ? 'pill-ok' : ''}`}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 5,
              flexShrink: 0,
            }}
          >
            <Network size={12} />
            {isListening
              ? bi(`总口在线 :${dispPort}`, `Live :${dispPort}`)
              : bi(`智能分流总口 :${dispPort}`, `Smart Router :${dispPort}`)}
          </span>
          <span
            className="muted"
            style={{
              fontSize: 12,
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              minWidth: 0,
            }}
            title={
              isListening
                ? bi(
                    `复用下方勾选规则 + TLS SNI 识别 · 命中固定线 ${status?.routedToLineCount ?? 0} 次 · 默认分流 ${status?.routedToFallbackCount ?? 0} 次 · 熔断拦截 ${status?.blockedCount ?? 0} 次`,
                    `Shares rules + TLS SNI · Line hits ${status?.routedToLineCount ?? 0} · Fallback ${status?.routedToFallbackCount ?? 0} · Blocked ${status?.blockedCount ?? 0}`,
                  )
                : bi(
                    `无需扩展或 PAC，填 127.0.0.1:${dispPort} 自动按网站走不同固定住宅 IP（Cursor / CLI / Safari / WSL2 / 手机）`,
                    `Point any app to 127.0.0.1:${dispPort} to auto-route by domain without PAC (IDE / CLI / Safari / WSL2 / Mobile)`,
                  )
            }
          >
            {isListening
              ? bi(
                  `命中固定线 ${status?.routedToLineCount ?? 0} · 国内直连 ${status?.routedToDirectCount ?? 0} · 默认 ${status?.routedToFallbackCount ?? 0} · 熔断 ${status?.blockedCount ?? 0}`,
                  `Hits ${status?.routedToLineCount ?? 0} · CN Direct ${status?.routedToDirectCount ?? 0} · Fallback ${status?.routedToFallbackCount ?? 0} · Blocked ${status?.blockedCount ?? 0}`,
                )
              : bi(
                  '单端口自动分流 · Cursor / CLI / Safari / WSL2 / 手机',
                  'Single-port auto-router · IDE / CLI / Safari / WSL2 / Mobile',
                )}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexShrink: 0 }}>
          {isListening && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                onCopyText(
                  `http://127.0.0.1:${effectivePort}`,
                  bi('智能总口地址', 'Smart Router URL'),
                )
              }
            >
              <Copy size={12} />
              <span className="mono">127.0.0.1:{dispPort}</span>
            </button>
          )}
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setExpanded((v) => !v)}
          >
            {expanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
            {bi('配置', 'Configure')}
          </button>
          <label
            className="ui-switch"
            title={bi('开启/关闭统一智能分流总口', 'Toggle Smart Router')}
          >
            <input
              type="checkbox"
              disabled={saving}
              checked={settings.enabled}
              onChange={() => void handleToggleEnabled()}
            />
            <span className="ui-switch-track" />
          </label>
        </div>
      </div>

      {status?.lastError && (
        <div className="gh-callout gh-callout-warn" style={{ marginTop: 10, fontSize: 12 }}>
          {maskFreeTextIpsAndPorts(status.lastError, masked)}
        </div>
      )}

      {expanded && (
        <div
          style={{
            marginTop: 12,
            paddingTop: 12,
            borderTop: '1px solid var(--gh-border)',
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 320px), 1fr))',
            gap: 14,
          }}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, minWidth: 0 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              <div className="field" style={{ flex: '0 1 110px', minWidth: 0 }}>
                <label>{bi('监听端口', 'Listen Port')}</label>
                <input
                  className="input mono"
                  value={portText}
                  onChange={(e) => setPortText(e.target.value)}
                />
              </div>
              <div className="field" style={{ flex: '1 1 300px', minWidth: 0 }}>
                <label>{bi('未命中规则流量策略', 'Unmatched Traffic Policy')}</label>
                <select
                  className="select"
                  value={fallbackMode}
                  onChange={(e) => setFallbackMode(e.target.value as SmartFallbackMode)}
                >
                  <option value="upstreamOrDirect">
                    {bi('交回本机上游 / 省流直连（推荐）', 'Fallback to Upstream / Direct (Recommended)')}
                  </option>
                  <option value="failClosedBlock">
                    {bi('严格白名单阻断（未绑定网站一律拒连）', 'Strict Fail-Closed (Block Unmatched)')}
                  </option>
                </select>
              </div>
            </div>

            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={bypassDomesticDirect}
                onChange={(e) => setBypassDomesticDirect(e.target.checked)}
              />
              <span>
                <strong>
                  {bi(
                    '🇨🇳 国内网站与 .cn 自动直连（免走固定 IP，解决 Codex 打开国内站异常）',
                    'CN & .cn Auto Direct (local broadband; avoids domestic anomalies in Codex)',
                  )}
                </strong>
                <span style={{ color: 'var(--gh-fg-muted)', marginLeft: 6, fontSize: 11.5 }}>
                  {bi(
                    '优先级低于显式固定规则，不影响 Fail-Closed',
                    'Evaluated strictly after explicit fixed-line rules',
                  )}
                </span>
              </span>
            </label>

            {bypassDomesticDirect && (
              <div className="field" style={{ minWidth: 0 }}>
                <label style={{ fontSize: 11.5 }}>
                  {bi(
                    '补充国内直连域名（可选，逗号或换行分隔，已内置 .cn / qq.com 等 100+）',
                    'Extra direct domains (optional, comma-separated; .cn / qq.com built in)',
                  )}
                </label>
                <input
                  className="input mono"
                  style={{ fontSize: 11.5 }}
                  value={directDomainsText}
                  onChange={(e) => setDirectDomainsText(e.target.value)}
                  placeholder="internal.example.cn, mycorp.com"
                />
              </div>
            )}

            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={allowWsl}
                onChange={(e) => setAllowWsl(e.target.checked)}
              />
              <span>
                <strong>{bi('WSL2 / Docker 精确虚拟网桥免密放行', 'Allow WSL2 / Docker Exact Bridge Subnet')}</strong>
                <span style={{ color: 'var(--gh-fg-muted)', marginLeft: 6 }}>
                  {status?.wslSubnets && status.wslSubnets.length > 0
                    ? `(${maskFreeTextIpsAndPorts(status.wslSubnets.join(', '), masked)})`
                    : bi('仅放行本机虚拟网卡子网，拒接外部局域网', 'Local virtual bridge only')}
                </span>
              </span>
            </label>

            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={lanShare}
                onChange={(e) => setLanShare(e.target.checked)}
              />
              <span>
                <strong>{bi('局域网手机共享总口（强制账密鉴权）', 'LAN Mobile Share (Auth Required)')}</strong>
              </span>
            </label>

            {lanShare && (
              <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1.2fr)', gap: 8 }}>
                <input
                  className="input mono"
                  value={lanUser}
                  onChange={(e) => setLanUser(e.target.value)}
                  placeholder={bi('账号（如 anchor）', 'Username')}
                />
                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    className="input mono"
                    style={{ minWidth: 0 }}
                    type={showLanPass && !masked ? 'text' : 'password'}
                    value={lanPass}
                    onChange={(e) => setLanPass(e.target.value)}
                    placeholder={bi('至少 4 位密码（留空自动生成）', 'Password (min 4 chars)')}
                  />
                  {!masked && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      title={showLanPass ? bi('隐藏密码', 'Hide password') : bi('查看密码', 'Show password')}
                      onClick={() => setShowLanPass((v) => !v)}
                    >
                      {showLanPass ? <EyeOff size={12} /> : <Eye size={12} />}
                    </button>
                  )}
                </div>
              </div>
            )}

            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={saving}
                onClick={() => void handleSaveDetails()}
              >
                <ShieldCheck size={13} />
                {bi('保存总口策略', 'Save Policy')}
              </button>
              <span style={{ fontSize: 11.5, color: 'var(--gh-fg-muted)' }}>
                {bi('命中已熔断专线时严格物理阻断，绝不降级上游', 'Paused lines never fall back')}
              </span>
            </div>
          </div>

          <div
            style={{
              background: 'var(--gh-subtle)',
              border: '1px solid var(--gh-border)',
              borderRadius: 10,
              padding: 10,
              minWidth: 0,
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', maxWidth: '100%' }}>
                {(
                  [
                    ['wsl', 'WSL2 Bash'],
                    ['ps', 'PowerShell'],
                    ['docker', 'Docker'],
                    ['qr', bi('手机扫码', 'Mobile QR')],
                  ] as const
                ).map(([k, lbl]) => (
                  <button
                    key={k}
                    type="button"
                    className={`btn btn-sm ${snippetTab === k ? 'btn-primary' : ''}`}
                    style={{ padding: '2px 8px', fontSize: 11.5 }}
                    onClick={() => setSnippetTab(k)}
                  >
                    {k === 'qr' ? <QrCode size={11} /> : <Terminal size={11} />}
                    {lbl}
                  </button>
                ))}
              </div>
              {snippetTab === 'qr' && qrUri ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  style={{ padding: '2px 8px', fontSize: 11.5 }}
                  onClick={() =>
                    onCopyText(qrUri, bi('手机局域网总口地址', 'Mobile LAN Router URI'))
                  }
                >
                  <Copy size={11} />
                  {bi('复制地址', 'Copy URI')}
                </button>
              ) : snippetTab !== 'qr' && snippet ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  style={{ padding: '2px 8px', fontSize: 11.5 }}
                  onClick={() =>
                    onCopyText(
                      snippetTab === 'wsl'
                        ? snippet.wslBash
                        : snippetTab === 'ps'
                          ? snippet.powershell
                          : snippet.dockerEnv,
                      bi('总口代理环境变量', 'Smart Router env snippet'),
                    )
                  }
                >
                  <Copy size={11} />
                  {bi('复制', 'Copy')}
                </button>
              ) : null}
            </div>

            {snippetTab === 'qr' ? (
              qrMatrix && qrUri ? (
                <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <svg
                    width={96}
                    height={96}
                    viewBox={`0 0 ${qrMatrix.length} ${qrMatrix.length}`}
                    style={{
                      background: '#fff',
                      padding: 4,
                      borderRadius: 6,
                      flexShrink: 0,
                      filter: masked ? 'blur(7px)' : undefined,
                    }}
                  >
                    {qrMatrix.map((row, r) =>
                      row.map((cell, c) =>
                        cell ? <rect key={`${r}-${c}`} x={c} y={r} width={1} height={1} fill="#0f172a" /> : null,
                      ),
                    )}
                  </svg>
                  <div style={{ fontSize: 11.5, color: 'var(--gh-fg-muted)', wordBreak: 'break-all' }}>
                    <div style={{ fontWeight: 600, color: 'var(--gh-fg)', marginBottom: 4 }}>
                      {bi(
                        `手机局域网总口 (${maskIpDisplay(lanIp, masked)}:${dispPort})`,
                        `Mobile LAN Router (${maskIpDisplay(lanIp, masked)}:${dispPort})`,
                      )}
                    </div>
                    {bi(
                      '支持 SOCKS5 / HTTP 鉴权：扫码或填入手机 Wi-Fi 代理，即可在手机上自动按网站分线走不同固定住宅 IP。',
                      'Scan or configure in phone Wi-Fi proxy for automatic multi-line routing on mobile.',
                    )}
                  </div>
                </div>
              ) : (
                <div style={{ fontSize: 12, color: 'var(--gh-fg-muted)', padding: '12px 4px' }}>
                  {bi(
                    '请先开启总口、勾选「局域网手机共享总口」并设置密码后点击保存，即可生成离线 SOCKS5 二维码。',
                    'Enable Smart Router, check LAN Mobile Share with a password, and save to generate the offline QR code.',
                  )}
                </div>
              )
            ) : (
              <pre
                className="mono"
                style={{
                  margin: 0,
                  fontSize: 11,
                  lineHeight: 1.45,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                  maxHeight: 120,
                  overflowY: 'auto',
                }}
              >
                {maskFreeTextIpsAndPorts(
                  snippet
                    ? snippetTab === 'wsl'
                      ? snippet.wslBash
                      : snippetTab === 'ps'
                        ? snippet.powershell
                        : snippet.dockerEnv
                    : `HTTP_PROXY=http://127.0.0.1:${effectivePort}`,
                  masked,
                )}
              </pre>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
