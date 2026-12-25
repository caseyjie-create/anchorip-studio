import { CheckCircle2, Sparkles } from 'lucide-react'
import type { ChainMode, ProxyProtocol } from '../types'

export interface ParsedProxyString {
  protocol: ProxyProtocol
  host: string
  port: string
  username: string
  password: string
  label?: string
}

function safePercentDecode(s: string): string {
  if (!s.includes('%')) return s
  try {
    return decodeURIComponent(s)
  } catch {
    return s.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) =>
      String.fromCharCode(parseInt(hex, 16)),
    )
  }
}

export function parseQuickProxy(raw: string): ParsedProxyString | null {
  let s = raw.trim()
  if (!s) return null

  let protocol: ProxyProtocol = 'socks5'
  if (/^socks5h?:\/\/|^socks:\/\//i.test(s)) {
    protocol = 'socks5'
    s = s.replace(/^socks5h?:\/\/|^socks:\/\//i, '')
  } else if (/^https?:\/\//i.test(s)) {
    protocol = 'http'
    s = s.replace(/^https?:\/\//i, '')
  }

  // Case 1: user:pass@host:port[#Label] — split `@` BEFORE `#` so `#` inside passwords is preserved!
  const atIdx = s.lastIndexOf('@')
  if (atIdx >= 0) {
    const auth = s.slice(0, atIdx)
    const afterAt = s.slice(atIdx + 1)
    const hashIdx = afterAt.indexOf('#')
    const labelRaw = hashIdx >= 0 ? afterAt.slice(hashIdx + 1).trim() : ''
    const label = labelRaw ? safePercentDecode(labelRaw) : undefined
    const hp = (hashIdx >= 0 ? afterAt.slice(0, hashIdx) : afterAt).trim().replace(/\/+$/, '')
    const colon = hp.lastIndexOf(':')
    if (colon < 0) return null
    const host = hp.slice(0, colon).replace(/^\[|\]$/g, '').trim()
    const port = hp.slice(colon + 1).trim()
    const portNum = Number(port)
    if (!host || !Number.isInteger(portNum) || portNum <= 0 || portNum > 65535) return null
    const authColon = auth.indexOf(':')
    const username = safePercentDecode(authColon >= 0 ? auth.slice(0, authColon) : auth)
    const password = safePercentDecode(authColon >= 0 ? auth.slice(authColon + 1) : '')
    return { protocol, host, port, username, password, label }
  }

  // Case 2: IPv6 without `@` -> [2001:db8::1]:1080[#Label]
  if (s.startsWith('[')) {
    const closeIdx = s.indexOf(']')
    if (closeIdx > 1) {
      const host = s.slice(1, closeIdx).trim()
      const rest = s.slice(closeIdx + 1)
      const hashIdx = rest.indexOf('#')
      const labelRaw = hashIdx >= 0 ? rest.slice(hashIdx + 1).trim() : ''
      const label = labelRaw ? safePercentDecode(labelRaw) : undefined
      const portPart = (hashIdx >= 0 ? rest.slice(0, hashIdx) : rest).trim().replace(/\/+$/, '')
      if (portPart.startsWith(':')) {
        const port = portPart.slice(1).trim()
        const portNum = Number(port)
        if (host && Number.isInteger(portNum) && portNum > 0 && portNum <= 65535) {
          return { protocol, host, port, username: '', password: '', label }
        }
      }
    }
  }

  // Case 3: host:port[#Label] OR host:port:user:pass [ #Label]
  const wsHashMatch = /[ \t]#/.exec(s)
  const wsLabelRaw = wsHashMatch ? s.slice(wsHashMatch.index + 2).trim() : ''
  const wsLabel = wsLabelRaw ? safePercentDecode(wsLabelRaw) : undefined
  const core = wsHashMatch ? s.slice(0, wsHashMatch.index).trim() : s

  const parts = core.split(':')
  if (parts.length === 2) {
    const hashIdx = parts[1].indexOf('#')
    const inlineLabelRaw = hashIdx >= 0 ? parts[1].slice(hashIdx + 1).trim() : ''
    const inlineLabel = inlineLabelRaw ? safePercentDecode(inlineLabelRaw) : undefined
    const port = (hashIdx >= 0 ? parts[1].slice(0, hashIdx) : parts[1]).trim().replace(/\/+$/, '')
    const portNum = Number(port)
    const host = parts[0].trim()
    if (host && Number.isInteger(portNum) && portNum > 0 && portNum <= 65535) {
      return { protocol, host, port, username: '', password: '', label: inlineLabel ?? wsLabel }
    }
  }
  if (parts.length >= 4) {
    const host = parts[0].trim()
    const port = parts[1].trim()
    const portNum = Number(port)
    if (host && Number.isInteger(portNum) && portNum > 0 && portNum <= 65535) {
      return {
        protocol,
        host,
        port,
        username: safePercentDecode(parts[2]),
        password: safePercentDecode(parts.slice(3).join(':')),
        label: wsLabel,
      }
    }
  }
  return null
}

/** Smartly recommends Direct / 2-Hop / 3-Hop based on whether local upstream is detected
 *  and whether the pasted residential proxy uses username:password vs IP-whitelist. */
export function recommendChainMode(
  upstreamReachable: boolean,
  hasAuth: boolean | null,
): ChainMode {
  if (hasAuth === false && upstreamReachable) return 'jumpChain'
  if (upstreamReachable) return 'upstreamChain'
  return 'direct'
}

export function ChainModePicker({
  value,
  onChange,
  recommended,
  bi,
}: {
  value: ChainMode
  onChange: (mode: ChainMode) => void
  recommended: ChainMode
  bi: (zh: string, en: string) => string
}) {
  const options: {
    mode: ChainMode
    title: string
    hop: string
    who: string
  }[] = [
    {
      mode: 'upstreamChain',
      title: bi('常规两跳（免买服务器）', '2-Hop Local (Most Common)'),
      hop: bi('你的电脑 → 本机上网通道 → 固定住宅 IP', 'PC → Local Gateway → Fixed IP'),
      who: bi(
        '国内网络 + 商家提供「账号密码」的静态住宅 IP（如 IPDeep / Cliproxy）首选，不用另买 VPS。',
        'Best when using an existing local proxy + username/password residential IP. No VPS needed.',
      ),
    },
    {
      mode: 'direct',
      title: bi('直连模式（低延迟）', 'Direct (Lowest Latency)'),
      hop: bi('你的电脑 → 直接连固定住宅 IP', 'PC → Fixed Residential IP'),
      who: bi(
        '身在海外，或你当前网络本身就能直接连上住宅代理服务器时选这项，速度最快。',
        'Best for overseas networks or direct-reachable static proxies without any local hop.',
      ),
    },
    {
      mode: 'jumpChain',
      title: bi('固定跳板三跳（白名单专用）', '3-Hop via Jump VPS'),
      hop: bi('电脑 → 固定跳板机 → 固定住宅 IP', 'PC → Jump VPS → Fixed IP'),
      who: bi(
        '仅当住宅 IP 商家「不给账密、要求把一台固定 IP 加入白名单」才需要选它并填写跳板机。',
        'Only needed when your residential IP requires IP whitelisting via a fixed Jump VPS.',
      ),
    },
  ]

  return (
    <div className="chain-picker" role="radiogroup" aria-label={bi('选择连接方式', 'Select connection mode')}>
      {options.map((opt) => {
        const selected = value === opt.mode
        const isRec = recommended === opt.mode
        return (
          <button
            key={opt.mode}
            type="button"
            role="radio"
            aria-checked={selected}
            className={`chain-card ${selected ? 'selected' : ''}`}
            onClick={() => onChange(opt.mode)}
          >
            <div className="chain-card-head">
              <strong style={{ fontSize: 12.5 }}>{opt.title}</strong>
              {isRec ? (
                <span className="pill pill-ok" style={{ fontSize: 10.5, padding: '1px 6px' }}>
                  <Sparkles size={10} />
                  {bi('推荐', 'Best')}
                </span>
              ) : selected ? (
                <CheckCircle2 size={14} color="var(--accent)" />
              ) : null}
            </div>
            <div className="chain-card-hop">{opt.hop}</div>
            <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.45 }}>
              {opt.who}
            </div>
          </button>
        )
      })}
    </div>
  )
}
