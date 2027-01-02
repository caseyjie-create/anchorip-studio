import type { FixedLineConfig, LineRuntimeSnapshot, ProbeReport, UpstreamHealth } from '../types'

export interface GeoPlace {
  nameZh: string
  nameEn: string
  countryCode: string
  lon: number
  lat: number
}

const CITY_PLACES: { keys: string[]; place: GeoPlace }[] = [
  { keys: ['los angeles', '洛杉矶', 'lax', 'la'], place: { nameZh: '洛杉矶', nameEn: 'Los Angeles', countryCode: 'US', lon: -118.24, lat: 34.05 } },
  { keys: ['san jose', 'silicon', '圣何塞', 'sjc'], place: { nameZh: '圣何塞', nameEn: 'San Jose', countryCode: 'US', lon: -121.89, lat: 37.34 } },
  { keys: ['san francisco', '旧金山', 'sfo'], place: { nameZh: '旧金山', nameEn: 'San Francisco', countryCode: 'US', lon: -122.42, lat: 37.77 } },
  { keys: ['seattle', '西雅图', 'sea'], place: { nameZh: '西雅图', nameEn: 'Seattle', countryCode: 'US', lon: -122.33, lat: 47.61 } },
  { keys: ['new york', '纽约', 'nyc'], place: { nameZh: '纽约', nameEn: 'New York', countryCode: 'US', lon: -74.01, lat: 40.71 } },
  { keys: ['ashburn', '阿什本'], place: { nameZh: '阿什本', nameEn: 'Ashburn', countryCode: 'US', lon: -77.49, lat: 39.04 } },
  { keys: ['newark', '纽瓦克', 'ewr'], place: { nameZh: '纽瓦克', nameEn: 'Newark', countryCode: 'US', lon: -74.17, lat: 40.74 } },
  { keys: ['dallas', '达拉斯', 'dfw'], place: { nameZh: '达拉斯', nameEn: 'Dallas', countryCode: 'US', lon: -96.80, lat: 32.78 } },
  { keys: ['chicago', '芝加哥', 'ord'], place: { nameZh: '芝加哥', nameEn: 'Chicago', countryCode: 'US', lon: -87.63, lat: 41.88 } },
  { keys: ['miami', '迈阿密', 'mia'], place: { nameZh: '迈阿密', nameEn: 'Miami', countryCode: 'US', lon: -80.19, lat: 25.76 } },
  { keys: ['atlanta', '亚特兰大', 'atl'], place: { nameZh: '亚特兰大', nameEn: 'Atlanta', countryCode: 'US', lon: -84.39, lat: 33.75 } },
  { keys: ['tokyo', '东京', 'tyo', 'nrt', 'hnd'], place: { nameZh: '东京', nameEn: 'Tokyo', countryCode: 'JP', lon: 139.69, lat: 35.69 } },
  { keys: ['osaka', '大阪', 'kix'], place: { nameZh: '大阪', nameEn: 'Osaka', countryCode: 'JP', lon: 135.50, lat: 34.69 } },
  { keys: ['hong kong', '香港', 'hkg', 'hk'], place: { nameZh: '香港', nameEn: 'Hong Kong', countryCode: 'HK', lon: 114.17, lat: 22.32 } },
  { keys: ['singapore', '新加坡', 'sin', 'sg'], place: { nameZh: '新加坡', nameEn: 'Singapore', countryCode: 'SG', lon: 103.82, lat: 1.35 } },
  { keys: ['taipei', '台北', '台湾', 'tpe', 'tw'], place: { nameZh: '台北', nameEn: 'Taipei', countryCode: 'TW', lon: 121.56, lat: 25.03 } },
  { keys: ['seoul', '首尔', '韩国', 'icn', 'kr'], place: { nameZh: '首尔', nameEn: 'Seoul', countryCode: 'KR', lon: 126.98, lat: 37.57 } },
  { keys: ['london', '伦敦', '英国', 'lhr', 'lon'], place: { nameZh: '伦敦', nameEn: 'London', countryCode: 'GB', lon: -0.13, lat: 51.51 } },
  { keys: ['frankfurt', '法兰克福', '德国', 'fra'], place: { nameZh: '法兰克福', nameEn: 'Frankfurt', countryCode: 'DE', lon: 8.68, lat: 50.11 } },
  { keys: ['amsterdam', '阿姆斯特丹', '荷兰', 'ams'], place: { nameZh: '阿姆斯特丹', nameEn: 'Amsterdam', countryCode: 'NL', lon: 4.90, lat: 52.37 } },
  { keys: ['paris', '巴黎', '法国', 'cdg'], place: { nameZh: '巴黎', nameEn: 'Paris', countryCode: 'FR', lon: 2.35, lat: 48.86 } },
  { keys: ['toronto', '多伦多'], place: { nameZh: '多伦多', nameEn: 'Toronto', countryCode: 'CA', lon: -79.38, lat: 43.65 } },
  { keys: ['vancouver', '温哥华'], place: { nameZh: '温哥华', nameEn: 'Vancouver', countryCode: 'CA', lon: -123.12, lat: 49.28 } },
  { keys: ['zurich', '苏黎世'], place: { nameZh: '苏黎世', nameEn: 'Zurich', countryCode: 'CH', lon: 8.54, lat: 47.38 } },
  { keys: ['sydney', '悉尼', '澳大利亚', '澳洲'], place: { nameZh: '悉尼', nameEn: 'Sydney', countryCode: 'AU', lon: 151.21, lat: -33.87 } },
  { keys: ['bangkok', '曼谷', '泰国'], place: { nameZh: '曼谷', nameEn: 'Bangkok', countryCode: 'TH', lon: 100.50, lat: 13.76 } },
  { keys: ['kuala lumpur', '吉隆坡', '马来'], place: { nameZh: '吉隆坡', nameEn: 'Kuala Lumpur', countryCode: 'MY', lon: 101.69, lat: 3.14 } },
  { keys: ['jakarta', '雅加达', '印尼'], place: { nameZh: '雅加达', nameEn: 'Jakarta', countryCode: 'ID', lon: 106.85, lat: -6.21 } },
  { keys: ['manila', '马尼拉', '菲律宾'], place: { nameZh: '马尼拉', nameEn: 'Manila', countryCode: 'PH', lon: 120.98, lat: 14.60 } },
  { keys: ['ho chi minh', '胡志明'], place: { nameZh: '胡志明', nameEn: 'Ho Chi Minh', countryCode: 'VN', lon: 106.63, lat: 10.82 } },
  { keys: ['hanoi', '河内'], place: { nameZh: '河内', nameEn: 'Hanoi', countryCode: 'VN', lon: 105.85, lat: 21.03 } },
  { keys: ['sao paulo', '圣保罗', '巴西'], place: { nameZh: '圣保罗', nameEn: 'Sao Paulo', countryCode: 'BR', lon: -46.63, lat: -23.55 } },
  { keys: ['mexico', '墨西哥'], place: { nameZh: '墨西哥城', nameEn: 'Mexico City', countryCode: 'MX', lon: -99.13, lat: 19.43 } },
  { keys: ['dubai', '迪拜', '阿联酋'], place: { nameZh: '迪拜', nameEn: 'Dubai', countryCode: 'AE', lon: 55.27, lat: 25.20 } },
  { keys: ['shanghai', 'beijing', 'shenzhen', '上海', '北京', '深圳', '国内'], place: { nameZh: '本机', nameEn: 'Local', countryCode: 'CN', lon: 116.40, lat: 34.50 } },
]

const COUNTRY_FALLBACK: Record<string, GeoPlace> = {
  US: { nameZh: '美国', nameEn: 'United States', countryCode: 'US', lon: -112.0, lat: 36.5 },
  JP: { nameZh: '日本', nameEn: 'Japan', countryCode: 'JP', lon: 139.69, lat: 35.69 },
  HK: { nameZh: '香港', nameEn: 'Hong Kong', countryCode: 'HK', lon: 114.17, lat: 22.32 },
  SG: { nameZh: '新加坡', nameEn: 'Singapore', countryCode: 'SG', lon: 103.82, lat: 1.35 },
  TW: { nameZh: '台湾', nameEn: 'Taiwan', countryCode: 'TW', lon: 121.56, lat: 25.03 },
  KR: { nameZh: '韩国', nameEn: 'South Korea', countryCode: 'KR', lon: 126.98, lat: 37.57 },
  GB: { nameZh: '英国', nameEn: 'United Kingdom', countryCode: 'GB', lon: -0.13, lat: 51.51 },
  UK: { nameZh: '英国', nameEn: 'United Kingdom', countryCode: 'GB', lon: -0.13, lat: 51.51 },
  DE: { nameZh: '德国', nameEn: 'Germany', countryCode: 'DE', lon: 8.68, lat: 50.11 },
  FR: { nameZh: '法国', nameEn: 'France', countryCode: 'FR', lon: 2.35, lat: 48.86 },
  NL: { nameZh: '荷兰', nameEn: 'Netherlands', countryCode: 'NL', lon: 4.90, lat: 52.37 },
  CA: { nameZh: '加拿大', nameEn: 'Canada', countryCode: 'CA', lon: -106.35, lat: 52.0 },
  AU: { nameZh: '澳大利亚', nameEn: 'Australia', countryCode: 'AU', lon: 151.21, lat: -33.87 },
  TH: { nameZh: '泰国', nameEn: 'Thailand', countryCode: 'TH', lon: 100.50, lat: 13.76 },
  MY: { nameZh: '马来西亚', nameEn: 'Malaysia', countryCode: 'MY', lon: 101.69, lat: 3.14 },
  ID: { nameZh: '印尼', nameEn: 'Indonesia', countryCode: 'ID', lon: 106.85, lat: -6.21 },
  VN: { nameZh: '越南', nameEn: 'Vietnam', countryCode: 'VN', lon: 106.63, lat: 10.82 },
  PH: { nameZh: '菲律宾', nameEn: 'Philippines', countryCode: 'PH', lon: 120.98, lat: 14.60 },
  IN: { nameZh: '印度', nameEn: 'India', countryCode: 'IN', lon: 77.21, lat: 28.61 },
  BR: { nameZh: '巴西', nameEn: 'Brazil', countryCode: 'BR', lon: -46.63, lat: -23.55 },
  MX: { nameZh: '墨西哥', nameEn: 'Mexico', countryCode: 'MX', lon: -99.13, lat: 19.43 },
  ES: { nameZh: '西班牙', nameEn: 'Spain', countryCode: 'ES', lon: -3.70, lat: 40.42 },
  IT: { nameZh: '意大利', nameEn: 'Italy', countryCode: 'IT', lon: 12.50, lat: 41.90 },
  CN: { nameZh: '本机', nameEn: 'Local', countryCode: 'CN', lon: 116.40, lat: 34.50 },
}

function normalName(value: string) {
  return value.trim().normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
}

// Latin aliases are tokens. A suffix such as the "la" in Manila is not a city code.
function containsName(text: string, name: string) {
  if (!/^[a-z]/.test(name)) return text.includes(name)
  for (let i = text.indexOf(name); i >= 0; i = text.indexOf(name, i + 1)) {
    if (!/[a-z]/.test(text[i - 1] ?? '') && !/[a-z]/.test(text[i + name.length] ?? '')) return true
  }
  return false
}

function findCity(text: string, cc?: string) {
  if (!text) return undefined
  let result: GeoPlace | undefined
  let best = 0
  for (const { keys, place } of CITY_PLACES) {
    if (cc && place.countryCode !== cc) continue
    for (const key of keys) {
      if (key.length > best && containsName(text, key)) {
        result = place
        best = key.length
      }
    }
  }
  return result
}

export function inferGeoPlace(
  city?: string | null,
  countryCode?: string | null,
  fallbackText?: string | null,
): GeoPlace | undefined {
  const code = countryCode?.trim().toUpperCase()
  const cc = code === 'UK' ? 'GB' : code
  const measured = findCity(normalName(city ?? ''), cc)
  if (measured) return measured
  if (cc) return COUNTRY_FALLBACK[cc]
  if (city?.trim() || !fallbackText) return undefined
  const text = normalName(fallbackText)
  return findCity(text) ?? Object.entries(COUNTRY_FALLBACK).find(([key, place]) =>
    containsName(text, key.toLowerCase()) || (key !== 'CN' && text.includes(place.nameZh)),
  )?.[1]
}

// Match local jumps (including IPv4-mapped IPv6) that bypass the upstream gateway.
function isLocalJump(host: string) {
  const name = host.trim().toLowerCase().replace(/\.$/, '')
  if (!name.includes(':')) return /(^|\.)localhost$|^127(?:\.\d{1,3}){3}$|^0\.0\.0\.0$/.test(name)
  try {
    const canonical = new URL(`http://[${name.replace(/^\[|\]$/g, '')}]`).hostname
    return /^\[::(?:1|ffff:(?:7f[0-9a-f]{2}:[0-9a-f]{1,4}|0:0))?\]$/.test(canonical)
  } catch {
    return false
  }
}

export function matchingUpstream(health?: UpstreamHealth | null, snapshot?: LineRuntimeSnapshot) {
  const slot = snapshot?.activeUpstream?.match(/^(primary|backup):/)?.[1]
  return slot && health?.activeSlot && slot !== health.activeSlot ? undefined : health
}

export function resolveRouteGeo(
  line: FixedLineConfig,
  probe?: ProbeReport,
  upstream?: UpstreamHealth | null,
): { from?: GeoPlace; to?: GeoPlace } {
  // A probe without coordinates must not silently inherit a previous exit from the line name.
  const to = probe
    ? inferGeoPlace(probe.city, probe.countryCode)
    : inferGeoPlace(null, line.lockedCountryCode, [line.regionTag, line.name].join(' '))
  const bypassesUpstream = line.chainMode === 'jumpChain' && (line.sshJump
    ? !line.sshJump.viaLocalProxy
    : !line.jump || isLocalJump(line.jump.host))
  const from = line.chainMode === 'direct' ? COUNTRY_FALLBACK.CN
    : bypassesUpstream || !upstream?.reachable ? undefined
      : inferGeoPlace(upstream.city, upstream.countryCode, upstream.country)
  return { from, to }
}

export function isRecentProbe(probe?: ProbeReport, now = Date.now()) {
  if (!probe?.ok) return false
  const age = now - Date.parse(probe.sentinelCheckedAt ?? probe.probedAt)
  return age >= 0 && age < 300_000
}

// Display only. A successful historical probe alone cannot establish a live route.
export function routeStatus(line: FixedLineConfig, snapshot?: LineRuntimeSnapshot, probe?: ProbeReport) {
  if (line.manualPaused || line.quotaPaused || probe?.lockTriggered ||
    snapshot?.gateState === 'pausedByLock' || snapshot?.gateState === 'pausedManual') return 'blocked'
  if (!line.enabled || !snapshot?.listening || snapshot.gateState === 'stopped') return 'idle'
  if (probe?.rotationDetected) return 'bad'
  if (snapshot.gateState === 'verifying' || probe?.ok === false || probe?.grade === '-') return 'warn'
  if (snapshot.gateState !== 'active' || !probe?.ok) return 'idle'
  return isRecentProbe(probe) ? 'ok' : 'warn'
}

export function maskIpDisplay(ip: string | null | undefined, masked: boolean): string {
  if (!ip) return '—'
  if (!masked) return ip
  const clean = ip.trim().replace(/^\[|\]$/g, '')
  const colonCount = (clean.match(/:/g) ?? []).length
  if (colonCount >= 2) {
    if (/^::ffff:\d+\.\d+\.\d+\.\d+$/i.test(clean)) {
      const v4 = clean.slice(7).split('.')
      return `::ffff:${v4[0]}.${v4[1]}.•••.•••`
    }
    const parts = clean.split(':')
    return `${parts[0] || '0'}:${parts[1] || '0'}:••••`
  }
  if (colonCount === 1) {
    const [hostPart] = clean.split(':')
    const v4 = (hostPart ?? '').split('.')
    if (v4.length === 4 && v4.every((o) => /^\d+$/.test(o))) {
      return `${v4[0]}.${v4[1]}.•••.•••:••••`
    }
    return `${hostPart || '•••'}:••••`
  }
  const parts = clean.split('.')
  if (parts.length === 4 && parts.every((o) => /^\d+$/.test(o))) {
    return `${parts[0]}.${parts[1]}.•••.•••`
  }
  return '•••.•••.•••.•••'
}

export function maskFreeTextIpsAndPorts(
  text: string | null | undefined,
  masked: boolean,
  maskAllPorts = true,
): string {
  if (!text) return ''
  if (!masked) return text
  const out = text
    .replace(/\b(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}(\/\d{1,2})?\b/g, (_m, p1: string, cidr?: string) =>
      `${p1}.•••.•••${cidr ?? ''}`,
    )
    .replace(
      /(?:^|(?<![0-9a-f:]))([0-9a-f]{1,4}:[0-9a-f]{0,4})(?::[0-9a-f]{0,4}){1,6}(?![0-9a-f])/gi,
      (_m, h12: string) => `${h12.split(':')[0] || '0'}:••••`,
    )
  return maskAllPorts ? out.replace(/:(\d{2,5})\b/g, ':••••') : out
}

export function maskProxyUrlDisplay(raw: string | null | undefined, masked: boolean): string {
  if (!raw) return '—'
  const text = raw.trim()
  if (!text) return '—'
  const match = /^([a-z][a-z0-9+.-]*:\/\/)?(?:([^/@\s]+)@)?(\[[^\]]+\]|[^:/?\s#]+)(?::(\d{1,5}))?(.*)$/i.exec(text)
  if (!match) {
    return masked ? '•••' : text
  }
  const [, scheme = '', userinfo, host, port, rest = ''] = match
  const isLoopback =
    host === '127.0.0.1' ||
    host.toLowerCase() === 'localhost' ||
    host === '[::1]' ||
    host === '::1'
  let maskedUser = ''
  if (userinfo) {
    if (masked) {
      maskedUser = '•••@'
    } else {
      const colonIdx = userinfo.indexOf(':')
      maskedUser = colonIdx >= 0 ? `${userinfo.slice(0, colonIdx)}:***@` : `${userinfo}@`
    }
  }
  const displayHost = masked
    ? isLoopback
      ? host
      : host.startsWith('[')
        ? '[•••]'
        : '•••'
    : host
  const displayPort = port ? (masked ? ':••••' : `:${port}`) : ''
  const displayRest = masked && rest ? '/•••' : rest
  return `${scheme}${maskedUser}${displayHost}${displayPort}${displayRest}`
}
