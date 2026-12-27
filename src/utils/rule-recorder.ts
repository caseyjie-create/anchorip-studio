export type RecordedDomainCategory = 'core' | 'static' | 'thirdParty'

export interface RecordedDomainItem {
  domain: string
  category: RecordedDomainCategory
  hits: number
  bytes: number
  processes: string[]
  recommended: boolean
  safeParent?: string
}

const THIRD_PARTY_PATTERNS = [
  /(?:^|\.)(?:google-analytics|googletagmanager|doubleclick|googlesyndication|googleadservices)\.com$/i,
  /(?:^|\.)(?:sentry|segment|mixpanel|amplitude|datadoghq|hotjar|intercom|fullstory|bugsnag|newrelic|launchdarkly|statsig|posthog|heap|braze)\.io$/i,
  /(?:^|\.)(?:sentry|segment|mixpanel|amplitude|datadoghq|hotjar|intercom|clarity|onesignal|appsflyer|adjust|branch|optimizely|taboola|outbrain|criteo)\.(?:com|ms|net|io)$/i,
  /^(?:analytics|telemetry|metrics|logging|logs|track|tracker|tracking|pixel|beacon|ad|ads|adservice|events|collect)\./i,
]

const STATIC_CDN_PATTERNS = [
  /(?:^|\.)(?:cloudfront\.net|akamaized\.net|akamaihd\.net|fastly\.net|fastlylb\.net|jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|gstatic\.com|googleapis\.com|fbcdn\.net|twimg\.com|ytimg\.com|azureedge\.net|r2\.dev)$/i,
  /^(?:cdn|static|assets|media|img|images|fonts|files|dl|download|downloads|pkg|uploads|storage)\d*\./i,
]

const COMMON_CCTLD_SECOND_LEVELS = new Set([
  'com',
  'co',
  'org',
  'net',
  'edu',
  'gov',
  'ac',
  'mil',
  'ne',
  'or',
  'go',
  'gob',
  'gouv',
  'nic',
  'ltd',
  'plc',
  'me',
  'id',
  'asn',
  'in',
  'sch',
  'nhs',
])

const PUBLIC_OR_SHARED_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'me.uk',
  'co.nz',
  'com.au',
  'net.au',
  'org.au',
  'edu.au',
  'gov.au',
  'co.za',
  'co.in',
  'co.id',
  'co.th',
  'co.il',
  'com.cn',
  'net.cn',
  'org.cn',
  'edu.cn',
  'gov.cn',
  'com.hk',
  'edu.hk',
  'gov.hk',
  'com.tw',
  'co.jp',
  'ne.jp',
  'or.jp',
  'ac.jp',
  'go.jp',
  'com.sg',
  'co.kr',
  'com.my',
  'com.ph',
  'com.vn',
  'com.tr',
  'com.br',
  'com.mx',
  'com.ar',
  'com.co',
  'github.io',
  'gitlab.io',
  'githubusercontent.com',
  'pages.dev',
  'workers.dev',
  'vercel.app',
  'netlify.app',
  'herokuapp.com',
  'appspot.com',
  'web.app',
  'firebaseapp.com',
  'azurewebsites.net',
  'azureedge.net',
  'cloudfront.net',
  'akamaized.net',
  'akamaihd.net',
  'fastly.net',
  'fastlylb.net',
  'b-cdn.net',
  'gstatic.com',
  'cloudflare.com',
  'amazonaws.com',
  's3.amazonaws.com',
  'supabase.co',
  'auth0.com',
  'ondigitalocean.app',
  'digitaloceanspaces.com',
  'ngrok-free.app',
  'ngrok.io',
  'fly.dev',
  'railway.app',
  'onrender.com',
  'r2.dev',
  'myshopify.com',
  'notion.site',
  'figma.site',
  'hf.space',
  'trycloudflare.com',
])

const SHARED_CLOUD_PATTERNS = [
  /(?:^|\.)amazonaws\.com$/i,
  /(?:^|\.)core\.windows\.net$/i,
  /(?:^|\.)cloudapp\.azure\.com$/i,
  /(?:^|\.)azurewebsites\.net$/i,
  /(?:^|\.)azureedge\.net$/i,
  /(?:^|\.)run\.app$/i,
  /(?:^|\.)cloudfunctions\.net$/i,
  /(?:^|\.)googleapis\.com$/i,
  /(?:^|\.)gstatic\.com$/i,
  /(?:^|\.)cloudfront\.net$/i,
  /(?:^|\.)akamaized\.net$/i,
  /(?:^|\.)akamaihd\.net$/i,
  /(?:^|\.)fastly\.net$/i,
  /(?:^|\.)b-cdn\.net$/i,
  /(?:^|\.)githubusercontent\.com$/i,
  /(?:^|\.)supabase\.co$/i,
  /(?:^|\.)auth0\.com$/i,
  /(?:^|\.)ondigitalocean\.app$/i,
  /(?:^|\.)digitaloceanspaces\.com$/i,
  /(?:^|\.)ngrok(?:-free)?\.(?:app|io)$/i,
  /(?:^|\.)aliyuncs\.com$/i,
  /(?:^|\.)myqcloud\.com$/i,
]

function isTwoPartPublicSuffix(twoPart: string): boolean {
  if (PUBLIC_OR_SHARED_SUFFIXES.has(twoPart)) return true
  const [sld, tld] = twoPart.split('.')
  return Boolean(
    sld &&
      tld &&
      tld.length === 2 &&
      /^[a-z]{2}$/.test(tld) &&
      COMMON_CCTLD_SECOND_LEVELS.has(sld),
  )
}

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/

export function normalizeRecordedDomain(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase().replace(/\.+$/, '')
  if (!trimmed || trimmed.startsWith('(') || trimmed.includes(':') || IPV4_RE.test(trimmed)) {
    return null
  }
  if (!trimmed.includes('.') || /\s/.test(trimmed)) return null
  if (
    trimmed === 'localhost' ||
    trimmed.endsWith('.localhost') ||
    trimmed.endsWith('.local') ||
    trimmed.endsWith('.lan') ||
    trimmed.endsWith('.internal') ||
    trimmed.endsWith('.home.arpa')
  ) {
    return null
  }
  const labels = trimmed.split('.')
  if (
    labels.some(
      (l) => !l || l.length > 63 || !/^[a-z0-9-]+$/.test(l) || l.startsWith('-') || l.endsWith('-'),
    )
  ) {
    return null
  }
  return trimmed
}

export function registrableParentDomain(host: string): string {
  const parts = host.split('.').filter(Boolean)
  if (parts.length <= 2) return host
  if (parts.length >= 4) {
    const lastThree = parts.slice(-3).join('.')
    if (PUBLIC_OR_SHARED_SUFFIXES.has(lastThree)) {
      return parts.slice(-4).join('.')
    }
  }
  const lastTwo = parts.slice(-2).join('.')
  if (isTwoPartPublicSuffix(lastTwo)) {
    return parts.slice(-3).join('.')
  }
  return lastTwo
}

export function computeSafeParentDomain(host: string): string | undefined {
  const norm = normalizeRecordedDomain(host)
  if (!norm) return undefined
  if (classifyRecordedDomain(norm) !== 'core') return undefined
  if (SHARED_CLOUD_PATTERNS.some((re) => re.test(norm))) return undefined
  const parent = registrableParentDomain(norm)
  if (parent === norm || isTwoPartPublicSuffix(parent) || PUBLIC_OR_SHARED_SUFFIXES.has(parent)) {
    return undefined
  }
  return parent
}

export function classifyRecordedDomain(host: string): RecordedDomainCategory {
  if (THIRD_PARTY_PATTERNS.some((re) => re.test(host))) return 'thirdParty'
  if (STATIC_CDN_PATTERNS.some((re) => re.test(host))) return 'static'
  return 'core'
}

/** Strips high-entropy or numeric personal tenant prefixes before generating shareable rule JSON. */
export function sanitizeShareableRecordedDomain(raw: string): string | null {
  const norm = normalizeRecordedDomain(raw)
  if (!norm) return null
  if (SHARED_CLOUD_PATTERNS.some((re) => re.test(norm) && !/googleapis\.com$/i.test(norm))) {
    return null
  }
  const labels = norm.split('.')
  const lastTwo = labels.slice(-2).join('.')
  const minRegistrableLabels = isTwoPartPublicSuffix(lastTwo) ? 3 : 2
  while (labels.length > minRegistrableLabels) {
    const head = labels[0] ?? ''
    let digits = 0
    for (const ch of head) {
      if (ch >= '0' && ch <= '9') digits += 1
    }
    const isHexOrUuidLike = /^[0-9a-f-]{12,}$/i.test(head) && digits >= 2
    const looksTenant =
      isHexOrUuidLike ||
      (head.length >= 16 && digits >= 3) ||
      (head.length >= 6 && digits * 2 >= head.length)
    if (looksTenant) labels.shift()
    else break
  }
  const maxLabels = minRegistrableLabels + 1
  while (labels.length > maxLabels) labels.shift()
  const joined = labels.join('.')
  if (isTwoPartPublicSuffix(joined) || PUBLIC_OR_SHARED_SUFFIXES.has(joined)) return null
  return joined
}

export function summarizeRecordedMap(
  buckets: ReadonlyMap<string, { hits: number; bytes: number; processes: Set<string> }>,
): RecordedDomainItem[] {
  const priority: Record<RecordedDomainCategory, number> = {
    core: 0,
    static: 1,
    thirdParty: 2,
  }
  const items: RecordedDomainItem[] = []
  for (const [rawHost, stat] of buckets.entries()) {
    const domain = normalizeRecordedDomain(rawHost)
    if (!domain) continue
    const category = classifyRecordedDomain(domain)
    const safeParent = category === 'core' ? computeSafeParentDomain(domain) : undefined
    items.push({
      domain,
      category,
      hits: stat.hits,
      bytes: stat.bytes,
      processes: Array.from(stat.processes).slice(0, 3),
      recommended: category === 'core',
      safeParent,
    })
  }
  items.sort(
    (a, b) =>
      priority[a.category] - priority[b.category] ||
      b.hits - a.hits ||
      b.bytes - a.bytes ||
      a.domain.localeCompare(b.domain),
  )
  return items
}
