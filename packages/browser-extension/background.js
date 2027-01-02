if (typeof importScripts === 'function') {
  importScripts('pac-builder.js')
}

const ALARM_NAME = 'anchorip-studio-pac-sync'
const STALE_PROBE_SECS = 300
const OBSERVE_CACHE_TTL_MS = 2500
const observeCache = new Map()
let syncGeneration = 0

function parseIpv4Uint(ip) {
  const parts = String(ip || '').trim().split('.')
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

function domainMatches(host, ruleDomain) {
  const h = String(host || '').trim().replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase()
  const r = String(ruleDomain || '').trim().replace(/^\*\./, '').replace(/^\.+|\.+$/g, '').toLowerCase()
  if (!h || !r) return false
  if (r.includes('/')) {
    const [netStr, prefixStr] = r.split('/')
    if (!/^\d{1,2}$/.test(prefixStr || '')) return false
    const netInt = parseIpv4Uint(netStr)
    const hostInt = parseIpv4Uint(h)
    const prefix = Number(prefixStr)
    if (netInt !== null && hostInt !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0
      return ((hostInt & mask) >>> 0) === ((netInt & mask) >>> 0)
    }
    return false
  }
  return h === r || h.endsWith(`.${r}`)
}

function extractHostname(url) {
  try {
    const parsed = new URL(url || '')
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return ''
    return parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase()
  } catch {
    return ''
  }
}

const DEFAULT_HEAVY_BYPASS = [
  'gvt1.com',
  'update.googleapis.com',
  'dl.google.com',
  'windowsupdate.com',
  'swcdn.apple.com',
]

function ruleSpecificityScore(raw) {
  const pb = typeof globalThis !== 'undefined' ? globalThis.AnchorPacBuilder : null
  const r = pb?.normalizeRuleTarget
    ? pb.normalizeRuleTarget(raw)
    : String(raw || '').trim().replace(/^\*\./, '').replace(/^\.+|\.+$/g, '').toLowerCase()
  if (!r) return 0
  if (parseIpv4Uint(r) !== null) return 30000
  if (r.includes('/')) {
    const prefix = Number(r.split('/')[1] || 0)
    return 20000 + prefix * 100 + r.length
  }
  return 10000 + r.split('.').length * 100 + r.length
}

function isPhysicalDirectHost(hostname, status) {
  const pool = Array.isArray(status?.directDomains)
    ? status.directDomains
    : Array.isArray(status?.smartRouter?.directDomains)
      ? status.smartRouter.directDomains
      : []
  return pool.some((d) => domainMatches(hostname, d))
}

function isBypassedHost(hostname, status) {
  const pool = [
    ...(status?.bypassHeavyDomains !== false ? DEFAULT_HEAVY_BYPASS : []),
    ...(Array.isArray(status?.bypassDomains) ? status.bypassDomains : []),
  ]
  return pool.some((d) => domainMatches(hostname, d))
}

function findActiveTempRoute(hostname, status) {
  if (!hostname || !Array.isArray(status?.tempRoutes)) return null
  const now = Date.now()
  let best = null
  let bestScore = -1
  for (const r of status.tempRoutes) {
    if (!r?.pattern || !r?.lineId) continue
    if (r.expiresAt != null) {
      const exp = Date.parse(r.expiresAt)
      if (!(exp > now)) continue
    }
    if (domainMatches(hostname, r.pattern)) {
      const score = ruleSpecificityScore(r.pattern)
      if (score > bestScore) {
        best = r
        bestScore = score
      }
    }
  }
  return best
}

async function checkProxySovereignty() {
  if (!chrome.proxy?.settings?.get) {
    return { levelOfControl: 'unknown', ownedByUs: false, hijackedByOther: false, mode: '' }
  }
  return new Promise((resolve) => {
    chrome.proxy.settings.get({ incognito: false }, (details) => {
      if (chrome.runtime.lastError || !details) {
        resolve({ levelOfControl: 'unknown', ownedByUs: false, hijackedByOther: false, mode: '' })
        return
      }
      const loc = details.levelOfControl || 'unknown'
      resolve({
        levelOfControl: loc,
        mode: details.value?.mode || '',
        ownedByUs: loc === 'controlled_by_this_extension',
        hijackedByOther: loc === 'controlled_by_other_extensions' || loc === 'not_controllable',
      })
    })
  })
}

async function setWebrtcLockdown(enabled) {
  const api = chrome.privacy?.network?.webRTCIPHandlingPolicy
  if (!api?.set || !api?.get) {
    return { ok: false, hijacked: false, value: null }
  }
  return new Promise((resolve) => {
    const verifyApplied = () => {
      const hadErr = Boolean(chrome.runtime.lastError)
      api.get({}, (details) => {
        if (chrome.runtime.lastError || !details) {
          resolve({ ok: false, hijacked: false, value: null })
          return
        }
        const loc = details.levelOfControl || 'unknown'
        const hijacked = loc === 'controlled_by_other_extensions' || loc === 'not_controllable'
        const val = details.value || null
        const ok =
          !hadErr &&
          !hijacked &&
          (enabled
            ? val === 'disable_non_proxied_udp' && loc === 'controlled_by_this_extension'
            : val !== 'disable_non_proxied_udp')
        resolve({ ok, hijacked, value: val })
      })
    }
    if (enabled) {
      api.set({ value: 'disable_non_proxied_udp', scope: 'regular' }, verifyApplied)
    } else {
      api.clear({ scope: 'regular' }, verifyApplied)
    }
  })
}

function probeAgeSeconds(probe) {
  if (!probe) return Infinity
  const raw = probe.sentinelCheckedAt || probe.probedAt
  const ts = raw ? Date.parse(raw) : NaN
  if (!Number.isFinite(ts)) return Infinity
  return Math.max(0, Math.floor((Date.now() - ts) / 1000))
}

function matchedRoute(hostname, status) {
  const temp = findActiveTempRoute(hostname, status)
  if (temp) return temp
  const pb = typeof globalThis !== 'undefined' ? globalThis.AnchorPacBuilder : null
  const norm = (raw) =>
    pb?.normalizeRuleTarget
      ? pb.normalizeRuleTarget(raw)
      : String(raw || '').trim().replace(/^\*\./, '').replace(/^\.+|\.+$/g, '').toLowerCase()

  const candidates = []
  const directPool = Array.isArray(status?.directDomains)
    ? status.directDomains
    : Array.isArray(status?.smartRouter?.directDomains)
      ? status.smartRouter.directDomains
      : []
  directPool.forEach((d, idx) => {
    const pat = norm(d)
    if (pat && domainMatches(hostname, pat)) {
      candidates.push({ kind: 'direct', pat, score: ruleSpecificityScore(pat), prio: 2, idx, rule: null })
    }
  })
  const bypassPool = [
    ...(status?.bypassHeavyDomains !== false ? DEFAULT_HEAVY_BYPASS : []),
    ...(Array.isArray(status?.bypassDomains) ? status.bypassDomains : []),
  ]
  bypassPool.forEach((d, idx) => {
    const pat = norm(d)
    if (pat && domainMatches(hostname, pat)) {
      candidates.push({ kind: 'bypass', pat, score: ruleSpecificityScore(pat), prio: 1, idx, rule: null })
    }
  })
  if (Array.isArray(status?.pacRules)) {
    status.pacRules.forEach((r, idx) => {
      if (!r?.enabled) return
      const pat = norm(r.domain)
      if (pat && domainMatches(hostname, pat)) {
        candidates.push({ kind: 'line', pat, score: ruleSpecificityScore(pat), prio: 0, idx, rule: r })
      }
    })
  }
  if (candidates.length === 0) return null
  candidates.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score
    if (b.prio !== a.prio) return b.prio - a.prio
    const cmp = a.pat.localeCompare(b.pat)
    if (cmp !== 0) return cmp
    return a.idx - b.idx
  })
  return candidates[0].kind === 'line' ? candidates[0].rule : null
}

function computeTabBadge(
  hostname,
  status,
  pacEnabled,
  sovereignty,
  observedLineId = null,
  studioOnline = true,
) {
  if (!hostname || !status) {
    return { text: '', color: '#059669' }
  }
  const matched = matchedRoute(hostname, status)
  if (!matched) {
    return { text: '', color: '#059669' }
  }
  if (!studioOnline) {
    return { text: 'OFF', color: '#e11d48' }
  }
  if (pacEnabled && sovereignty?.hijackedByOther) {
    return { text: 'ERR', color: '#e11d48' }
  }
  const line = (status.lines || []).find((l) => l.id === matched.lineId)
  const snap = (status.snapshots || []).find((s) => s.lineId === matched.lineId)
  if (snap?.gateState === 'pausedByLock') {
    return { text: 'LOCK', color: '#e11d48' }
  }
  if (snap?.gateState === 'verifying') {
    return { text: 'CHK', color: '#d97706' }
  }
  if (!line || line.standby || !line.enabled || !snap || !snap.listening) {
    return { text: 'STOP', color: '#e11d48' }
  }
  if (snap?.gateState === 'pausedManual') {
    return { text: 'OFF', color: '#d97706' }
  }
  if (!pacEnabled || !sovereignty?.ownedByUs) {
    return { text: 'WAIT', color: '#64748b' }
  }
  const probe = status.probes?.[matched.lineId]
  if (probe?.rotationDetected) {
    return { text: 'ROT', color: '#e11d48' }
  }
  const cc = (probe?.countryCode || line?.lockedCountryCode || 'IP').toUpperCase().slice(0, 3)
  if (!probe?.ok || probeAgeSeconds(probe) > STALE_PROBE_SECS) {
    return { text: `${cc}?`, color: '#d97706' }
  }
  // Emerald green ONLY when real traffic hit the gateway; cobalt blue when rule armed & fresh
  return { text: cc, color: observedLineId === matched.lineId ? '#059669' : '#2563eb' }
}

async function applyPacScript(pacScript) {
  if (!chrome.proxy?.settings || !pacScript) return
  await new Promise((resolve, reject) => {
    chrome.proxy.settings.set(
      { value: { mode: 'pac_script', pacScript: { data: pacScript } }, scope: 'regular' },
      () => (chrome.runtime.lastError ? reject(chrome.runtime.lastError) : resolve()),
    )
  })
}

async function fetchRecentGatewayHits(hostname, lineId, studioPort, studioToken) {
  if (!hostname || !lineId || !studioToken) return 0
  const now = Date.now()
  const cacheKey = `${Number(studioPort) || 18199}:${lineId}:${hostname}`
  const cached = observeCache.get(cacheKey)
  if (cached && now - cached.ts < OBSERVE_CACHE_TTL_MS) {
    return cached.hits
  }
  try {
    const since = now - globalThis.AnchorPacBuilder.OBSERVE_WINDOW_MS
    const res = await fetch(
      `http://127.0.0.1:${Number(studioPort) || 18199}/api/v1/observe?domain=${encodeURIComponent(hostname)}&since=${since}&routeHits=1`,
      { headers: { Authorization: `Bearer ${studioToken}` } },
    )
    if (!res.ok) return 0
    const data = await res.json()
    const hits = globalThis.AnchorPacBuilder.recentRouteHitCount(data, hostname, lineId)
    if (observeCache.size > 128) observeCache.clear()
    observeCache.set(cacheKey, { ts: now, hits })
    return hits
  } catch {
    return 0
  }
}

async function updateBadgeForTab(tab) {
  if (!tab?.id) return
  const stored = await chrome.storage.local.get([
    'lastStatus',
    'pacEnabled',
    'studioPort',
    'studioToken',
    'studioOnline',
  ])
  const studioOnline = stored.studioOnline !== false
  const host = extractHostname(tab.url)
  const sovereignty = await checkProxySovereignty()
  let observedLineId = null
  const lineId = matchedRoute(host, stored.lastStatus)?.lineId
  if (studioOnline && host && lineId && stored.pacEnabled && sovereignty.ownedByUs) {
    const hits = await fetchRecentGatewayHits(host, lineId, stored.studioPort, stored.studioToken)
    if (hits > 0) observedLineId = lineId
  }
  const { text, color } = computeTabBadge(
    host,
    stored.lastStatus,
    Boolean(stored.pacEnabled),
    sovereignty,
    observedLineId,
    studioOnline,
  )
  try {
    await chrome.action.setBadgeText({ tabId: tab.id, text })
    if (text) {
      await chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color })
    }
  } catch {
    // Tab may have closed mid-update
  }
}

async function refreshActiveTabBadge() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true })
    if (tabs?.[0]) {
      await updateBadgeForTab(tabs[0])
    }
  } catch {
    // Ignore when no browser window focused
  }
}

function detectExtensionClientId() {
  const ua = (typeof navigator !== 'undefined' && navigator.userAgent) || ''
  return /Edg\//i.test(ua) ? 'edge-mv3' : 'chrome-mv3'
}

function clearChromePacSettings() {
  return new Promise((resolve) => {
    if (!chrome.proxy?.settings?.clear) {
      resolve()
      return
    }
    chrome.proxy.settings.clear({ scope: 'regular' }, () => resolve())
  })
}

async function completePairedSetup(port, token) {
  await chrome.storage.local.set({
    studioPort: Number(port) || 18199,
    studioToken: String(token || ''),
    pacEnabled: true,
    offlineFailClosed: true,
  })
  await setWebrtcLockdown(true)
  const synced = await syncWithStudio()
  if (!synced) {
    return {
      ok: false,
      stage: 'sync_failed',
      error: 'Initial status sync failed; protection rules are not active yet.',
    }
  }
  const stored = await chrome.storage.local.get(['proxySovereignty'])
  const hijacked = Boolean(stored?.proxySovereignty?.hijackedByOther)
  return {
    ok: true,
    mode: hijacked ? 'chrome_hijacked' : 'chromium_pac',
  }
}

async function syncWithStudio() {
  const generation = ++syncGeneration
  const keys = ['studioPort', 'studioToken', 'pacEnabled', 'lastPacHash', 'offlineFailClosed']
  const original = await chrome.storage.local.get(keys)
  const { studioPort, studioToken, pacEnabled, lastPacHash } = original
  const offlineFailClosed = original.offlineFailClosed !== false
  if (!studioToken || generation !== syncGeneration) return null
  // An alarm can overlap an explicit sync, a popup PAC change or a new desktop pairing.
  const stillCurrent = async () => {
    const current = await chrome.storage.local.get(keys)
    return generation === syncGeneration && keys.every(key => current[key] === original[key])
  }

  const port = Number(studioPort) || 18199
  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/v1/status`, {
      headers: {
        Authorization: `Bearer ${studioToken}`,
        'X-AnchorIP-Client': detectExtensionClientId(),
      },
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const rawStatus = await res.json()
    const pacBuilder = typeof globalThis !== 'undefined' ? globalThis.AnchorPacBuilder : null
    const status = pacBuilder ? pacBuilder.stripRemotePacFields(rawStatus) : rawStatus
    let sovereignty = await checkProxySovereignty()

    const localPac = pacBuilder ? pacBuilder.buildLocalPacFromStatus(status) : null
    const nextHash = localPac?.pacHash || ''
    if (!(await stillCurrent())) return null
    if (
      pacEnabled &&
      !sovereignty.hijackedByOther &&
      localPac?.pacScript &&
      (nextHash !== lastPacHash || !sovereignty.ownedByUs)
    ) {
      await applyPacScript(localPac.pacScript)
      sovereignty = await checkProxySovereignty()
      if (!(await stillCurrent())) return null
    }

    await chrome.storage.local.set({
      lastStatus: status,
      lastPacHash: nextHash,
      lastSyncAt: Date.now(),
      proxySovereignty: sovereignty,
      studioOnline: true,
    })
    await refreshActiveTabBadge()
    return status
  } catch {
    if (!(await stillCurrent())) return null
    if (pacEnabled && !offlineFailClosed) {
      await clearChromePacSettings()
    }
    await chrome.storage.local.set({ studioOnline: false })
    await refreshActiveTabBadge()
    return null
  }
}

const MAX_SNIFF_HOSTS_PER_TAB = 80
const DEEP_SNIFF_PERM = {
  permissions: ['webRequest'],
  origins: ['http://*/*', 'https://*/*'],
}
const tabSniffSets = new Map()
const tabHydration = new Map()
const tabFlushQueue = new Map()
const tabFlushPending = new Set()
const tabGeneration = new Map()
const tabLastHost = new Map()
let globalSniffEpoch = 0
let deepSniffAttached = false

function sniffSessionKey(tabId) {
  return `sniff_tab_${tabId}`
}

function isIgnoredSniffHost(hostname) {
  return (
    !hostname ||
    hostname === '127.0.0.1' ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname === '::1' ||
    hostname === '[::1]'
  )
}

function bumpTabGen(tabId) {
  const next = (tabGeneration.get(tabId) || 0) + 1
  tabGeneration.set(tabId, next)
  return next
}

function trimSniffSet(set) {
  while (set.size > MAX_SNIFF_HOSTS_PER_TAB) {
    const oldest = set.values().next().value
    if (oldest === undefined) break
    set.delete(oldest)
  }
}

function scheduleTabSniffFlush(tabId) {
  if (!chrome.storage?.session) return
  if (tabFlushPending.has(tabId)) return
  tabFlushPending.add(tabId)
  const prev = tabFlushQueue.get(tabId) || Promise.resolve()
  const next = prev
    .catch(() => {})
    .then(async () => {
      tabFlushPending.delete(tabId)
      const epoch = globalSniffEpoch
      const key = sniffSessionKey(tabId)
      const set = tabSniffSets.get(tabId)
      if (!deepSniffAttached || epoch !== globalSniffEpoch || !set) {
        await chrome.storage.session.remove([key])
      } else {
        await chrome.storage.session.set({ [key]: Array.from(set) })
      }
    })
    .catch(() => {})
  tabFlushQueue.set(tabId, next)
}

async function ensureTabSniffSet(tabId) {
  if (tabSniffSets.has(tabId)) return tabSniffSets.get(tabId)
  if (tabHydration.has(tabId)) return tabHydration.get(tabId)
  const epoch = globalSniffEpoch
  const gen = tabGeneration.get(tabId) || 0
  const p = (async () => {
    const hydrated = new Set()
    if (chrome.storage?.session) {
      try {
        const key = sniffSessionKey(tabId)
        const cur = await chrome.storage.session.get([key])
        const list = Array.isArray(cur?.[key]) ? cur[key] : []
        for (const item of list) {
          if (typeof item === 'string' && !isIgnoredSniffHost(item)) {
            hydrated.add(item)
          }
        }
      } catch {
        // Session storage unavailable; fall back to in-memory set
      }
    }
    if (epoch !== globalSniffEpoch || (tabGeneration.get(tabId) || 0) !== gen) {
      return tabSniffSets.get(tabId) || new Set()
    }
    const existing = tabSniffSets.get(tabId)
    if (existing) {
      for (const h of existing) hydrated.add(h)
    }
    trimSniffSet(hydrated)
    tabSniffSets.set(tabId, hydrated)
    return hydrated
  })().finally(() => {
    if (tabHydration.get(tabId) === p) tabHydration.delete(tabId)
  })
  tabHydration.set(tabId, p)
  return p
}

function resetTabSniffSet(tabId, initialHost = '') {
  if (!Number.isInteger(tabId) || tabId < 0) return
  bumpTabGen(tabId)
  tabHydration.delete(tabId)
  const fresh = new Set()
  if (initialHost && !isIgnoredSniffHost(initialHost)) {
    fresh.add(initialHost)
    tabLastHost.set(tabId, initialHost)
  }
  tabSniffSets.set(tabId, fresh)
  scheduleTabSniffFlush(tabId)
}

function clearTabSniff(tabId) {
  bumpTabGen(tabId)
  tabHydration.delete(tabId)
  tabSniffSets.delete(tabId)
  tabFlushPending.delete(tabId)
  tabFlushQueue.delete(tabId)
  if (chrome.storage?.session) {
    void chrome.storage.session.remove([sniffSessionKey(tabId)]).catch?.(() => {})
  }
}

async function recordSniffHost(tabId, hostname) {
  if (!Number.isInteger(tabId) || tabId < 0 || isIgnoredSniffHost(hostname)) return
  if (!deepSniffAttached) return
  if (tabSniffSets.has(tabId)) {
    const set = tabSniffSets.get(tabId)
    if (set.has(hostname)) return
    set.add(hostname)
    trimSniffSet(set)
    scheduleTabSniffFlush(tabId)
    return
  }
  const epoch = globalSniffEpoch
  const genBefore = tabGeneration.get(tabId) || 0
  const set = await ensureTabSniffSet(tabId)
  if (!deepSniffAttached || epoch !== globalSniffEpoch) return
  if ((tabGeneration.get(tabId) || 0) !== genBefore) return
  if (set.has(hostname)) return
  set.add(hostname)
  trimSniffSet(set)
  scheduleTabSniffFlush(tabId)
}

function handleBeforeRequestSniff(details) {
  if (!details || details.tabId < 0 || !details.url) return
  const host = extractHostname(details.url)
  if (!host) return
  if (details.type === 'main_frame') {
    resetTabSniffSet(details.tabId, host)
  } else {
    void recordSniffHost(details.tabId, host)
  }
}

async function hasDeepSniffPermission() {
  if (!chrome.permissions?.contains || !chrome.webRequest?.onBeforeRequest) {
    return false
  }
  try {
    return Boolean(await chrome.permissions.contains(DEEP_SNIFF_PERM))
  } catch {
    return false
  }
}

function detachDeepSniffListener() {
  if (chrome.webRequest?.onBeforeRequest?.removeListener) {
    try {
      chrome.webRequest.onBeforeRequest.removeListener(handleBeforeRequestSniff)
    } catch {
      // Ignore if not registered
    }
  }
  deepSniffAttached = false
}

async function purgeAllSniffSessionData() {
  globalSniffEpoch += 1
  tabSniffSets.clear()
  tabHydration.clear()
  tabFlushPending.clear()
  tabFlushQueue.clear()
  tabGeneration.clear()
  if (!chrome.storage?.session) return
  try {
    const all = await chrome.storage.session.get(null)
    const keys = Object.keys(all || {}).filter((k) => k.startsWith('sniff_tab_'))
    if (keys.length > 0) {
      await chrome.storage.session.remove(keys)
    }
  } catch {
    // Ignore session storage errors
  }
}

async function disableDeepSniffAndPurge() {
  detachDeepSniffListener()
  await purgeAllSniffSessionData()
}

async function attachDeepSniffListenerIfPermitted() {
  const ok = await hasDeepSniffPermission()
  if (!ok) {
    if (deepSniffAttached || tabSniffSets.size > 0) {
      await disableDeepSniffAndPurge()
    } else {
      detachDeepSniffListener()
    }
    return false
  }
  if (!deepSniffAttached && chrome.webRequest?.onBeforeRequest) {
    try {
      if (!chrome.webRequest.onBeforeRequest.hasListener?.(handleBeforeRequestSniff)) {
        chrome.webRequest.onBeforeRequest.addListener(handleBeforeRequestSniff, {
          urls: ['http://*/*', 'https://*/*'],
        })
      }
      deepSniffAttached = true
    } catch {
      deepSniffAttached = false
    }
  }
  return deepSniffAttached
}

async function handleNonDeepTabUrlUpdate(tabId, nextHost) {
  const prevHost = tabLastHost.get(tabId)
  if (nextHost) tabLastHost.set(tabId, nextHost)
  else tabLastHost.delete(tabId)
  if (deepSniffAttached) return
  if (prevHost !== undefined) {
    if (prevHost !== nextHost) clearTabSniff(tabId)
    return
  }
  if (!nextHost) {
    clearTabSniff(tabId)
    return
  }
  if (chrome.storage?.session) {
    try {
      const key = sniffSessionKey(tabId)
      const cur = await chrome.storage.session.get([key])
      const list = Array.isArray(cur?.[key]) ? cur[key] : []
      if (list.length > 0 && list[0] !== nextHost) {
        clearTabSniff(tabId)
      }
    } catch {
      // Ignore
    }
  }
}

function ensureAlarm() {
  if (!chrome.alarms) return
  chrome.alarms.create(ALARM_NAME, { periodInMinutes: 1 })
}

if (typeof chrome !== 'undefined' && chrome.runtime) {
  chrome.runtime.onInstalled.addListener(() => {
    ensureAlarm()
    void attachDeepSniffListenerIfPermitted()
    void syncWithStudio()
  })

  chrome.runtime.onStartup.addListener(() => {
    ensureAlarm()
    void attachDeepSniffListenerIfPermitted()
    void syncWithStudio()
  })

  if (chrome.permissions?.onAdded) {
    chrome.permissions.onAdded.addListener(() => {
      void attachDeepSniffListenerIfPermitted()
    })
  }

  if (chrome.permissions?.onRemoved) {
    chrome.permissions.onRemoved.addListener(() => {
      void (async () => {
        const stillOk = await hasDeepSniffPermission()
        if (!stillOk) {
          await disableDeepSniffAndPurge()
        }
      })()
    })
  }

  void attachDeepSniffListenerIfPermitted()

  if (chrome.alarms) {
    chrome.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === ALARM_NAME) {
        void syncWithStudio()
      }
    })
  }

  if (chrome.tabs) {
    chrome.tabs.onActivated.addListener(({ tabId }) => {
      chrome.tabs.get(tabId, (tab) => {
        if (!chrome.runtime.lastError && tab) {
          void updateBadgeForTab(tab)
        }
      })
    })
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      if (changeInfo.url) {
        const nextHost = extractHostname(changeInfo.url)
        if (deepSniffAttached) {
          if (nextHost) tabLastHost.set(tabId, nextHost)
          else tabLastHost.delete(tabId)
        } else {
          void handleNonDeepTabUrlUpdate(tabId, nextHost)
        }
      }
      if (changeInfo.url || changeInfo.status === 'complete') {
        void updateBadgeForTab(tab)
      }
    })
    chrome.tabs.onRemoved.addListener((tabId) => {
      tabLastHost.delete(tabId)
      clearTabSniff(tabId)
    })
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === 'SYNC_NOW') {
      observeCache.clear()
      void syncWithStudio().then((st) => sendResponse({ ok: Boolean(st) }))
      return true
    }
    if (msg?.type === 'START_ONE_CLICK_PAIR') {
      const port = Number(msg.port) || 18199
      void fetch(`http://127.0.0.1:${port}/api/v1/extension/pair-request`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-AnchorIP-Client': detectExtensionClientId(),
        },
        body: '{}',
      })
        .then(async (r) => {
          const data = await r.json().catch(() => ({}))
          sendResponse(r.ok ? { ok: true, ...data, port } : { ok: false, error: data.error || `HTTP ${r.status}` })
        })
        .catch((e) => sendResponse({ ok: false, error: String(e?.message || e) }))
      return true
    }
    if (msg?.type === 'POLL_ONE_CLICK_PAIR') {
      const port = Number(msg.port) || 18199
      void fetch(`http://127.0.0.1:${port}/api/v1/extension/pair-poll`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ requestId: msg.requestId, pollSecret: msg.pollSecret }),
      })
        .then(async (r) => {
          const data = await r.json().catch(() => ({}))
          if (data?.status === 'approved' && data?.token) {
            await completePairedSetup(data.port || port, data.token)
            sendResponse({ status: 'approved' })
            return
          }
          sendResponse(data)
        })
        .catch(() => sendResponse({ status: 'pending' }))
      return true
    }
    if (msg?.type === 'EXCHANGE_PAIR_TICKET') {
      const port = Number(msg.port) || 18199
      void fetch(`http://127.0.0.1:${port}/api/v1/extension/exchange-ticket`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-AnchorIP-Client': detectExtensionClientId(),
        },
        body: JSON.stringify({ ticket: msg.ticket }),
      })
        .then(async (r) => {
          const data = await r.json().catch(() => ({}))
          if (r.ok && data?.ok && data?.token) {
            await completePairedSetup(data.port || port, data.token)
            sendResponse({ ok: true })
          } else {
            sendResponse({ ok: false, error: data?.error || `HTTP ${r.status}` })
          }
        })
        .catch((e) => sendResponse({ ok: false, error: String(e?.message || e) }))
      return true
    }
    if (msg?.type === 'UPDATE_BADGE') {
      void refreshActiveTabBadge().then(() => sendResponse({ ok: true }))
      return true
    }
    if (msg?.type === 'SET_WEBRTC_LOCK') {
      void setWebrtcLockdown(Boolean(msg.enabled)).then((result) => sendResponse(result))
      return true
    }
    if (msg?.type === 'GET_TAB_SNIFF_HOSTS') {
      const tabId = Number(msg.tabId)
      void (async () => {
        const permitted = await hasDeepSniffPermission()
        if (!permitted) {
          if (deepSniffAttached || tabSniffSets.size > 0) {
            await disableDeepSniffAndPurge()
          }
          sendResponse({ hosts: [], deepActive: false })
          return
        }
        if (!deepSniffAttached) {
          await attachDeepSniffListenerIfPermitted()
        }
        const deepActive = Boolean(permitted && deepSniffAttached)
        if (!Number.isInteger(tabId) || tabId < 0) {
          sendResponse({ hosts: [], deepActive })
          return
        }
        if (tabSniffSets.has(tabId)) {
          sendResponse({ hosts: Array.from(tabSniffSets.get(tabId)), deepActive })
          return
        }
        if (!chrome.storage?.session) {
          sendResponse({ hosts: [], deepActive })
          return
        }
        try {
          const hydrated = await ensureTabSniffSet(tabId)
          sendResponse({ hosts: Array.from(hydrated), deepActive })
        } catch {
          sendResponse({ hosts: [], deepActive })
        }
      })()
      return true
    }
    if (msg?.type === 'ENABLE_DEEP_SNIFF') {
      void attachDeepSniffListenerIfPermitted().then((ok) => sendResponse({ ok }))
      return true
    }
    if (msg?.type === 'DISABLE_DEEP_SNIFF') {
      void disableDeepSniffAndPurge().then(() => sendResponse({ ok: true, deepActive: false }))
      return true
    }
    return false
  })
}
