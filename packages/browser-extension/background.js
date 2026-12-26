const ALARM_NAME = 'anchorip-studio-pac-sync'
const STALE_PROBE_SECS = 300
const OBSERVE_CACHE_TTL_MS = 2500
const observeCache = new Map()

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
  const h = String(host || '').trim().replace(/^\[|\]$/g, '').toLowerCase()
  const r = String(ruleDomain || '').trim().replace(/^\*\./, '').replace(/^\.+/, '').toLowerCase()
  if (!h || !r) return false
  if (r.includes('/')) {
    const [netStr, prefixStr] = r.split('/')
    const netInt = parseIpv4Uint(netStr)
    const hostInt = parseIpv4Uint(h)
    const prefix = Number(prefixStr)
    if (netInt !== null && hostInt !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0
      return ((hostInt & mask) >>> 0) === ((netInt & mask) >>> 0)
    }
  }
  return h === r || h.endsWith(`.${r}`)
}

function extractHostname(url) {
  try {
    const parsed = new URL(url || '')
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return ''
    return parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase()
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

function isBypassedHost(hostname, status) {
  const pool = [
    ...(status?.bypassHeavyDomains !== false ? DEFAULT_HEAVY_BYPASS : []),
    ...(Array.isArray(status?.bypassDomains) ? status.bypassDomains : []),
  ]
  return pool.some((d) => domainMatches(hostname, d))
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

function computeTabBadge(
  hostname,
  status,
  pacEnabled,
  sovereignty,
  recentHitCount = 0,
  studioOnline = true,
) {
  if (!hostname || !status || !Array.isArray(status.pacRules)) {
    return { text: '', color: '#059669' }
  }
  if (isBypassedHost(hostname, status)) {
    return { text: '', color: '#64748b' }
  }
  const matched = status.pacRules.find((r) => r.enabled && domainMatches(hostname, r.domain))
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
  if (!line || !line.enabled || !snap || !snap.listening) {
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
  return { text: cc, color: recentHitCount > 0 ? '#059669' : '#2563eb' }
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

async function fetchRecentGatewayHits(hostname, studioPort, studioToken) {
  if (!hostname || !studioToken) return 0
  const now = Date.now()
  const cacheKey = `${Number(studioPort) || 18199}:${hostname}`
  const cached = observeCache.get(cacheKey)
  if (cached && now - cached.ts < OBSERVE_CACHE_TTL_MS) {
    return cached.hits
  }
  try {
    const since = now - 5 * 60_000
    const res = await fetch(
      `http://127.0.0.1:${Number(studioPort) || 18199}/api/v1/observe?domain=${encodeURIComponent(hostname)}&since=${since}`,
      { headers: { Authorization: `Bearer ${studioToken}` } },
    )
    if (!res.ok) return 0
    const data = await res.json()
    const hits = Array.isArray(data.connections) ? data.connections.length : 0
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
  let recentHits = 0
  if (
    studioOnline &&
    host &&
    stored.pacEnabled &&
    sovereignty.ownedByUs &&
    stored.lastStatus?.pacRules?.some((r) => r.enabled && domainMatches(host, r.domain))
  ) {
    recentHits = await fetchRecentGatewayHits(host, stored.studioPort, stored.studioToken)
  }
  const { text, color } = computeTabBadge(
    host,
    stored.lastStatus,
    Boolean(stored.pacEnabled),
    sovereignty,
    recentHits,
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

async function syncWithStudio() {
  const { studioPort, studioToken, pacEnabled, lastPacHash } = await chrome.storage.local.get([
    'studioPort',
    'studioToken',
    'pacEnabled',
    'lastPacHash',
  ])
  if (!studioToken) return null

  const port = Number(studioPort) || 18199
  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/v1/status`, {
      headers: { Authorization: `Bearer ${studioToken}` },
    })
    if (!res.ok) {
      await chrome.storage.local.set({ studioOnline: false })
      await refreshActiveTabBadge()
      return null
    }
    const status = await res.json()
    let sovereignty = await checkProxySovereignty()

    const nextHash = status.pacHash || String(status.pacScript?.length || 0)
    if (
      pacEnabled &&
      !sovereignty.hijackedByOther &&
      status.pacScript &&
      (nextHash !== lastPacHash || !sovereignty.ownedByUs)
    ) {
      await applyPacScript(status.pacScript)
      sovereignty = await checkProxySovereignty()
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
    await chrome.storage.local.set({ studioOnline: false })
    await refreshActiveTabBadge()
    return null
  }
}

function ensureAlarm() {
  if (!chrome.alarms) return
  chrome.alarms.create(ALARM_NAME, { periodInMinutes: 1 })
}

if (typeof chrome !== 'undefined' && chrome.runtime) {
  chrome.runtime.onInstalled.addListener(() => {
    ensureAlarm()
    void syncWithStudio()
  })

  chrome.runtime.onStartup.addListener(() => {
    ensureAlarm()
    void syncWithStudio()
  })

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
    chrome.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
      if (changeInfo.url || changeInfo.status === 'complete') {
        void updateBadgeForTab(tab)
      }
    })
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === 'SYNC_NOW') {
      observeCache.clear()
      void syncWithStudio().then((st) => sendResponse({ ok: Boolean(st) }))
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
    return false
  })
}
