const ALARM_NAME = 'anchorip-studio-pac-sync'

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

function computeTabBadge(hostname, status, pacEnabled) {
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
  const line = (status.lines || []).find((l) => l.id === matched.lineId)
  const snap = (status.snapshots || []).find((s) => s.lineId === matched.lineId)
  if (snap?.gateState === 'pausedByLock') {
    return { text: 'LOCK', color: '#e11d48' }
  }
  if (!line || !line.enabled || !snap || !snap.listening) {
    return { text: 'STOP', color: '#e11d48' }
  }
  if (snap?.gateState === 'pausedManual') {
    return { text: 'OFF', color: '#d97706' }
  }
  if (!pacEnabled) {
    return { text: 'WAIT', color: '#64748b' }
  }
  const probe = status.probes?.[matched.lineId]
  const cc = (probe?.countryCode || line?.lockedCountryCode || 'IP').toUpperCase().slice(0, 4)
  return { text: cc, color: '#059669' }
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

async function updateBadgeForTab(tab) {
  if (!tab?.id) return
  const stored = await chrome.storage.local.get(['lastStatus', 'pacEnabled'])
  const host = extractHostname(tab.url)
  const { text, color } = computeTabBadge(host, stored.lastStatus, Boolean(stored.pacEnabled))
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
    if (!res.ok) return null
    const status = await res.json()

    const nextHash = status.pacHash || String(status.pacScript?.length || 0)
    if (pacEnabled && status.pacScript && nextHash !== lastPacHash) {
      await applyPacScript(status.pacScript)
    }

    await chrome.storage.local.set({
      lastStatus: status,
      lastPacHash: nextHash,
      lastSyncAt: Date.now(),
    })
    await refreshActiveTabBadge()
    return status
  } catch {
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
      void syncWithStudio().then((st) => sendResponse({ ok: Boolean(st) }))
      return true
    }
    if (msg?.type === 'UPDATE_BADGE') {
      void refreshActiveTabBadge().then(() => sendResponse({ ok: true }))
      return true
    }
    return false
  })
}
