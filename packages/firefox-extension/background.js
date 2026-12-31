/* AnchorIP Studio Firefox Multi-Account Container -> Fixed IP Port Router */
const DEFAULT_PORT = 18199
const SYNC_PERIOD_MS = 60_000
const SYNC_TIMEOUT_MS = 5_000
let containerMap = null // { [cookieStoreId]: { lineId, lineName } }
let studioPort = DEFAULT_PORT
let studioToken = ''
let syncGeneration = 0
let verifiedUntil = 0
const verifiedPorts = new Map()

function setPairing(port, token) {
  const nextPort = Number(port) || DEFAULT_PORT
  const nextToken = String(token || '')
  if (nextPort !== studioPort || nextToken !== studioToken) {
    studioPort = nextPort
    studioToken = nextToken
    syncGeneration++
    verifiedPorts.clear()
  }
}

async function loadConfig() {
  try {
    const data = await browser.storage.local.get(['studioPort', 'studioToken', 'containerMap'])
    setPairing(data.studioPort, data.studioToken)
    containerMap = data.containerMap && typeof data.containerMap === 'object' ? data.containerMap : {}
  } catch {
    setPairing(DEFAULT_PORT, '')
    containerMap = null
  }
}

const readyPromise = loadConfig()

function applyReconciledPorts(lines, snapshots, requestedAt) {
  const snapById = new Map(snapshots.map((s) => [s.lineId, s]))
  verifiedPorts.clear()
  // A suspended browser can miss its periodic refresh while Studio reallocates ports.
  verifiedUntil = requestedAt + SYNC_PERIOD_MS + SYNC_TIMEOUT_MS
  for (const line of lines) {
    const snap = snapById.get(line.id)
    if (
      line.enabled && !line.standby && !line.manualPaused && !line.quotaPaused &&
      Number.isInteger(line.localPort) && line.localPort > 0 && line.localPort <= 65535 &&
      snap?.listening && snap.gateState === 'active' && snap.localPort === line.localPort
    ) {
      verifiedPorts.set(line.id, line.localPort)
    }
  }

  // Only the user's line selection persists. A port from an earlier session may now belong to another line.
  const next = { ...containerMap }
  for (const [storeId, mapping] of Object.entries(next)) {
    if (!mapping?.lineId) continue
    const port = verifiedPorts.get(mapping.lineId)
    next[storeId] = { ...mapping, localPort: port || 9, failClosed: !port }
  }
  return next
}

async function reconcileContainerPorts() {
  await readyPromise
  if (!containerMap) await loadConfig()
  if (!studioToken) return { ok: false, error: '未配对本地 API 令牌' }
  const generation = ++syncGeneration
  const requestedAt = Date.now()
  try {
    const res = await fetch(`http://127.0.0.1:${studioPort}/api/v1/status`, {
      headers: { Authorization: `Bearer ${studioToken}` },
      signal: AbortSignal.timeout(SYNC_TIMEOUT_MS),
    })
    const data = res.ok ? await res.json() : null
    if (generation !== syncGeneration) return { ok: false, error: 'Status changed' }
    if (Date.now() - requestedAt > SYNC_TIMEOUT_MS) throw new Error('Status timed out')
    if (!res.ok) {
      verifiedPorts.clear()
      return { ok: false, status: res.status, error: `HTTP ${res.status}` }
    }
    const lines = data.lines.filter((line) => line?.id && line.localPort > 0)
    const snapshots = Array.isArray(data.snapshots) ? data.snapshots : []
    return { ok: true, lines, snapshots, containerMap: applyReconciledPorts(lines, snapshots, requestedAt) }
  } catch (e) {
    if (generation === syncGeneration) verifiedPorts.clear()
    return { ok: false, error: String(e?.message || e) }
  }
}

browser.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return
  setPairing(
    changes.studioPort ? changes.studioPort.newValue : studioPort,
    changes.studioToken ? changes.studioToken.newValue : studioToken,
  )
  if (changes.containerMap) containerMap = changes.containerMap.newValue || {}
})

browser.proxy.onRequest.addListener(
  async (details) => {
    await readyPromise
    const storeId = details.cookieStoreId
    if (!storeId || storeId === 'firefox-default') {
      return { type: 'direct' }
    }
    const mapping = containerMap?.[storeId]
    if (containerMap && !mapping?.lineId) {
      return { type: 'direct' }
    }
    // Exempt local loopback requests to AnchorIP Studio / local dev servers, but Fail-Closed :9 on malformed URLs
    try {
      const u = new URL(details.url)
      const h = u.hostname.toLowerCase()
      if (h === '127.0.0.1' || h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '[::1]') {
        return { type: 'direct' }
      }
    } catch {
      return {
        type: 'socks',
        host: '127.0.0.1',
        port: 9,
        proxyDNS: true,
      }
    }
    return {
      type: 'socks',
      host: '127.0.0.1',
      port: Date.now() < verifiedUntil ? verifiedPorts.get(mapping?.lineId) || 9 : 9,
      proxyDNS: true,
    }
  },
  { urls: ['<all_urls>'] },
)

browser.runtime.onMessage.addListener(async (msg) => {
  if (msg?.type === 'FETCH_STUDIO_LINES') {
    await loadConfig()
    return reconcileContainerPorts()
  }
  return undefined
})

void readyPromise.then(() => reconcileContainerPorts())
setInterval(() => {
  void reconcileContainerPorts()
}, SYNC_PERIOD_MS)
