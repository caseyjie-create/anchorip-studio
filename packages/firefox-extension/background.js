/* AnchorIP Studio Firefox Multi-Account Container -> Fixed IP Port Router */
const DEFAULT_PORT = 18199
let containerMap = {} // { [cookieStoreId]: { lineId, localPort, lineName } }
let studioPort = DEFAULT_PORT
let studioToken = ''

async function loadConfig() {
  const data = await browser.storage.local.get(['studioPort', 'studioToken', 'containerMap'])
  studioPort = Number(data.studioPort) || DEFAULT_PORT
  studioToken = String(data.studioToken || '')
  containerMap = data.containerMap && typeof data.containerMap === 'object' ? data.containerMap : {}
}

const readyPromise = loadConfig()

async function applyReconciledPorts(lines, snapshots = []) {
  if (!Array.isArray(lines) || !containerMap || typeof containerMap !== 'object') return
  const byId = new Map(lines.filter((l) => l && l.id).map((l) => [l.id, l]))
  const snapById = new Map(
    (Array.isArray(snapshots) ? snapshots : [])
      .filter((s) => s && s.lineId)
      .map((s) => [s.lineId, s]),
  )
  let changed = false
  const next = { ...containerMap }
  for (const [storeId, mapping] of Object.entries(next)) {
    if (!mapping?.lineId) continue
    const live = byId.get(mapping.lineId)
    const snap = snapById.get(mapping.lineId)
    const snapHealthy = Boolean(
      snap &&
        snap.listening !== false &&
        snap.gateState === 'active' &&
        !live?.manualPaused &&
        !live?.quotaPaused,
    )
    if (live && live.enabled !== false && !live.standby && Number(live.localPort) > 0 && snapHealthy) {
      if (
        Number(mapping.localPort) !== Number(live.localPort) ||
        mapping.lineName !== live.name ||
        mapping.failClosed
      ) {
        next[storeId] = {
          ...mapping,
          localPort: Number(live.localPort),
          lineName: live.name,
          failClosed: false,
        }
        changed = true
      }
    } else if (!mapping.failClosed || Number(mapping.localPort) !== 9) {
      // FAIL-CLOSED INVARIANT (Red Line #3): If a bound line was deleted, disabled, or moved to
      // Standby Pool, route to closed loopback port :9 — NEVER keep a stale reassignable port
      // and NEVER fail open to direct ISP connection!
      next[storeId] = {
        ...mapping,
        localPort: 9,
        failClosed: true,
      }
      changed = true
    }
  }
  if (changed) {
    containerMap = next
    try {
      await browser.storage.local.set({ containerMap: next })
    } catch {
      // Ignore storage write error
    }
  }
}

async function reconcileContainerPorts() {
  await readyPromise
  if (!studioToken) return
  try {
    const res = await fetch(`http://127.0.0.1:${studioPort}/api/v1/status`, {
      headers: { Authorization: `Bearer ${studioToken}` },
    })
    if (!res.ok) return
    const data = await res.json()
    await applyReconciledPorts(data.lines || [], data.snapshots || [])
  } catch {
    // Studio offline; retain last known mapping
  }
}

browser.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return
  if (changes.studioPort) studioPort = Number(changes.studioPort.newValue) || DEFAULT_PORT
  if (changes.studioToken) studioToken = String(changes.studioToken.newValue || '')
  if (changes.containerMap) containerMap = changes.containerMap.newValue || {}
})

browser.proxy.onRequest.addListener(
  async (details) => {
    await readyPromise
    const storeId = details.cookieStoreId
    if (!storeId || storeId === 'firefox-default') {
      return { type: 'direct' }
    }
    const mapping = containerMap[storeId]
    if (!mapping || !mapping.lineId) {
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
    const targetPort =
      mapping.failClosed || !(Number(mapping.localPort) > 0) ? 9 : Number(mapping.localPort)
    return {
      type: 'socks',
      host: '127.0.0.1',
      port: targetPort,
      proxyDNS: true,
    }
  },
  { urls: ['<all_urls>'] },
)

browser.runtime.onMessage.addListener(async (msg) => {
  if (msg?.type === 'FETCH_STUDIO_LINES') {
    await loadConfig()
    if (!studioToken) return { ok: false, error: '未配对本地 API 令牌' }
    try {
      const res = await fetch(`http://127.0.0.1:${studioPort}/api/v1/status`, {
        headers: { Authorization: `Bearer ${studioToken}` },
      })
      if (!res.ok) return { ok: false, status: res.status, error: `HTTP ${res.status}` }
      const data = await res.json()
      const liveLines = (data.lines || []).filter((l) => l.localPort > 0)
      const snapshots = data.snapshots || []
      await applyReconciledPorts(liveLines, snapshots)
      return { ok: true, lines: liveLines, snapshots, containerMap }
    } catch (e) {
      return { ok: false, error: String(e?.message || e) }
    }
  }
  return undefined
})

void readyPromise.then(() => reconcileContainerPorts())
setInterval(() => {
  void reconcileContainerPorts()
}, 60_000)
