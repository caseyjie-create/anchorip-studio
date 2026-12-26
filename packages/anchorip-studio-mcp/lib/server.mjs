import fs from 'node:fs'

const PKG_VERSION = (() => {
  try {
    const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
    return String(pkg.version || '1.2.0')
  } catch {
    return '1.2.0'
  }
})()

export const TOOLS = [
  {
    name: 'list_lines',
    description: 'List configured fixed residential IP lines, their local ports (:18101+), protection mode, and live verified exit IP & purity grade (zero credentials exposed).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'list_workspaces',
    description: 'List configured isolated browser/terminal workspaces, their bound fixed IP lineId, and loopback CDP automation ports (zero local paths or credentials exposed).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'get_upstream_health',
    description: 'Check read-only local upstream proxy status, latency, active failover slot, and whether upstream region drifted.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'observe_domain',
    description: 'Check which fixed IP line a domain is bound to in PAC rules and inspect recent live gateway connections for that domain.',
    inputSchema: {
      type: 'object',
      properties: { domain: { type: 'string', description: 'Hostname, e.g. api.anthropic.com or chatgpt.com' } },
      required: ['domain'],
      additionalProperties: false,
    },
  },
  {
    name: 'diagnose_status',
    description: 'Summarize AnchorIP Studio overall protection health, paused lines, upstream status, and PAC rules.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
]

export function normalizeObserveDomain(raw) {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed) {
    throw new Error('Invalid domain: non-empty hostname or IPv4 literal is required')
  }
  const cleanHost = trimmed
    .replace(/^https?:\/\//i, '')
    .replace(/\/$/, '')
    .toLowerCase()
  if (!cleanHost || cleanHost.length > 253) {
    throw new Error(`Invalid domain: "${trimmed}"`)
  }
  const isIpv4 =
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(cleanHost) &&
    cleanHost.split('.').every((octet) => Number(octet) >= 0 && Number(octet) <= 255)
  const isHostname =
    !isIpv4 &&
    !/^\d+$/.test(cleanHost.split('.').at(-1) || '') &&
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(cleanHost)
  if (!isIpv4 && !isHostname) {
    throw new Error(
      `Invalid domain "${trimmed}": expected a valid hostname (e.g. api.anthropic.com) or IPv4 literal`,
    )
  }
  return cleanHost
}

export function createStudioMcpHandler({ baseUrl, token, fetchImpl = fetch }) {
  async function apiGet(path) {
    const res = await fetchImpl(`${baseUrl}${path}`, {
      headers: { Authorization: `Bearer ${token}` },
    })
    if (!res.ok) throw new Error(`AnchorIP Studio local API HTTP ${res.status}`)
    return await res.json()
  }

  return async function handleJsonRpc(req) {
    if (!req || typeof req !== 'object') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } }
    }
    const { id, method, params } = req
    if (id === undefined || id === null || String(method || '').startsWith('notifications/')) {
      return null
    }
    if (method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} }
    }
    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          serverInfo: { name: 'anchorip-studio-mcp', version: PKG_VERSION },
          capabilities: { tools: {} },
        },
      }
    }
    if (method === 'tools/list') {
      return { jsonrpc: '2.0', id, result: { tools: TOOLS } }
    }
    if (method === 'tools/call') {
      const name = params?.name
      const args = params?.arguments || {}
      try {
        let data
        if (name === 'list_lines') {
          const st = await apiGet('/api/v1/status')
          data = (st.lines || [])
            .filter((l) => !l.standby)
            .map((l) => ({
              id: l.id,
              name: l.name,
              regionTag: l.regionTag ?? null,
              localPort: l.localPort,
              enabled: l.enabled === undefined ? true : Boolean(l.enabled),
              standby: Boolean(l.standby),
              chainMode: l.chainMode ?? null,
              protectionMode: l.protectionMode ?? null,
              lockedIp: l.lockedIp ?? null,
              lockedCountryCode: l.lockedCountryCode ?? null,
              tags: Array.isArray(l.tags) ? l.tags : [],
              snapshot: st.snapshots?.find((s) => s.lineId === l.id) || null,
              probe: st.probes?.[l.id] || null,
            }))
        } else if (name === 'list_workspaces') {
          const st = await apiGet('/api/v1/status')
          data = (st.workspaces || []).map((w) => ({
            id: w.id,
            name: w.name,
            kind: w.kind,
            lineId: w.lineId,
            browser: w.browser ?? null,
            cdpEnabled: Boolean(w.cdpEnabled),
            cdpPort: w.cdpPort ?? null,
            cdpEndpoint: w.cdpEnabled && w.cdpPort ? `http://127.0.0.1:${w.cdpPort}` : null,
          }))
        } else if (name === 'get_upstream_health') {
          const st = await apiGet('/api/v1/status')
          data = st.upstreamHealth || { reachable: false }
        } else if (name === 'observe_domain') {
          const domain = normalizeObserveDomain(args.domain)
          data = await apiGet(`/api/v1/observe?domain=${encodeURIComponent(domain)}`)
        } else if (name === 'diagnose_status') {
          const st = await apiGet('/api/v1/status')
          const activeLines = (st.lines || []).filter((l) => !l.standby)
          const snaps = st.snapshots || []
          const paused = snaps.filter((s) => s.gateState === 'pausedByLock')
          const verifying = snaps.filter((s) => s.gateState === 'verifying')
          const pausedManual = snaps.filter((s) => s.gateState === 'pausedManual')
          const rotating = activeLines
            .filter((l) => st.probes?.[l.id]?.rotationDetected)
            .map((l) => ({ name: l.name, port: l.localPort, witnessIps: st.probes?.[l.id]?.witnessIps || [] }))
          data = {
            version: st.version,
            upstreamReachable: Boolean(st.upstreamHealth?.reachable),
            upstreamCountry: st.upstreamHealth?.countryCode || null,
            totalLines: activeLines.length,
            pausedByLockCount: paused.length,
            pausedLines: paused.map((p) => ({ name: p.lineName, port: p.localPort, reason: p.pauseReason })),
            verifyingCount: verifying.length,
            verifyingLines: verifying.map((v) => ({ name: v.lineName, port: v.localPort, reason: v.pauseReason })),
            pausedManualCount: pausedManual.length,
            rotatingLines: rotating,
            pacRuleCount: (st.pacRules || []).length,
          }
        } else {
          return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } }
        }
        return {
          jsonrpc: '2.0',
          id,
          result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] },
        }
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id,
          result: { isError: true, content: [{ type: 'text', text: String(err.message || err) }] },
        }
      }
    }
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported method: ${method}` } }
  }
}
