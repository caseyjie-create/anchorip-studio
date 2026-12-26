export const TOOLS = [
  {
    name: 'list_lines',
    description: 'List configured fixed residential IP lines, their local ports (:18101+), protection mode, and live verified exit IP & purity grade (zero credentials exposed).',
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

export function createStudioMcpHandler({ baseUrl, token, fetchImpl = fetch }) {
  async function apiGet(path) {
    const res = await fetchImpl(`${baseUrl}${path}`, {
      headers: { Authorization: `Bearer ${token}` },
    })
    if (!res.ok) throw new Error(`AnchorIP Studio local API HTTP ${res.status}`)
    return await res.json()
  }

  return async function handleJsonRpc(req) {
    const { id, method, params } = req
    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2024-11-05',
          serverInfo: { name: 'anchorip-studio-mcp', version: '1.1.0' },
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
          data = st.lines.map((l) => ({
            ...l,
            snapshot: st.snapshots?.find((s) => s.lineId === l.id) || null,
            probe: st.probes?.[l.id] || null,
          }))
        } else if (name === 'get_upstream_health') {
          const st = await apiGet('/api/v1/status')
          data = st.upstreamHealth || { reachable: false }
        } else if (name === 'observe_domain') {
          const domain = String(args.domain || '').trim()
          data = await apiGet(`/api/v1/observe?domain=${encodeURIComponent(domain)}`)
        } else if (name === 'diagnose_status') {
          const st = await apiGet('/api/v1/status')
          const snaps = st.snapshots || []
          const paused = snaps.filter((s) => s.gateState === 'pausedByLock')
          const verifying = snaps.filter((s) => s.gateState === 'verifying')
          const pausedManual = snaps.filter((s) => s.gateState === 'pausedManual')
          const rotating = (st.lines || [])
            .filter((l) => st.probes?.[l.id]?.rotationDetected)
            .map((l) => ({ name: l.name, port: l.localPort, witnessIps: st.probes?.[l.id]?.witnessIps || [] }))
          data = {
            version: st.version,
            upstreamReachable: Boolean(st.upstreamHealth?.reachable),
            upstreamCountry: st.upstreamHealth?.countryCode || null,
            totalLines: (st.lines || []).length,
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
    if (method === 'notifications/initialized') return null
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported method: ${method}` } }
  }
}
