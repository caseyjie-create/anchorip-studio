import fs from 'node:fs'

const PKG_VERSION = (() => {
  try {
    const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
    return String(pkg.version || '1.3.4')
  } catch {
    return '1.3.4'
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
  {
    name: 'preflight_line',
    description: 'Read-only preflight check for a specific fixed IP line: verifies Fail-Closed gate state, live exit IP, purity grade, and remaining daily quota.',
    inputSchema: {
      type: 'object',
      properties: { lineId: { type: 'string', description: 'Line ID from list_lines' } },
      required: ['lineId'],
      additionalProperties: false,
    },
  },
  {
    name: 'lease_workspace',
    description: 'Lease an explicitly allowlisted isolated browser workspace for AI Agent automation. Enforces Fail-Closed gate, 24h anti-association check, pre-launch snapshot, per-lease byte budget & allowedDomains sandbox, and returns loopback CDP endpoint. Requires opt-in authorization in AnchorIP Studio Settings.',
    inputSchema: {
      type: 'object',
      properties: {
        workspaceId: { type: 'string', description: 'Workspace ID from list_workspaces' },
        purpose: { type: 'string', description: 'Short task purpose for audit trail' },
        budgetMb: {
          type: 'integer',
          minimum: 10,
          maximum: 50000,
          description: 'Hard traffic budget in MB for this lease (10-50000 MB, <=16KB cutoff precision)',
        },
        allowedDomains: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional strict domain whitelist scoped strictly to this Agent lease',
        },
        ttlMins: {
          type: 'integer',
          minimum: 5,
          maximum: 720,
          description: 'Lease auto-expiration TTL in minutes (5-720)',
        },
      },
      required: ['workspaceId'],
      additionalProperties: false,
    },
  },
  {
    name: 'request_human_handoff',
    description: 'Pause AI automation and alert the human operator (desktop notification + configured Webhook) when encountering CAPTCHA, 2FA, or manual login on a leased workspace.',
    inputSchema: {
      type: 'object',
      properties: {
        leaseId: { type: 'string' },
        reason: { type: 'string', description: 'Why human intervention is needed (e.g. Cloudflare Turnstile or SMS 2FA)' },
      },
      required: ['leaseId', 'reason'],
      additionalProperties: false,
    },
  },
  {
    name: 'get_lease_status',
    description: 'Poll an active AI Agent workspace lease for budget consumption and Human-in-the-Loop resume status.',
    inputSchema: {
      type: 'object',
      properties: { leaseId: { type: 'string' } },
      required: ['leaseId'],
      additionalProperties: false,
    },
  },
  {
    name: 'release_workspace',
    description: 'Release a leased AI Agent workspace and immediately close its isolated per-lease sandbox proxy port.',
    inputSchema: {
      type: 'object',
      properties: {
        leaseId: { type: 'string' },
      },
      required: ['leaseId'],
      additionalProperties: false,
    },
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

export function createStudioMcpHandler({
  baseUrl,
  token,
  getConnectionConfig = null,
  fetchImpl = fetch,
}) {
  function resolveConn() {
    if (typeof getConnectionConfig === 'function') {
      const next = getConnectionConfig()
      if (next && typeof next === 'object') {
        return {
          baseUrl: next.baseUrl || baseUrl,
          token: next.token ?? token,
        }
      }
    }
    return { baseUrl, token }
  }

  async function apiGet(path) {
    const conn = resolveConn()
    const init = {
      headers: { Authorization: `Bearer ${conn.token}` },
    }
    if (fetchImpl === fetch && typeof AbortSignal?.timeout === 'function') {
      init.signal = AbortSignal.timeout(8_000)
    }
    const res = await fetchImpl(`${conn.baseUrl}${path}`, init)
    const body = await res.json().catch(() => ({}))
    if (!res.ok) {
      throw new Error(body?.message || body?.error || `AnchorIP Studio local API HTTP ${res.status}`)
    }
    return body
  }

  async function apiPost(path, payload) {
    const conn = resolveConn()
    const init = {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${conn.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    }
    if (fetchImpl === fetch && typeof AbortSignal?.timeout === 'function') {
      init.signal = AbortSignal.timeout(30_000)
    }
    const res = await fetchImpl(`${conn.baseUrl}${path}`, init)
    const body = await res.json().catch(() => ({}))
    if (!res.ok) {
      throw new Error(body?.message || body?.error || `AnchorIP Studio local API HTTP ${res.status}`)
    }
    return body
  }

  async function handleSingle(req) {
    if (!req || typeof req !== 'object' || Array.isArray(req) || typeof req.method !== 'string') {
      return { jsonrpc: '2.0', id: req?.id ?? null, error: { code: -32600, message: 'Invalid Request' } }
    }
    const { id, method, params } = req
    if (id === undefined || id === null || method.startsWith('notifications/')) {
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
          const up = st.upstreamHealth
          data = up
            ? {
                reachable: Boolean(up.reachable),
                activeSlot: up.activeSlot ?? null,
                countryCode: up.countryCode ?? null,
                country: up.country ?? null,
                city: up.city ?? null,
                latencyMs: up.latencyMs ?? null,
                regionDrifted: Boolean(up.regionDrifted),
                directOnline: Boolean(up.directOnline),
                checkedAt: up.checkedAt ?? null,
                error: up.error ?? null,
              }
            : { reachable: false }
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
        } else if (name === 'preflight_line') {
          const lineId = String(args.lineId || '').trim()
          if (!lineId) throw new Error('lineId is required')
          data = await apiGet(`/api/v1/agent/preflight?lineId=${encodeURIComponent(lineId)}`)
        } else if (name === 'lease_workspace') {
          const workspaceId = String(args.workspaceId || '').trim()
          if (!workspaceId) throw new Error('workspaceId is required')
          const { allowedDomains } = args
          if (
            allowedDomains !== undefined &&
            (!Array.isArray(allowedDomains) || allowedDomains.some((entry) => typeof entry !== 'string'))
          ) {
            throw new Error('allowedDomains must be an array of strings')
          }
          for (const [field, min, max] of [['budgetMb', 10, 50_000], ['ttlMins', 5, 720]]) {
            const value = args[field]
            if (value !== undefined && (!Number.isInteger(value) || value < min || value > max)) {
              throw new Error(`${field} must be an integer between ${min} and ${max}`)
            }
          }
          data = await apiPost('/api/v1/agent/lease', {
            workspaceId,
            purpose: args.purpose ? String(args.purpose) : 'MCP Agent Task',
            budgetMb: args.budgetMb,
            allowedDomains,
            ttlMins: args.ttlMins,
          })
        } else if (name === 'request_human_handoff') {
          const leaseId = String(args.leaseId || '').trim()
          const reason = String(args.reason || '').trim()
          if (!leaseId || !reason) throw new Error('leaseId and reason are required')
          data = await apiPost('/api/v1/agent/handoff', { leaseId, reason })
        } else if (name === 'get_lease_status') {
          const leaseId = String(args.leaseId || '').trim()
          if (!leaseId) throw new Error('leaseId is required')
          data = await apiGet(`/api/v1/agent/lease?leaseId=${encodeURIComponent(leaseId)}`)
        } else if (name === 'release_workspace') {
          const leaseId = String(args.leaseId || '').trim()
          if (!leaseId) throw new Error('leaseId is required')
          data = await apiPost('/api/v1/agent/release', { leaseId })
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

  return async function handleJsonRpc(req) {
    if (Array.isArray(req)) {
      if (req.length === 0) {
        return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } }
      }
      const results = []
      for (const item of req) {
        const resp = await handleSingle(item)
        if (resp !== null) results.push(resp)
      }
      return results.length > 0 ? results : null
    }
    return await handleSingle(req)
  }
}
