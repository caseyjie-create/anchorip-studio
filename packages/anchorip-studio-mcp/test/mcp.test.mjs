import assert from 'node:assert/strict'
import fs from 'node:fs'
import test from 'node:test'
import { createStudioMcpHandler } from '../lib/server.mjs'

const PKG = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

test('MCP server handles initialize, tools/list, list_lines, observe_domain, and diagnose_status without leaking secrets', async () => {
  const observedUrls = []
  const mockFetch = async (url, init) => {
    observedUrls.push(url)
    assert.equal(init.headers.Authorization, 'Bearer ast_test_token')
    if (url.endsWith('/api/v1/status')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          version: '1.0.0',
          upstreamHealth: {
            reachable: true,
            countryCode: 'JP',
            latencyMs: 60,
            effectivePrimary: {
              protocol: 'http',
              host: '127.0.0.1',
              port: 7897,
              username: 'SHOULD_NOT_LEAK',
              password: 'SECRET_UPSTREAM_PASSWORD',
            },
          },
          lines: [
            {
              id: 'us1',
              name: 'US 01',
              localPort: 18101,
              protectionMode: 'exactIpLock',
              proxyPassword: 'SECRET_SHOULD_BE_STRIPPED',
            },
            {
              id: 'standby1',
              name: 'Backup Standby',
              localPort: 0,
              standby: true,
              proxyPassword: 'SECRET_STANDBY',
            },
          ],
          workspaces: [
            {
              id: 'ws_1',
              name: 'Claude Web',
              kind: 'browser',
              lineId: 'us1',
              browser: 'chrome',
              cdpEnabled: true,
              cdpPort: 9222,
              profileDir: 'C:\\Users\\alice\\AppData\\Roaming\\AnchorIPStudio\\browser-profiles\\ws_1',
              customExecutablePath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
            },
          ],
          snapshots: [{ lineId: 'us1', lineName: 'US 01', localPort: 18101, gateState: 'active' }],
          probes: { us1: { exitIp: '203.0.113.18', grade: 'A+', score: 100 } },
          pacRules: [{ id: 'p1', domain: 'chatgpt.com', lineId: 'us1' }],
        }),
      }
    }
    if (url.includes('/api/v1/observe?domain=chatgpt.com')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          domain: 'chatgpt.com',
          matchedRule: { domain: 'chatgpt.com', lineId: 'us1' },
          connections: [{ targetHost: 'chatgpt.com', lineName: 'US 01', clientProcess: 'chrome.exe' }],
        }),
      }
    }
    if (url.includes('/api/v1/observe?domain=203.0.113.18')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          domain: '203.0.113.18',
          matchedRule: null,
          connections: [],
        }),
      }
    }
    return { ok: false, status: 404, json: async () => ({}) }
  }

  const handle = createStudioMcpHandler({
    baseUrl: 'http://127.0.0.1:18199',
    token: 'ast_test_token',
    fetchImpl: mockFetch,
  })

  const initRes = await handle({ jsonrpc: '2.0', id: 1, method: 'initialize' })
  assert.equal(initRes.result.serverInfo.name, 'anchorip-studio-mcp')
  assert.equal(initRes.result.serverInfo.version, PKG.version)

  const listTools = await handle({ jsonrpc: '2.0', id: 2, method: 'tools/list' })
  assert.equal(listTools.result.tools.length, 10)

  const listLines = await handle({
    jsonrpc: '2.0',
    id: 20,
    method: 'tools/call',
    params: { name: 'list_lines', arguments: {} },
  })
  const linesParsed = JSON.parse(listLines.result.content[0].text)
  assert.equal(linesParsed.length, 1)
  assert.equal(linesParsed[0].id, 'us1')
  assert.equal(linesParsed[0].proxyPassword, undefined)

  const listWs = await handle({
    jsonrpc: '2.0',
    id: 21,
    method: 'tools/call',
    params: { name: 'list_workspaces', arguments: {} },
  })
  const wsParsed = JSON.parse(listWs.result.content[0].text)
  assert.deepEqual(Object.keys(wsParsed[0]), [
    'id',
    'name',
    'kind',
    'lineId',
    'browser',
    'cdpEnabled',
    'cdpPort',
    'cdpEndpoint',
  ])
  assert.equal(wsParsed[0].id, 'ws_1')
  assert.equal(wsParsed[0].cdpEndpoint, 'http://127.0.0.1:9222')
  assert.equal(wsParsed[0].profileDir, undefined)
  assert.equal(wsParsed[0].customExecutablePath, undefined)

  const diag = await handle({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'diagnose_status', arguments: {} },
  })
  const parsed = JSON.parse(diag.result.content[0].text)
  assert.equal(parsed.upstreamReachable, true)
  assert.equal(parsed.totalLines, 1)
  assert.equal(parsed.pausedByLockCount, 0)
  assert.equal(parsed.verifyingCount, 0)
  assert.equal(parsed.pausedManualCount, 0)
  assert.deepEqual(parsed.rotatingLines, [])

  const obs = await handle({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'observe_domain', arguments: { domain: 'https://chatgpt.com/' } },
  })
  const obsParsed = JSON.parse(obs.result.content[0].text)
  assert.equal(obsParsed.connections[0].clientProcess, 'chrome.exe')

  const obsIp = await handle({
    jsonrpc: '2.0',
    id: 41,
    method: 'tools/call',
    params: { name: 'observe_domain', arguments: { domain: '203.0.113.18' } },
  })
  assert.equal(obsIp.result.isError, undefined)

  const upHealth = await handle({
    jsonrpc: '2.0',
    id: 42,
    method: 'tools/call',
    params: { name: 'get_upstream_health', arguments: {} },
  })
  const upText = upHealth.result.content[0].text
  assert.ok(!upText.includes('SECRET_UPSTREAM_PASSWORD'))
  assert.ok(!upText.includes('SHOULD_NOT_LEAK'))
})

test('lease_workspace rejects malformed restrictions before making a request', async () => {
  const requests = []
  const handle = createStudioMcpHandler({
    baseUrl: 'http://127.0.0.1:18199',
    token: 'ast_test_token',
    fetchImpl: async (_url, init) => {
      requests.push(JSON.parse(init.body))
      return { ok: true, status: 200, json: async () => ({}) }
    },
  })
  const lease = (options) => handle({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'lease_workspace', arguments: { workspaceId: 'ws', ...options } },
  })
  for (const allowedDomains of ['app.test', null, {}, [false], ['app.test', 2]]) {
    const { result } = await lease({ allowedDomains })
    assert.equal(result.isError, true)
    assert.match(result.content[0].text, /allowedDomains/)
  }
  for (const [field, min, max] of [['budgetMb', 10, 50_000], ['ttlMins', 5, 720]]) {
    for (const value of [null, String(min), min - 1, min + 0.5, max + 1]) {
      const { result } = await lease({ [field]: value })
      assert.equal(result.isError, true)
      assert.match(result.content[0].text, new RegExp(field))
    }
  }
  assert.equal(requests.length, 0)
  await lease({})
  await lease({ allowedDomains: [] })
  await lease({ allowedDomains: ['app.test'] })
  assert.equal('allowedDomains' in requests[0], false)
  assert.deepEqual(requests[1].allowedDomains, [])
  assert.deepEqual(requests[2].allowedDomains, ['app.test'])
})

test('MCP agent orchestration enforces 403 error propagation when disabled and supports full lease lifecycle', async () => {
  const mockFetch = async (url, init) => {
    if (url.includes('/api/v1/agent/preflight?lineId=us1')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ lineId: 'us1', ready: true, grade: 'A+', exitIp: '203.0.113.18' }),
      }
    }
    if (url.endsWith('/api/v1/agent/lease') && init?.method === 'POST') {
      const payload = JSON.parse(init.body)
      if (payload.workspaceId === 'ws_forbidden') {
        return {
          ok: false,
          status: 403,
          json: async () => ({ error: 'MCP_CONTROL_DISABLED: 请先在设置页开启 AI Agent 编排授权' }),
        }
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          leaseId: 'lease_01',
          workspaceId: payload.workspaceId,
          cdpUrl: 'http://127.0.0.1:19222',
          state: 'active',
        }),
      }
    }
    if (url.endsWith('/api/v1/agent/handoff') && init?.method === 'POST') {
      return {
        ok: true,
        status: 200,
        json: async () => ({ leaseId: 'lease_01', state: 'waitingHuman' }),
      }
    }
    if (url.endsWith('/api/v1/agent/release') && init?.method === 'POST') {
      return {
        ok: true,
        status: 200,
        json: async () => ({ leaseId: 'lease_01', state: 'released' }),
      }
    }
    return { ok: false, status: 404, json: async () => ({ error: 'not found' }) }
  }

  const handle = createStudioMcpHandler({
    baseUrl: 'http://127.0.0.1:18199',
    token: 'ast_test_token',
    fetchImpl: mockFetch,
  })

  const pre = await handle({
    jsonrpc: '2.0',
    id: 100,
    method: 'tools/call',
    params: { name: 'preflight_line', arguments: { lineId: 'us1' } },
  })
  assert.equal(JSON.parse(pre.result.content[0].text).ready, true)

  const denied = await handle({
    jsonrpc: '2.0',
    id: 101,
    method: 'tools/call',
    params: { name: 'lease_workspace', arguments: { workspaceId: 'ws_forbidden' } },
  })
  assert.equal(denied.result.isError, true)
  assert.match(denied.result.content[0].text, /MCP_CONTROL_DISABLED/)

  const leased = await handle({
    jsonrpc: '2.0',
    id: 102,
    method: 'tools/call',
    params: {
      name: 'lease_workspace',
      arguments: { workspaceId: 'ws_1', budgetMb: 50, allowedDomains: ['claude.ai'] },
    },
  })
  assert.equal(JSON.parse(leased.result.content[0].text).cdpUrl, 'http://127.0.0.1:19222')

  const handoff = await handle({
    jsonrpc: '2.0',
    id: 103,
    method: 'tools/call',
    params: { name: 'request_human_handoff', arguments: { leaseId: 'lease_01', reason: '2FA' } },
  })
  assert.equal(JSON.parse(handoff.result.content[0].text).state, 'waitingHuman')

  const rel = await handle({
    jsonrpc: '2.0',
    id: 104,
    method: 'tools/call',
    params: { name: 'release_workspace', arguments: { leaseId: 'lease_01' } },
  })
  assert.equal(JSON.parse(rel.result.content[0].text).state, 'released')
})

test('observe_domain rejects empty, scheme-only, wildcard, and path inputs before hitting local API', async () => {
  let fetchCount = 0
  const handle = createStudioMcpHandler({
    baseUrl: 'http://127.0.0.1:18199',
    token: 'ast_test_token',
    fetchImpl: async () => {
      fetchCount += 1
      return { ok: true, status: 200, json: async () => ({}) }
    },
  })

  for (const badInput of ['', '   ', 'https://', 'http://', '*', '*.claude.ai', 'chatgpt.com/c/secret']) {
    const res = await handle({
      jsonrpc: '2.0',
      id: 100,
      method: 'tools/call',
      params: { name: 'observe_domain', arguments: { domain: badInput } },
    })
    assert.equal(res.result.isError, true, `expected ${JSON.stringify(badInput)} to fail validation`)
    assert.match(res.result.content[0].text, /Invalid domain/)
  }
  assert.equal(fetchCount, 0)
})

test('JSON-RPC 2.0 compliance: ping returns empty object and all notifications return null', async () => {
  const handle = createStudioMcpHandler({
    baseUrl: 'http://127.0.0.1:18199',
    token: 'ast_test_token',
    fetchImpl: async () => ({ ok: false, status: 500, json: async () => ({}) }),
  })

  const pingZero = await handle({ jsonrpc: '2.0', id: 0, method: 'ping' })
  assert.deepEqual(pingZero, { jsonrpc: '2.0', id: 0, result: {} })

  const pingStr = await handle({ jsonrpc: '2.0', id: 'req-ping', method: 'ping' })
  assert.deepEqual(pingStr, { jsonrpc: '2.0', id: 'req-ping', result: {} })

  assert.equal(await handle({ jsonrpc: '2.0', method: 'notifications/initialized' }), null)
  assert.equal(
    await handle({
      jsonrpc: '2.0',
      method: 'notifications/cancelled',
      params: { requestId: 42, reason: 'timeout' },
    }),
    null,
  )
  assert.equal(await handle({ jsonrpc: '2.0', id: null, method: 'unknown/notification' }), null)

  // Batch array handling
  const emptyBatch = await handle([])
  assert.equal(emptyBatch.error.code, -32600)

  const batchRes = await handle([
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 10, method: 'ping' },
    { jsonrpc: '2.0', id: 11, method: 123 },
  ])
  assert.equal(Array.isArray(batchRes), true)
  assert.equal(batchRes.length, 2)
  assert.deepEqual(batchRes[0], { jsonrpc: '2.0', id: 10, result: {} })
  assert.equal(batchRes[1].error.code, -32600)

  // Dynamic connection config refresh (token/port rotation without restarting MCP)
  let currentToken = 'ast_old'
  const seenTokens = []
  const dynHandle = createStudioMcpHandler({
    baseUrl: 'http://127.0.0.1:18199',
    token: currentToken,
    getConnectionConfig: () => ({ baseUrl: 'http://127.0.0.1:18200', token: currentToken }),
    fetchImpl: async (url, init) => {
      seenTokens.push(`${url}|${init.headers.Authorization}`)
      return { ok: true, status: 200, json: async () => ({ lines: [], workspaces: [], snapshots: [], probes: {} }) }
    },
  })
  await dynHandle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_lines', arguments: {} } })
  currentToken = 'ast_rotated'
  await dynHandle({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_lines', arguments: {} } })
  assert.deepEqual(seenTokens, [
    'http://127.0.0.1:18200/api/v1/status|Bearer ast_old',
    'http://127.0.0.1:18200/api/v1/status|Bearer ast_rotated',
  ])
})
