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
          upstreamHealth: { reachable: true, countryCode: 'JP', latencyMs: 60 },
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
  assert.equal(listTools.result.tools.length, 5)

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
})
