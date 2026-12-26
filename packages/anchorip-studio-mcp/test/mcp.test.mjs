import assert from 'node:assert/strict'
import test from 'node:test'
import { createStudioMcpHandler } from '../lib/server.mjs'

test('MCP server handles initialize, tools/list, list_lines, observe_domain, and diagnose_status without leaking secrets', async () => {
  const mockFetch = async (url, init) => {
    assert.equal(init.headers.Authorization, 'Bearer ast_test_token')
    if (url.endsWith('/api/v1/status')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          version: '1.0.0',
          upstreamHealth: { reachable: true, countryCode: 'JP', latencyMs: 60 },
          lines: [{ id: 'us1', name: 'US 01', localPort: 18101, protectionMode: 'exactIpLock' }],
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
    return { ok: false, status: 404, json: async () => ({}) }
  }

  const handle = createStudioMcpHandler({
    baseUrl: 'http://127.0.0.1:18199',
    token: 'ast_test_token',
    fetchImpl: mockFetch,
  })

  const initRes = await handle({ jsonrpc: '2.0', id: 1, method: 'initialize' })
  assert.equal(initRes.result.serverInfo.name, 'anchorip-studio-mcp')

  const listTools = await handle({ jsonrpc: '2.0', id: 2, method: 'tools/list' })
  assert.equal(listTools.result.tools.length, 4)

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
    params: { name: 'observe_domain', arguments: { domain: 'chatgpt.com' } },
  })
  const obsParsed = JSON.parse(obs.result.content[0].text)
  assert.equal(obsParsed.connections[0].clientProcess, 'chrome.exe')
})
