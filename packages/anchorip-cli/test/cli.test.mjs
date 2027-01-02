import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildChildProcessEnv,
  buildProxyEnvPatch,
  buildSpawnSpec,
  fetchDeepDoctor,
  findProjectConfig,
  inspectLocalEnvConflicts,
  launchWorkspaceViaApi,
  parseAnchorYaml,
  parsePairingInput,
  verifyLineForRun,
  verifySmartRouterForRun,
} from '../lib/core.mjs'

const CLI_BIN_PATH = fileURLToPath(new URL('../bin/anchor.mjs', import.meta.url))
const CLI_PKG = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

test('discovers and parses .anchor-ip.yaml from nested project subdirectories', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'anchor-cli-test-'))
  const nested = path.join(root, 'apps', 'web')
  fs.mkdirSync(nested, { recursive: true })
  fs.writeFileSync(
    path.join(root, '.anchor-ip.yaml'),
    'line: "US Residential 01"\nline_id: "line_us_01"\nlocal_port: 18101\nverify_exit: true\nstrict_mode: true\n',
  )

  const found = findProjectConfig(nested)
  assert.ok(found)
  assert.equal(found.line, 'US Residential 01')
  assert.equal(found.lineId, 'line_us_01')
  assert.equal(found.localPort, 18101)
  fs.rmSync(root, { recursive: true, force: true })
})

test('parsePairingInput strips http(s):// and loopback host prefixes cleanly', () => {
  assert.deepEqual(parsePairingInput('http://127.0.0.1:18199:ast_abc'), {
    port: 18199,
    token: 'ast_abc',
  })
  assert.deepEqual(parsePairingInput('https://localhost:28199:ast_xyz_123'), {
    port: 28199,
    token: 'ast_xyz_123',
  })
  assert.deepEqual(parsePairingInput('18199:ast_plain'), {
    port: 18199,
    token: 'ast_plain',
  })
  assert.deepEqual(parsePairingInput('ast_token_only'), {
    port: 18199,
    token: 'ast_token_only',
  })
})

test('Fail-Closed refuses run when target line is pausedByLock, missing snapshot, non-listening, standby, or probe-failed', async () => {
  const mockPayload = (gateState, { listening = true, probeOverride = {} } = {}) => ({
    version: '1.0.0',
    lines: [
      { id: 'line_standby', name: 'Standby 01', localPort: 0, enabled: true, standby: true },
      {
        id: 'line_us_01',
        name: 'US 01',
        localPort: 18101,
        enabled: true,
        protectionMode: 'exactIpLock',
      },
    ],
    snapshots:
      gateState === null
        ? []
        : [
            {
              lineId: 'line_us_01',
              listening,
              gateState,
              pauseReason: gateState === 'pausedByLock' ? '精确 IP 锁定触发熔断' : null,
            },
          ],
    probes: {
      line_us_01: { ok: true, exitIp: '203.0.113.18', grade: 'A+', ...probeOverride },
    },
  })

  await assert.rejects(
    () =>
      verifyLineForRun({
        port: 18199,
        token: 'ast_test',
        targetLineId: 'line_us_01',
        fetchImpl: async () => ({ ok: true, json: async () => mockPayload('pausedByLock') }),
      }),
    (err) => err.exitCode === 2 && /Fail-Closed/.test(err.message),
  )

  // Missing snapshot (!snap) must fail closed
  await assert.rejects(
    () =>
      verifyLineForRun({
        port: 18199,
        token: 'ast_test',
        targetLineId: 'line_us_01',
        fetchImpl: async () => ({ ok: true, json: async () => mockPayload(null) }),
      }),
    (err) => err.exitCode === 2 && /Fail-Closed/.test(err.message),
  )

  // Non-listening snapshot (listening: false) must fail closed even if gateState says active
  await assert.rejects(
    () =>
      verifyLineForRun({
        port: 18199,
        token: 'ast_test',
        targetLineId: 'line_us_01',
        fetchImpl: async () => ({
          ok: true,
          json: async () => mockPayload('active', { listening: false }),
        }),
      }),
    (err) => err.exitCode === 2 && /Fail-Closed/.test(err.message),
  )

  // Standby line explicitly targeted must fail closed
  await assert.rejects(
    () =>
      verifyLineForRun({
        port: 18199,
        token: 'ast_test',
        targetLineId: 'line_standby',
        fetchImpl: async () => ({ ok: true, json: async () => mockPayload('active') }),
      }),
    (err) => err.exitCode === 2,
  )

  // Auto-pick skips standby line and selects active line_us_01
  const ok = await verifyLineForRun({
    port: 18199,
    token: 'ast_test',
    fetchImpl: async () => ({ ok: true, json: async () => mockPayload('active') }),
  })
  assert.equal(ok.line.id, 'line_us_01')
  assert.equal(ok.envPatch.HTTP_PROXY, 'http://127.0.0.1:18101')
  assert.equal(ok.envPatch.ALL_PROXY, 'socks5h://127.0.0.1:18101')
  assert.equal(ok.envPatch.NO_PROXY, '127.0.0.1,localhost,::1,[::1]')
  assert.equal(ok.envPatch.NODE_USE_ENV_PROXY, '1')

  // verifyExit + strictMode rejects rotationDetected or failed probe
  await assert.rejects(
    () =>
      verifyLineForRun({
        port: 18199,
        token: 'ast_test',
        targetLineId: 'line_us_01',
        verifyExit: true,
        strictMode: true,
        fetchImpl: async () => ({
          ok: true,
          json: async () => mockPayload('active', { probeOverride: { rotationDetected: true } }),
        }),
      }),
    (err) => err.exitCode === 2 && /轮换/.test(err.message),
  )

  await assert.rejects(
    () =>
      verifyLineForRun({
        port: 18199,
        token: 'ast_test',
        targetLineId: 'line_us_01',
        verifyExit: true,
        strictMode: true,
        fetchImpl: async () => ({
          ok: true,
          json: async () => mockPayload('active', { probeOverride: { ok: false } }),
        }),
      }),
    (err) => err.exitCode === 2 && /strict_mode/.test(err.message),
  )

  // Missing probe (`probes: {}`) under strictMode + exactIpLock must also fail closed
  await assert.rejects(
    () =>
      verifyLineForRun({
        port: 18199,
        token: 'ast_test',
        targetLineId: 'line_us_01',
        verifyExit: true,
        strictMode: true,
        fetchImpl: async () => ({
          ok: true,
          json: async () => ({ ...mockPayload('active'), probes: {} }),
        }),
      }),
    (err) => err.exitCode === 2 && /首次出口体检/.test(err.message),
  )

  // Opt-out disables NODE_USE_ENV_PROXY cleanly AND deletes inherited parent NODE_USE_ENV_PROXY=1
  const optOut = await verifyLineForRun({
    port: 18199,
    token: 'ast_test',
    targetLineId: 'line_us_01',
    nodeUseEnvProxy: false,
    fetchImpl: async () => ({ ok: true, json: async () => mockPayload('active') }),
  })
  assert.equal(optOut.envPatch.NODE_USE_ENV_PROXY, undefined)
  const childEnv = buildChildProcessEnv(
    { PATH: '/usr/bin', NODE_USE_ENV_PROXY: '1' },
    optOut.envPatch,
    { nodeUseEnvProxy: false },
  )
  assert.equal('NODE_USE_ENV_PROXY' in childEnv, false)

  // Waits through transient zero-vacuum `verifying` preflight gate and succeeds once `active`
  let pollCount = 0
  const afterVerify = await verifyLineForRun({
    port: 18199,
    token: 'ast_test',
    targetLineId: 'line_us_01',
    retryDelayMs: 5,
    maxVerifyingRetries: 3,
    fetchImpl: async () => {
      pollCount += 1
      return {
        ok: true,
        json: async () => mockPayload(pollCount < 3 ? 'verifying' : 'active'),
      }
    },
  })
  assert.equal(pollCount, 3)
  assert.equal(afterVerify.snapshot.gateState, 'active')

  // Reports distinct zero-vacuum verifying notice if preflight still has not finished after retries
  await assert.rejects(
    () =>
      verifyLineForRun({
        port: 18199,
        token: 'ast_test',
        targetLineId: 'line_us_01',
        retryDelayMs: 5,
        maxVerifyingRetries: 2,
        fetchImpl: async () => ({ ok: true, json: async () => mockPayload('verifying') }),
      }),
    (err) => err.exitCode === 2 && /零真空复核中/.test(err.message),
  )
})

test('project line IDs survive port changes but never follow a reused port or name', async () => {
  const project = parseAnchorYaml('line: "Dev"\nline_id: "A"\nlocal_port: 18101\nstrict_mode: true')
  const status = (id, localPort, gateState = 'active') => ({
    lines: [{ id, localPort, name: 'Dev', enabled: true, protectionMode: 'exactIpLock' }],
    snapshots: [{ lineId: id, localPort, listening: true, gateState }],
    probes: { [id]: { ok: true } },
  })
  const verify = (...responses) => verifyLineForRun({
    port: 18199,
    token: 'mock',
    targetLineId: project.lineId,
    targetLocalPort: project.localPort,
    targetLineName: project.line,
    strictMode: project.strictMode,
    retryDelayMs: 0,
    fetchImpl: async () => ({ ok: true, json: async () => responses.shift() }),
  })
  const verifying = status('A', 18101, 'verifying')
  const replacement = status('B', 18101)
  await assert.rejects(verify(replacement), { exitCode: 2 })
  await assert.rejects(verify(verifying, replacement), { exitCode: 2 })
  const moved = status('A', 18102)
  const result = await verify(verifying, moved)
  assert.equal(result.line.id, 'A')
  assert.equal(result.envPatch.HTTP_PROXY, 'http://127.0.0.1:18102')
  await assert.rejects(verify({ ...moved, snapshots: status('A', 18101).snapshots }), { exitCode: 2 })
})

test('invalid or ambiguous selectors never auto-pick the first available account', async () => {
  const lines = ['a', 'b'].map((id, index) => ({
    id, name: 'Account', localPort: 18101 + index, enabled: true,
  }))
  const snapshots = lines.map(({ id, localPort }) => ({ lineId: id, localPort, listening: true, gateState: 'active' }))
  const verify = opts => verifyLineForRun({
    ...opts, port: 18199, token: 'mock',
    fetchImpl: async () => ({ ok: true, json: async () => ({ lines, snapshots }) }),
  })
  for (const targetLineName of ['Account', 'Acc', '   ']) {
    await assert.rejects(verify({ targetLineName }), { exitCode: 2 })
  }
  await assert.rejects(verify({ targetLocalPort: 0 }), { exitCode: 2 })
  assert.equal((await verify({ targetLineId: 'b' })).line.id, 'b')
  assert.equal((await verify({ targetLocalPort: 18102 })).line.id, 'b')
  for (const entry of ['local_port: 0', 'local_port: bad', 'line_id: ""']) {
    assert.throws(() => parseAnchorYaml(entry), { exitCode: 2 })
  }
  for (const args of [['--line='], ['--line'], ['--line', '0'], ['--line', ':65536']]) {
    const { status, stderr } = await runCliAsync(['check', ...args], {
      ...process.env, ANCHORIP_STUDIO_TOKEN: 'mock', ANCHORIP_STUDIO_PORT: '9',
    })
    assert.equal(status, 2)
    assert.match(stderr, /--line/)
  }
})

function runCliAsync(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_BIN_PATH, ...args], {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', (chunk) => {
      stdout += chunk
    })
    child.stderr.on('data', (chunk) => {
      stderr += chunk
    })
    child.on('error', reject)
    child.on('close', (status) => resolve({ status, stdout, stderr }))
  })
}

test('CLI binary supports --version, deletes inherited NODE_USE_ENV_PROXY under --no-node-proxy, and handles offline doctor', async () => {
  const verOut = await runCliAsync(['-v'], process.env)
  assert.equal(verOut.status, 0)
  assert.equal(verOut.stdout.trim(), CLI_PKG.version)

  const server = http.createServer((req, res) => {
    if (req.url === '/api/v1/status') {
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(
        JSON.stringify({
          version: '1.1.0',
          lines: [{ id: 'l1', name: 'US 01', localPort: 18101, enabled: true }],
          snapshots: [{ lineId: 'l1', listening: true, gateState: 'active' }],
          probes: { l1: { ok: true, exitIp: '203.0.113.18', grade: 'A+' } },
        }),
      )
      return
    }
    res.writeHead(404)
    res.end()
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  let closedPort = port
  try {
    const runOut = await runCliAsync(
      [
        'run',
        '--no-node-proxy',
        '--',
        process.execPath,
        '-e',
        'console.log(JSON.stringify({ nodeProxy: process.env.NODE_USE_ENV_PROXY ?? null, httpProxy: process.env.HTTP_PROXY }))',
      ],
      {
        ...process.env,
        ANCHORIP_STUDIO_PORT: String(port),
        ANCHORIP_STUDIO_TOKEN: 'ast_e2e',
        NODE_USE_ENV_PROXY: '1',
      },
    )
    assert.equal(runOut.status, 0, runOut.stderr)
    const parsed = JSON.parse(runOut.stdout.trim())
    assert.equal(parsed.nodeProxy, null)
    assert.equal(parsed.httpProxy, 'http://127.0.0.1:18101')
  } finally {
    await new Promise((resolve) => server.close(resolve))
  }

  // Offline doctor prints Studio API: OFFLINE and exits 1 without uncaught stack trace
  const docOut = await runCliAsync(['doctor'], {
    ...process.env,
    ANCHORIP_STUDIO_PORT: String(closedPort),
    ANCHORIP_STUDIO_TOKEN: 'ast_offline',
  })
  assert.equal(docOut.status, 1)
  assert.match(docOut.stdout, /Studio API: OFFLINE/)
})

test('buildSpawnSpec preserves arguments with spaces and special chars on Windows without splitting', () => {
  const winCmdSpec = buildSpawnSpec(['node', '-e', 'console.log(JSON.stringify(process.argv.slice(1)))', 'fix this bug', 'a&b'], 'win32')
  if (process.platform === 'win32') {
    const out = spawnSync(winCmdSpec.command, winCmdSpec.args, {
      ...winCmdSpec.options,
      encoding: 'utf8',
    })
    assert.equal(out.status, 0)
    const parsed = JSON.parse(out.stdout.trim())
    assert.deepEqual(parsed, ['fix this bug', 'a&b'])
  } else {
    assert.equal(winCmdSpec.options.windowsVerbatimArguments, true)
    assert.equal(winCmdSpec.options.shell, false)
  }
})

test('launchWorkspaceViaApi enforces Fail-Closed line state, rejects non-browser / unbound workspaces, and allows verifying preflight', async () => {
  let launchCalls = 0
  const makeMockFetch = (gateState = 'active') => async (url) => {
    if (url.endsWith('/api/v1/status')) {
      return {
        ok: true,
        json: async () => ({
          version: '1.2.0',
          lines: [{ id: 'l1', name: 'US 01', localPort: 18101, enabled: true }],
          snapshots: [{ lineId: 'l1', listening: true, gateState }],
          probes: { l1: { ok: true, exitIp: '203.0.113.18', grade: 'A+' } },
          workspaces: [
            { id: 'ws_claude', name: 'Claude Web', kind: 'browser', lineId: 'l1', cdpEnabled: true, cdpPort: 9222 },
            { id: 'ws_term', name: 'Claude CLI', kind: 'terminal', lineId: 'l1' },
            { id: 'ws_unbound', name: 'Unbound Browser', kind: 'browser', lineId: '' },
          ],
        }),
      }
    }
    if (url.endsWith('/api/v1/workspaces/launch')) {
      launchCalls += 1
      return { ok: true, json: async () => ({ ok: true, message: 'launched Claude Web' }) }
    }
    return { ok: false, status: 404, json: async () => ({}) }
  }

  const res = await launchWorkspaceViaApi({
    port: 18199,
    token: 'ast_test',
    workspaceQuery: 'Claude Web',
    fetchImpl: makeMockFetch('verifying'),
  })
  assert.equal(res.workspace.id, 'ws_claude')
  assert.equal(res.cdpEndpoint, 'http://127.0.0.1:9222')
  assert.equal(launchCalls, 1)

  await assert.rejects(
    () =>
      launchWorkspaceViaApi({
        port: 18199,
        token: 'ast_test',
        workspaceQuery: 'Claude CLI',
        fetchImpl: makeMockFetch('active'),
      }),
    (err) => err.exitCode === 2 && /terminal/.test(err.message),
  )

  await assert.rejects(
    () =>
      launchWorkspaceViaApi({
        port: 18199,
        token: 'ast_test',
        workspaceQuery: 'Unbound Browser',
        fetchImpl: makeMockFetch('active'),
      }),
    (err) => err.exitCode === 2 && /未绑定/.test(err.message),
  )
})

test('inspectLocalEnvConflicts and fetchDeepDoctor detect conflicting proxy vars and query deep endpoint', async () => {
  const issues = inspectLocalEnvConflicts({
    HTTP_PROXY: 'http://alice:super_secret_pw@127.0.0.1:18100',
    http_proxy: 'http://127.0.0.1:7897',
    NO_PROXY: '127.0.0.1,*',
    no_proxy: '*',
  })
  assert.equal(issues.length, 3)
  assert.ok(!issues.some((m) => m.includes('super_secret_pw')))
  assert.ok(issues.some((m) => m.includes('http://***@127.0.0.1:18100')))
  assert.ok(issues.some((m) => m.includes('NO_PROXY=127.0.0.1,*')))
  assert.ok(issues.some((m) => m.includes('no_proxy=*')))

  const patch = buildProxyEnvPatch({ name: 'US', localPort: 18101 })
  assert.equal(patch.NO_PROXY, '127.0.0.1,localhost,::1,[::1]')
  assert.equal(patch.no_proxy, '127.0.0.1,localhost,::1,[::1]')

  const deep = await fetchDeepDoctor({
    port: 18199,
    token: 'ast_test',
    fetchImpl: async (url) => {
      assert.ok(url.endsWith('/api/v1/doctor/deep'))
      return {
        ok: true,
        json: async () => ({
          smartRouterListening: true,
          smartRouterPort: 18100,
          wslBridgeEnabled: true,
          wslSubnets: ['172.24.160.0/20'],
          bypassLeakProcessCount: 0,
          envIssues: [],
        }),
      }
    },
  })
  assert.equal(deep.smartRouterListening, true)
  assert.equal(deep.smartRouterPort, 18100)
})

test('parseAnchorYaml strips unquoted inline comments cleanly while preserving quoted values', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'anchor-cli-yaml-'))
  fs.writeFileSync(
    path.join(root, '.anchor-ip.yaml'),
    'line: us-01 # primary residential\nlocal_port: 18101 # fixed port\nverify_exit: false # comment\nstrict_mode: "true # literal"\n',
  )
  const found = findProjectConfig(root)
  assert.equal(found.line, 'us-01')
  assert.equal(found.localPort, 18101)
  assert.equal(found.verifyExit, false)
  fs.rmSync(root, { recursive: true, force: true })
})

test('buildSpawnSpec prevents cmd.exe command injection and preserves non-zero exit code on Windows', () => {
  const spec = buildSpawnSpec(
    ['node', '-e', 'console.log("hello&echo INJECTED"); process.exit(7)'],
    process.platform,
    process.env,
  )
  const res = spawnSync(spec.command, spec.args, {
    ...spec.options,
    encoding: 'utf8',
  })
  assert.equal(res.status, 7)
  assert.equal(res.stdout.trim(), 'hello&echo INJECTED')
  assert.equal(res.stdout.includes('\nINJECTED'), false)
})

test('verifySmartRouterForRun fails closed when :18100 is stopped and injects smart-router env when listening', async () => {
  await assert.rejects(
    () =>
      verifySmartRouterForRun({
        port: 18199,
        token: 'ast_test',
        fetchImpl: async () => ({
          ok: true,
          json: async () => ({
            smartRouter: { listening: false, listenPort: 18100 },
            lines: [],
            snapshots: [],
            pacRules: [],
          }),
        }),
      }),
    (err) => err.exitCode === 2 && /Fail-Closed/.test(err.message),
  )

  const ok = await verifySmartRouterForRun({
    port: 18199,
    token: 'ast_test',
    fetchImpl: async () => ({
      ok: true,
      json: async () => ({
        smartRouter: { listening: true, listenPort: 18100 },
        lines: [{ id: 'us1', name: 'US 1', localPort: 18101, enabled: true, standby: false }],
        snapshots: [{ lineId: 'us1', listening: true, gateState: 'active' }],
        pacRules: [{ domain: 'openai.com', lineId: 'us1', enabled: true }],
      }),
    }),
  })
  assert.equal(ok.envPatch.HTTP_PROXY, 'http://127.0.0.1:18100')
  assert.equal(ok.envPatch.PI_PROXY_URL, 'http://127.0.0.1:18100')
  assert.equal(ok.envPatch.NO_PROXY, '127.0.0.1,localhost,::1,[::1]')
  assert.equal(ok.envPatch.NODE_USE_ENV_PROXY, '1')

  // #12: Fail-Closed when Smart Router has zero enabled PAC rules and zero active tempRoutes
  await assert.rejects(
    () =>
      verifySmartRouterForRun({
        port: 18199,
        token: 'ast_test',
        fetchImpl: async () => ({
          ok: true,
          json: async () => ({
            smartRouter: { listening: true, listenPort: 18100 },
            lines: [{ id: 'us1', name: 'US 1', localPort: 18101, enabled: true, standby: false }],
            snapshots: [{ lineId: 'us1', listening: true, gateState: 'active' }],
            pacRules: [],
            tempRoutes: [],
          }),
        }),
      }),
    (err) => err.exitCode === 2 && /Fail-Closed/.test(err.message),
  )

  // Active non-expired tempRoute satisfies --smart preflight and checks its target line health
  const okTemp = await verifySmartRouterForRun({
    port: 18199,
    token: 'ast_test',
    fetchImpl: async () => ({
      ok: true,
      json: async () => ({
        smartRouter: { listening: true, listenPort: 18100 },
        lines: [{ id: 'us1', name: 'US 1', localPort: 18101, enabled: true, standby: false }],
        snapshots: [{ lineId: 'us1', listening: true, gateState: 'active' }],
        pacRules: [],
        tempRoutes: [{ pattern: 'api.example.com', lineId: 'us1', expiresAt: new Date(Date.now() + 60_000).toISOString() }],
      }),
    }),
  })
  assert.equal(okTemp.envPatch.PI_PROXY_URL, 'http://127.0.0.1:18100')
})
