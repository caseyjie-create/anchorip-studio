import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { buildSpawnSpec, findProjectConfig, verifyLineForRun } from '../lib/core.mjs'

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

test('Fail-Closed refuses run when target line is pausedByLock and injects env when active', async () => {
  const mockPayload = (gateState) => ({
    version: '1.0.0',
    lines: [{ id: 'line_us_01', name: 'US 01', localPort: 18101, enabled: true }],
    snapshots: [
      {
        lineId: 'line_us_01',
        gateState,
        pauseReason: gateState === 'pausedByLock' ? '精确 IP 锁定触发熔断' : null,
      },
    ],
    probes: { line_us_01: { ok: true, exitIp: '203.0.113.18', grade: 'A+' } },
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

  const ok = await verifyLineForRun({
    port: 18199,
    token: 'ast_test',
    targetLineId: 'line_us_01',
    fetchImpl: async () => ({ ok: true, json: async () => mockPayload('active') }),
  })
  assert.equal(ok.envPatch.HTTP_PROXY, 'http://127.0.0.1:18101')
  assert.equal(ok.envPatch.ALL_PROXY, 'socks5h://127.0.0.1:18101')
  assert.equal(ok.envPatch.NO_PROXY, '127.0.0.1,localhost')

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
