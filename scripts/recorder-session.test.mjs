import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import ts from 'typescript'

function load(name, modules = {}) {
  const source = readFileSync(new URL('../src/utils/' + name + '.ts', import.meta.url), 'utf8')
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  })
  const exports = {}
  new Function('exports', 'require', outputText)(exports, id => modules[id])
  return exports
}

const rules = load('rule-recorder')
const { RecorderSession, RECORDING_GROUP_LIMIT } = load('recorder-session', { './rule-recorder': rules })
const start = Date.parse('2026-01-01T00:00:00Z')
const active = () => true
const row = (id, overrides = {}) => ({
  id: String(id), lineId: 'a', targetHost: 'app.example.test', clientProcess: 'Demo',
  startedAt: new Date(start).toISOString(), inboundProtocol: 'https-connect',
  bytesUp: 3, bytesDown: 7, ...overrides,
})
const poll = (session, batch, recent = false) => session.poll(async () => batch, active, recent)

test('50,000 rotating connections retain only the latest gateway cursors and exact scoped totals', async () => {
  const session = new RecorderSession(start)
  let batch = []
  for (let i = 0; i < 500; i++) {
    batch = Array.from({ length: 100 }, (_, j) => row(i * 100 + j, {
      lineId: j % 2 ? 'a' : 'b', clientProcess: j % 2 ? 'Demo' : 'Other',
    })).concat(batch.slice(0, 700))
    for (const c of batch) c.bytesDown++
    const { discovered } = await poll(session, batch)
    assert.equal(discovered.length, i === 0 ? 1 : 0)
    assert.equal(session.cursorCount, batch.length)
  }
  assert.equal(session.groupCount, 2)
  assert.equal((await poll(session, batch)).changed, false)
  const [item] = session.summary('all', 'all')
  assert.deepEqual([item.hits, item.bytes], [50000, 897200])
  assert.deepEqual(session.summary('a', 'demo'), [{ ...item, hits: 25000, bytes: 448600, processes: ['Demo'] }])
  assert.deepEqual(session.summary('b', 'demo'), [])
  await poll(session, [])
  assert.equal(session.cursorCount, 0)
  assert.deepEqual(session.summary('all', 'all'), [item])
})

test('pre-session idle sockets need traffic or explicit import, including after clearing', async () => {
  const session = new RecorderSession(start, 0)
  const old = row('idle', { startedAt: new Date(start - 1).toISOString() })
  const preexisting = row('old', { startedAt: old.startedAt })
  const batch = [old, preexisting]
  await poll(session, batch)
  assert.equal((await poll(session, batch)).changed, false)
  assert.equal(session.groupCount, 0)
  preexisting.bytesDown += 2
  await poll(session, batch)
  const [before] = session.summary('all', 'all')
  assert.deepEqual([before.hits, before.bytes], [1, 2])
  preexisting.bytesDown--
  await poll(session, batch)
  preexisting.bytesDown++
  await poll(session, batch, true)
  assert.equal((await poll(session, batch, true)).changed, false)
  assert.deepEqual(session.summary('all', 'all'), [{ ...before, hits: 2, bytes: 12 }])
})

test('blocked and invalid hosts never become rules and category, process and safe parent stay consistent', async () => {
  const session = new RecorderSession(start)
  const names = ['App.Example.test.', 'cdn.example.test', 'analytics.example.test', 'sub.tenant.pages.dev']
  await poll(session, [
    ...names.map((targetHost, i) => row(i, { targetHost })),
    row('x', { inboundProtocol: 'guard-blocked' }), row('y', { inboundProtocol: 'blocked' }),
    row('z', { targetHost: 'printer.local' }),
  ])
  assert.deepEqual(session.summary('all', 'all'), rules.summarizeRecordedMap(
    new Map(names.map(name => [name, { hits: 1, bytes: 10, processes: new Set(['Demo']) }])),
  ))
  assert.equal(session.groupCount, names.length)
})

test('polls never overlap, invalidated replies cannot replay, and failed snapshots do not evict IDs', async () => {
  const session = new RecorderSession(start)
  const windows = []
  let resolve
  let current = true
  const pending = session.poll(since => {
    windows.push(since)
    return new Promise(done => { resolve = done })
  }, () => current)
  assert.equal(await session.poll(() => assert.fail('overlapping tick'), active), undefined)
  const recent = session.poll(async since => {
    windows.push(since)
    return [row(2)]
  }, active, true)
  assert.deepEqual(windows, [start - 1500])
  current = false
  resolve([row(1)])
  await Promise.all([pending, recent])
  await assert.rejects(session.poll(async () => { throw new Error('unavailable') }, active))
  const result = await session.poll(async since => {
    windows.push(since)
    return [row(2)]
  }, active)
  assert.equal(result.changed, false)
  assert.deepEqual(windows, [start - 1500, 0, 0])
  assert.equal(session.summary('all', 'all')[0].hits, 1)
})

test('the soft cap retains the whole final batch for export and stops additional gateway calls', async () => {
  const session = new RecorderSession(start)
  let count = 0
  while (count < RECORDING_GROUP_LIMIT) {
    await poll(session, Array.from({ length: 800 }, () => {
      const id = count++
      return row(id, { targetHost: 'app' + id + '.example.test' })
    }))
  }
  assert.equal(session.full, true)
  await session.poll(() => assert.fail('full recorder polled again'), active, true)
  const items = session.summary('all', 'all')
  assert.equal(items.length, count)
  assert.ok(items.every(item => item.hits === 1 && item.recommended))
})
