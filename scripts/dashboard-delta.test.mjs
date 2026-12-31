import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import test from 'node:test'
import ts from 'typescript'

const require = createRequire(import.meta.url)
const stub = new Proxy({}, { get: (_, key) => key })
const noop = () => {}
const flush = () => new Promise((resolve) => setImmediate(resolve))

function load(file, mocks, window = {}, document = {}, clock = Date) {
  const source = readFileSync(new URL('../src/' + file, import.meta.url), 'utf8')
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX },
  })
  const exports = {}
  const resolve = id => id === 'react/jsx-runtime' ? require(id) : mocks[id] ?? stub
  new Function('exports', 'require', 'window', 'document', 'Date', outputText)(exports, resolve, window, document, clock)
  return exports
}

const nativeApi = invoke => load('api.ts', { '@tauri-apps/api/core': { invoke } }, {
  __TAURI_INTERNALS__: {}, location: { search: '' },
})
const state = () => ({
  config: { language: 'en', theme: 'light', lines: [], workspaces: [] },
  snapshots: [], probes: {}, browsers: [], connections: [], lanIp: 'example',
})

test('delta applies explicit nulls, preserves unchanged identities and accepts a full resync', async () => {
  const initial = state()
  const refreshed = state()
  const replies = [
    { revision: 'a', full: true, changes: initial },
    { revision: 'a', full: false, changes: {} },
    { revision: 'b', full: false, changes: { lanIp: null, snapshots: [{ lineId: 'A' }] } },
    { revision: 'c', full: true, changes: refreshed },
    { revision: 'd', full: true, changes: state() },
  ]
  const sent = []
  const api = nativeApi(async (command, args) => {
    assert.equal(command, 'get_dashboard_delta')
    sent.push(args.revision)
    return replies.shift()
  })
  const a = await api.getDashboardState(null)
  assert.equal(a, initial)
  assert.equal(await api.getDashboardState(a), a)
  const b = await api.getDashboardState(a)
  assert.equal(b.lanIp, null)
  assert.equal(a.lanIp, 'example')
  assert.equal(b.config, a.config)
  assert.equal(b.snapshots[0].lineId, 'A')
  assert.equal(await api.getDashboardState(b), refreshed)
  await api.getDashboardState({ ...refreshed, config: {} })
  assert.deepEqual(sent, [null, 'a', 'a', 'b', null])
})

test('tray guard counts overlapping IPC operations through rejection, excluding read-only polling', async () => {
  const calls = []
  const api = nativeApi(() => new Promise((resolve, reject) => calls.push({ resolve, reject })))
  const poll = api.getDashboardState(null)
  const recorder = api.pollGatewayConnectionsSince(0)
  assert.equal(api.getPendingActionCount(), 0)
  const first = api.probeLine('one')
  const second = api.probeLine('two')
  assert.equal(api.getPendingActionCount(), 2)
  calls[3].reject(new Error('offline'))
  await assert.rejects(second, /offline/)
  assert.equal(api.getPendingActionCount(), 1)
  calls[2].resolve({})
  await first
  assert.equal(api.getPendingActionCount(), 0)
  calls[0].resolve({ full: true, revision: 'a', changes: state() })
  calls[1].resolve([])
  await Promise.all([poll, recorder])
})

// Execute the real App poll loop against a deterministic clock and deferred IPC.
function mountedApp() {
  let cursor = 0, writes = 0, now = 1000
  const slots = [], effects = [], calls = []
  const handlers = new Map()
  const listeners = {
    addEventListener: (name, fn) => handlers.set(name, fn),
    removeEventListener: name => handlers.delete(name),
  }
  const window = {
    ...listeners, location: { search: '' }, matchMedia: () => ({ matches: false }), setTimeout: noop,
    setInterval: fn => handlers.set('timer', fn), clearInterval: () => handlers.delete('timer'),
  }
  const document = { ...listeners, documentElement: { dataset: {} }, visibilityState: 'visible' }
  const react = {
    useState(v) {
      const i = cursor++
      if (!(i in slots)) slots[i] = typeof v === 'function' ? v() : v
      return [slots[i], next => {
        const value = typeof next === 'function' ? next(slots[i]) : next
        if (value !== slots[i]) writes++
        slots[i] = value
      }]
    },
    useRef: initial => react.useState({ current: initial })[0],
    useMemo: fn => fn(),
    useCallback: fn => fn,
    useEffect(fn) { effects.push(fn()) },
  }
  const api = {
    getInitialPreviewCatalog: () => null, getDashboardState: previous => new Promise(resolve => calls.push({ previous, resolve })),
    subscribeCatalogUpdates: async () => noop, subscribeLocalRoutingPresetsUpdates: async () => noop,
    subscribeStarPromptReady: async () => noop,
  }
  const { App } = load('App.tsx', {
    react, './api': api, './data/routing-presets': load('data/routing-presets.ts', {}),
    './data/geo-places': { maskFreeTextIpsAndPorts: s => s },
  }, window, document, class extends Date { static now() { return now } })
  App()
  return {
    calls, document, handlers, writes: () => writes, now: () => now,
    dashboard: () => slots.find(value => value?.config && value?.snapshots),
    tick: (ms = 3000) => { now += ms; handlers.get('timer')() },
    sample: () => slots.find(value => value?.elapsedMs !== undefined),
    unmount: () => effects.forEach(fn => fn?.()),
  }
}

test('idle probe ages follow the sample clock across minute, freshness and stale cutoffs', async () => {
  const app = mountedApp()
  const initial = state()
  for (const age of [59_000, 120_000, 179_000, 300_000, 3_599_000, 3_666_000]) {
    const probedAt = new Date(app.now() - age).toISOString()
    const fresh = { ...initial, probes: { A: { ok: true, probedAt, sentinelCheckedAt: probedAt } } }
    app.calls.at(-1).resolve(fresh)
    await flush()
    const writes = app.writes()
    app.tick()
    app.calls.at(-1).resolve(fresh)
    await flush()
    assert.equal(app.writes() - writes, age === 3_666_000 ? 0 : 1, String(age))
    app.tick()
  }
  app.unmount()
})

test('timed route, lease and sticky countdown deltas reach the UI without traffic', async () => {
  const app = mountedApp()
  const initial = state()
  const expiresAt = new Date(4000).toISOString()
  initial.tempRoutes = [{ expiresAt }]
  initial.agentLeases = [{ state: 'active', expiresAt }]
  initial.stickyCountdowns = [{ remainingSecs: 62 }]
  const updates = [
    initial,
    { tempRoutes: [] },
    { agentLeases: [{ state: 'expired', expiresAt }] },
    { stickyCountdowns: [{ remainingSecs: 53 }] },
  ]
  let index = 0
  const api = nativeApi(async () => ({ full: index === 0, revision: String(index), changes: updates[index++] }))
  for (const expected of updates) {
    if (index > 0) app.tick()
    const poll = app.calls.at(-1)
    poll.resolve(await api.getDashboardState(poll.previous))
    await flush()
    for (const [field, value] of Object.entries(expected)) assert.deepEqual(app.dashboard()[field], value)
    assert.equal(app.dashboard().snapshots, initial.snapshots)
  }
  app.unmount()
})

test('polling ignores stale tray replies, coalesces wake events and resets the bandwidth clock', async () => {
  const app = mountedApp()
  const { calls, handlers, document } = app
  assert.equal(document.documentElement.dataset.appBusy, 'false')
  app.tick()
  assert.equal(calls.length, 1)
  handlers.get('anchorip:tray')()
  app.tick()
  assert.equal(calls.length, 1)
  document.visibilityState = 'hidden'
  handlers.get('visibilitychange')()
  app.tick(120_000)
  assert.equal(calls.length, 1)
  handlers.get('anchorip:restored')()
  document.visibilityState = 'visible'
  handlers.get('visibilitychange')()
  assert.equal(calls.length, 2)
  const fresh = state()
  calls[1].resolve(fresh)
  await flush()
  calls[0].resolve(state())
  await flush()
  assert.equal(app.sample().elapsedMs, 0)
  const writes = app.writes()
  app.tick()
  assert.equal(calls[2].previous, fresh)
  calls[2].resolve(fresh)
  await flush()
  assert.equal(app.writes(), writes)
  app.tick()
  const transfer = { ...fresh, snapshots: [{ bytesUp: 3000 }] }
  calls[3].resolve(transfer)
  await flush()
  assert.equal(app.sample().elapsedMs, 3000)
  const moving = app.sample()
  app.tick()
  calls[4].resolve(transfer)
  await flush()
  assert.notEqual(app.sample(), moving)
  document.visibilityState = 'hidden'
  handlers.get('visibilitychange')()
  app.tick()
  assert.equal(calls.length, 5)
  document.visibilityState = 'visible'
  handlers.get('visibilitychange')()
  calls[5].resolve({ ...transfer, snapshots: [{ bytesUp: 9_000_000 }] })
  await flush()
  assert.equal(app.sample().elapsedMs, 0)
  app.unmount()
  assert.equal(document.documentElement.dataset.appBusy, undefined)
  assert.equal(handlers.has('timer'), false)
  assert.equal(handlers.has('anchorip:restored'), false)
})
