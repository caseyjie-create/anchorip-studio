import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import test from 'node:test'
import ts from 'typescript'

const require = createRequire(import.meta.url)
const empty = () => {}
const stub = new Proxy({}, { get: (_, name) => name })
const browser = {
  innerWidth: 860, innerHeight: 600,
  location: { search: '' }, addEventListener: empty, setInterval: empty, setTimeout: empty, clearTimeout: empty,
  matchMedia: () => ({ matches: false }),
}
const doc = { addEventListener: empty, documentElement: { dataset: {} } }

// Use the real TSX event handlers with in-memory IPC and a persistent hook state across renders.
function load(file, mocks = {}) {
  const source = readFileSync(new URL('../src/' + file, import.meta.url), 'utf8')
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX },
  })
  const exports = {}
  const resolve = (id) => id === 'react/jsx-runtime' ? require(id) : mocks[id] ?? stub
  new Function('exports', 'require', 'window', 'document', outputText)(exports, resolve, browser, doc)
  return exports
}

const presets = load('data/routing-presets.ts')
const verification = load('utils/line-verification.ts')
const platform = load('utils/platform.ts')
const actionMenu = load('utils/action-menu.ts')
const geo = load('data/geo-places.ts')
const chain = load('components/ChainModePicker.tsx')
function mount(name, api = {}) {
  const slots = []
  let cursor
  const useState = (initial) => {
    const i = cursor++
    if (!(i in slots)) slots[i] = typeof initial === 'function' ? initial() : initial
    return [slots[i], (v) => { slots[i] = typeof v === 'function' ? v(slots[i]) : v }]
  }
  const react = {
    useState,
    useRef: (current) => useState({ current })[0],
    useMemo: (fn) => fn(),
    useCallback: (fn) => fn,
    useEffect(fn, deps) {
      const i = cursor++
      if (!slots[i] || deps.some((v, k) => !Object.is(v, slots[i][k]))) fn()
      slots[i] = deps
    },
  }
  const file = name === 'App' ? 'App.tsx' : 'components/' + name + '.tsx'
  const view = load(file, {
    react, './api': api, '../api': api, './ChainModePicker': chain,
    './utils/line-verification': verification, '../utils/line-verification': verification,
    './utils/platform': platform, '../utils/platform': platform,
    '../utils/action-menu': actionMenu,
    '../data/workspace-presets': { WORKSPACE_PRESETS: [], PRESET_CATEGORIES: [] },
    './data/routing-presets': presets, '../data/routing-presets': presets,
    './data/geo-places': { maskIpDisplay: (ip) => ip, maskFreeTextIpsAndPorts: (s) => s },
    '../data/geo-places': geo,
  })[name]
  return (props = {}) => {
    cursor = 0
    return view({ bi: (_, en) => en, busy: null, onNotify: empty, ...props })
  }
}

function find(node, match) {
  if (!node?.props) return
  if (match(node.props, node.type)) return node.props
  for (const child of [node.props.children].flat(Infinity)) {
    const result = find(child, match)
    if (result) return result
  }
}

const button = (tree, text) => find(tree, (p, type) =>
  type === 'button' && [p.children].flat().some(c => c === text || c?.props?.children === text),
)
const dashboard = () => ({
  config: {
    language: 'en', theme: 'light', upstream: {}, alerts: { webhookUrl: '' }, guardIntervalSecs: 300,
    lines: [], pacRules: [], appRoutes: [], workspaces: [], bypassDomains: [],
  },
  snapshots: [], probes: {}, browsers: [],
})
const flush = () => new Promise((done) => setImmediate(done))

test('saving a line probes its own id even with identical endpoint labels', async () => {
  const state = dashboard()
  const input = { id: '', protectionMode: 'exactIpLock', name: 'Shared', exit: { host: 'shared.invalid', port: 1234 } }
  let savedId, probedId, expectedRoute
  const render = mount('App', {
    getInitialPreviewCatalog: () => null, getDashboardState: async () => state,
    subscribeCatalogUpdates: async () => empty, subscribeLocalRoutingPresetsUpdates: async () => empty,
    subscribeStarPromptReady: async () => empty,
    upsertLine: async (line, expected) => {
      savedId = line.id
      expectedRoute = expected
      return { lines: [{ ...input, id: 'old' }, line, { ...input, id: 'unrelated' }] }
    },
    probeLine: async (id) => { probedId = id; return { ok: true, exitIp: 'A', dualSourceMatch: true } },
  })
  render()
  await flush()
  const create = find(render(), (p) => p.onCreateAndProbeLine).onCreateAndProbeLine
  const result = await create(input)
  assert.ok(savedId)
  assert.equal(find(render(), (p) => p.onCreateAndProbeLine).showGuide, true)
  assert.equal(probedId, savedId)
  assert.equal(result.line.id, savedId)
  assert.equal(expectedRoute, undefined)
  state.config.lines = [{ ...input, id: 'existing', exit: { host: 'original.invalid', port: 1234 } }]
  await create({ ...input, id: 'existing' })
  assert.equal(probedId, 'existing')
  assert.equal(expectedRoute.exit.host, 'original.invalid')
})

test('completing bundles skips split bindings and disabled rules, uses onlyMissing', async () => {
  const state = dashboard()
  state.config.lines = ['A', 'B'].map((id) => ({ id, enabled: true, localPort: 1234 }))
  state.config.pacRules = [
    { domain: 'a.invalid', lineId: 'A', enabled: true },
    { domain: 'b.invalid', lineId: 'B', enabled: true },
    { domain: 'c.invalid', lineId: 'B', enabled: true },
    { domain: 'd.invalid', lineId: 'B', enabled: false },
  ]
  const calls = []
  const render = mount('WorkspacesView')
  const sitePresets = [
    { id: 'split', nameEn: 'Split', domains: ['a.invalid', 'b.invalid'] },
    { id: 'partial', nameEn: 'Partial', domains: ['c.invalid', 'd.invalid', 'e.invalid'] },
  ]
  const tree = render({ state, sitePresets, subTab: 'pac', onBatchUpsertPacRules: async (...args) => calls.push(args) })
  button(tree, 'Complete All New Targets').onClick()
  await flush()
  assert.deepEqual(calls, [[['e.invalid'], 'B', 'Partial', true, 'partial']])
})

test('MCP changes survive equivalent IPC objects, but follow an actual persisted change', () => {
  const state = dashboard()
  state.config.mcpControl = { allowBrowserOrchestration: true, defaultBudgetMb: 200, allowedWorkspaceIds: [] }
  const render = mount('SettingsView')
  const budget = () => find(render({ state }), (p) => p.max === 50000)
  budget().onChange({ target: { value: '77' } })
  state.config = structuredClone(state.config)
  budget()
  assert.equal(budget().value, '77')
  state.config.mcpControl = { ...state.config.mcpControl, defaultBudgetMb: 91 }
  budget()
  assert.equal(budget().value, '91')
})

test('acceptance drops a stale proxy or site response after a different sample is typed', async () => {
  const state = dashboard()
  const render = mount('LinesPoolView')
  const requests = []
  const request = () => new Promise(resolve => requests.push(resolve))
  const tree = () => render({ state, onProbeAdhoc: request, onProbeAdhocSites: request })
  const input = (value) => find(tree(), p => p.placeholder?.startsWith('socks5://')).onChange({ target: { value } })
  const card = () => find(tree(), (p, type) => type === 'PurityScorecard')
  const run = () => button(tree(), 'Run Acceptance').onClick()
  button(tree(), 'Pre-Test IP').onClick()
  input('a.invalid:1234')
  run()
  input('b.invalid:1234')
  run()
  requests[0]({ ok: true, exitIp: 'A' })
  await flush()
  assert.equal(card(), undefined)
  assert.equal(button(tree(), 'Run Acceptance'), undefined)
  requests[1]({ ok: true, exitIp: 'B' })
  await flush()
  assert.equal(card().report.exitIp, 'B')
  assert.equal(button(tree(), 'Save & Lock This IP'), undefined)
  card().onRunSiteCheck('all')
  run()
  requests[3]({ ok: true, exitIp: 'C', dualSourceMatch: true })
  requests[2]([{ status: 'reachable' }])
  await flush()
  assert.equal(card().report.exitIp, 'C')
  assert.ok(button(tree(), 'Save & Lock This IP'))
  assert.equal(card().siteResults, undefined)
})

test('pool and workspace actions open inside a short window and close on the same trigger', () => {
  const state = dashboard()
  state.config.lines = [{
    id: 'A', localPort: 18101, name: 'line'.repeat(80), enabled: true, chainMode: 'direct',
    protectionMode: 'exactIpLock', exit: { host: 'a.invalid', port: 4000, protocol: 'http' },
  }]
  state.config.workspaces = [{ id: 'W', name: 'workspace'.repeat(45), lineId: 'A', kind: 'browser', browser: 'chrome' }]
  for (const [name, subTab, label] of [
    ['LinesPoolView', '', 'Tools'], ['LinesPoolView', '', 'More'],
    ['WorkspacesView', 'pac', 'Rules & Local'], ['WorkspacesView', 'isolated', 'More'],
  ]) {
    const render = mount(name)
    const tree = () => render({ state, sitePresets: [], subTab })
    const menu = () => find(tree(), p => p.className === 'action-menu')
    for (const top of [12, 260, 310, 545]) {
      const click = () => button(tree(), label).onClick({
        stopPropagation: empty,
        currentTarget: { getBoundingClientRect: () => ({ top, bottom: top + 25, right: browser.innerWidth - 1 }) },
      })
      click()
      const { style } = menu()
      assert.ok((style.top ?? style.bottom) + style.maxHeight <= browser.innerHeight - 12)
      assert.ok(style.left + style.width <= browser.innerWidth - 12)
      click()
      assert.equal(menu(), undefined)
    }
  }
})

test('pending locations and drift witnesses are neither failed probes nor completed purity checks', () => {
  const state = dashboard()
  state.config.lines = [{
    id: 'A', localPort: 18101, name: 'line', enabled: true, chainMode: 'direct',
    protectionMode: 'exactIpLock', exit: { host: 'a.invalid', port: 4000, protocol: 'http' },
  }]
  const render = mount('LinesPoolView')
  for (const bi of [(zh) => zh, (_, en) => en]) {
    const tree = () => render({ state, bi })
    const why = () => button(tree(), bi('一键查原因', 'Why Failed?'))
    for (const probe of [
      { ok: false, error: null, grade: '-', city: 'Seattle' },
      { ok: false, grade: '-', lockTriggered: true, exitIp: 'A' },
      { ok: true, grade: '-', exitIp: 'B', score: 0 },
    ]) {
      state.probes.A = probe
      const view = tree()
      assert.equal(why(), undefined)
      assert.equal(find(view, p => p.report === probe), undefined)
      const label = probe.lockTriggered ? bi('漂移锁定，待复核', 'Drift lock active, pending verification') : bi('待复核', 'Pending verification')
      assert.ok(find(view, p => p.children === label))
      assert.ok(button(view, bi('立即执行五项体检', 'Run 5-Point Check')))
    }
    state.probes.A = { ok: false, grade: 'F', error: 'offline' }
    assert.ok(why())
    state.probes.A = { ok: true, grade: 'A', exitIp: 'A', score: 95 }
    assert.ok(find(tree(), p => p.report === state.probes.A))
  }
})

test('privacy masks line pickers and peer tooltips without changing selected line IDs', () => {
  const state = dashboard()
  state.config.lines = [{ id: 'A', name: 'Test:12345', localPort: 18101, enabled: true }]
  state.config.workspaces = ['one', 'two'].map(id => ({ id, name: id + ':12345', lineId: 'A', kind: 'browser' }))
  const render = mount('WorkspacesView')
  for (const masked of [false, true]) {
    const tree = subTab => render({ state, subTab, masked, bi: zh => zh, sitePresets: [], appPresets: [] })
    for (const subTab of ['pac', 'apps']) {
      const option = find(tree(subTab), (p, t) => t === 'option' && p.value === 'A')
      assert.equal(option.children.join(''), masked ? ':•••• · Test:••••' : ':18101 · Test:12345')
    }
    const peer = find(tree('isolated'), p => p.title?.includes('共用同一固定 IP'))
    assert.ok(peer.title.includes(masked ? 'two:••••' : 'two:12345'))
  }
})

test('redacted PNGs mask addresses inside custom labels even with screen privacy off', async t => {
  const text = []
  const ctx = new Proxy({}, { get: (_, name) => name === 'fillText' ? s => text.push(s) : empty })
  doc.createElement = name => name === 'canvas'
    ? { getContext: () => ctx, toBlob: callback => callback(new Blob()) }
    : { click: empty }
  t.after(() => { delete doc.createElement })
  const view = mount('PurityScorecard')({
    lineName: 'Line 127.0.0.1:12345', providerName: 'Vendor 127.0.0.2:12346',
    report: { ok: true, grade: 'A', score: 95 }, masked: false,
  })
  for (const label of ['Save PNG', 'Refund Evidence PNG']) {
    text.length = 0
    button(view, label).onClick()
    await flush()
    const drawn = text.join(' ')
    assert.doesNotMatch(drawn, /127\.0\.0\.|12345|12346/)
    assert.match(drawn, /Line 127\.0\.•••\.•••:••••/)
    if (label === 'Refund Evidence PNG') assert.match(drawn, /Vendor 127\.0\.•••\.•••:••••/)
  }
})

test('saving an open line editor keeps a newer tray pause and lock baseline', async () => {
  const state = dashboard()
  const original = {
    id: 'A', localPort: 18101, name: 'line', exit: { host: 'a.invalid', port: 4000, protocol: 'http' },
    enabled: true, chainMode: 'direct', manualPaused: false, protectionMode: 'exactIpLock', note: '',
  }
  state.config.lines = [original]
  const render = mount('LinesPoolView')
  let submitted
  const tree = () => render({ state, onUpsertLine: async line => { submitted = line } })
  button(tree(), 'More').onClick({
    stopPropagation: empty, currentTarget: { getBoundingClientRect: () => ({ top: 13, bottom: 40, right: 90 }) },
  })
  button(tree(), 'Edit Config & Jump VPS').onClick()
  state.config.lines = [{ ...original, manualPaused: true, lockedIp: 'verified' }]
  button(tree(), 'Save Changes').onClick()
  await flush()
  assert.equal(submitted.manualPaused, true)
  assert.equal(submitted.lockedIp, 'verified')
})

test('batch verification only preselects confirmed samples and drops results on mode change', async () => {
  const results = [false, true].map((dualSourceMatch, index) => ({
    index, recommendedImport: true, report: { ok: true, score: 91, exitIp: 'sample', dualSourceMatch },
  }))
  const render = mount('BatchVerifyModal', {
    isTauri: () => false,
    batchVerifyProxies: async () => ({ results, total: 2, recommendedCount: 2 }),
  })
  const tree = () => render({ open: true, defaultChainMode: 'direct' })
  const mode = () => find(tree(), (_, type) => type === 'select')
  find(tree(), (_, type) => type === 'textarea').onChange({ target: { value: 'a.invalid:1234\nb.invalid:1234' } })
  button(tree(), 'Start Batch Verification').onClick()
  assert.equal(mode().disabled, true)
  await flush()
  assert.ok(button(tree(), 'Import Selected (1)'))
  mode().onChange({ target: { value: 'upstreamChain' } })
  assert.equal(button(tree(), 'Import Selected (1)'), undefined)
})

test('only matching existing locks allow a single witness to verify a protected line', () => {
  const { canInitializeBaseline, meetsLineProtection } = verification
  const report = { ok: true, exitIp: 'sample', countryCode: 'FR', dualSourceMatch: false }
  const ip = { protectionMode: 'exactIpLock' }
  const region = { protectionMode: 'regionLock' }
  assert.equal(canInitializeBaseline(report), false)
  assert.equal(meetsLineProtection(ip, report), false)
  assert.equal(meetsLineProtection(region, report), false)
  assert.equal(meetsLineProtection({ ...ip, lockedIp: 'sample' }, report), true)
  assert.equal(meetsLineProtection({ ...region, lockedCountryCode: 'fr' }, report), true)
  assert.equal(meetsLineProtection({ ...region, lockedCountryCode: 'gb' }, report), false)
  const dual = { ...report, dualSourceMatch: true }
  assert.equal(canInitializeBaseline(dual), true)
  assert.equal(meetsLineProtection({ ...ip, lockedIp: 'different' }, dual), false)
  assert.equal(meetsLineProtection(region, { ...dual, countryCode: null }), false)
  assert.equal(canInitializeBaseline({ ...dual, rotationDetected: true }), false)
})

test('onboarding keeps a single-source result pending and retries the same line', async () => {
  const state = dashboard()
  const render = mount('OnboardingGuide')
  const ids = []
  const tree = () => render({
    state, onCreateAndProbeLine: async input => {
      ids.push(input.id)
      const line = { ...input, id: 'added', localPort: 1234 }
      const report = { ok: true, exitIp: 'sample', dualSourceMatch: ids.length > 1 }
      state.config.lines = [line]
      state.probes.added = report
      return { line, report }
    },
  })
  button(tree(), '2. Paste & Lock IP').onClick()
  find(tree(), p => p.placeholder?.startsWith('socks5://')).onChange({ target: { value: 'a.invalid:1234' } })
  button(tree(), 'Save, Verify & Lock').onClick()
  await flush()
  button(tree(), 'Save, Verify & Lock').onClick()
  await flush()
  assert.deepEqual(ids, ['', 'added'])
  assert.ok(button(tree(), 'Copy Extension Code'))
})

test('preview completion keeps existing mappings and notes even if the target appeared during a refresh', async () => {
  const api = load('api.ts', { './utils/line-verification': verification })
  await api.batchUpsertPacRules({ domains: ['one.invalid'], lineId: 'A', note: 'keep' })
  const [n, cfg] = await api.batchUpsertPacRules({
    domains: ['one.invalid', 'two.invalid'], lineId: 'B', note: 'added', onlyMissing: true,
  })
  assert.equal(n, 1)
  const first = cfg.pacRules.find(r => r.domain === 'one.invalid')
  assert.equal(first.lineId, 'A')
  assert.equal(first.note, 'keep')
  assert.equal(cfg.pacRules.find(r => r.domain === 'two.invalid').lineId, 'B')
})

function guideState() {
  const state = dashboard()
  state.config.lines = ['A', 'B'].map((id, i) => ({
    id, name: id, enabled: true, localPort: 18101 + i, protectionMode: 'alertOnly',
  }))
  state.probes.A = { ok: true, exitIp: 'sample' }
  return state
}

test('guide only offers a browser workspace on the displayed line', () => {
  const state = guideState()
  state.config.workspaces = [
    { id: 'other', kind: 'browser', name: 'Other', lineId: 'B' },
    { id: 'shell', kind: 'terminal', name: 'Shell', lineId: 'A' },
    { id: 'current', kind: 'browser', name: 'Current', lineId: 'A' },
  ]
  const render = mount('OnboardingGuide')
  const tree = () => render({ state })
  find(tree(), (p, type) => type === 'button' && p.className?.trim() === 'chain-card').onClick()
  assert.ok(button(tree(), 'Launch "Current"'))
  assert.equal(button(tree(), 'Launch "Other"'), undefined)
  state.config.workspaces.pop()
  assert.equal(button(tree(), 'Launch "Other"'), undefined)
  assert.equal(button(tree(), 'Launch "Shell"'), undefined)
})

test('guide fills only missing site targets and preserves disabled and separately assigned targets', async () => {
  const state = guideState()
  const site = presets.SITE_ROUTING_PRESETS.find(s => s.id === 'site-chatgpt')
  state.config.pacRules = [
    { domain: site.domains[0], enabled: true, lineId: 'B' },
    { domain: site.domains[1], enabled: false, lineId: 'A' },
  ]
  const calls = []
  const render = mount('OnboardingGuide')
  const tree = render({ state, onBatchUpsertPacRules: async (...args) => calls.push(args) })
  find(tree, p => p.role === 'checkbox').onClick()
  await flush()
  assert.deepEqual(calls, [[site.domains.slice(2), 'A', site.nameEn, true, 'site-chatgpt']])
})

test('pasting a full replacement endpoint in the guide never carries over previous credentials', () => {
  const state = dashboard()
  const render = mount('OnboardingGuide')
  const tree = () => render({ state })
  button(tree(), '2. Paste & Lock IP').onClick()
  const input = () => find(tree(), p => p.placeholder?.startsWith('socks5://'))
  input().onChange({ target: { value: 'socks5://u:placeholder@a.invalid:1234' } })
  button(tree(), 'Edit in separate fields').onClick()
  find(tree(), p => p.autoFocus).onChange({ target: { value: 'b.invalid:3456' } })
  button(tree(), 'Confirm & Fill').onClick()
  assert.equal(input().value, 'socks5://b.invalid:3456')
})

function editLine(onUpsertLine, onNotify = empty, api = {}) {
  const state = dashboard()
  state.config.lines = [{
    id: 'A', localPort: 18101, name: 'line', exit: { host: 'a.invalid', port: 4000, protocol: 'http' },
    enabled: true, chainMode: 'direct', manualPaused: false, protectionMode: 'exactIpLock', note: '',
  }]
  const render = mount('LinesPoolView', api)
  const tree = () => render({ state, onUpsertLine, onNotify })
  button(tree(), 'More').onClick({
    stopPropagation: empty, currentTarget: { getBoundingClientRect: () => ({ top: 13, bottom: 40, right: 90 }) },
  })
  button(tree(), 'Edit Config & Jump VPS').onClick()
  return { state, tree }
}

test('saving a stale editor cannot undo an automatic standby replacement', async () => {
  const calls = []
  const { state, tree } = editLine(async () => calls.push('write'), (kind) => calls.push(kind))
  const before = state.config.lines[0]
  state.config.lines = [{ ...before, exit: { ...before.exit, host: 'standby.invalid' }, lockedIp: 'new' }]
  button(tree(), 'Save Changes').onClick()
  await flush()
  assert.deepEqual(calls, ['error'])
  assert.ok(button(tree(), 'Save Changes'))
})

test('line saves send the unedited route to detect changes while IPC is in flight', async () => {
  let saved
  const { tree, state } = editLine(async (line, expected) => { saved = { line, expected } })
  find(tree(), p => p.placeholder?.startsWith('socks5://')).onChange({
    target: { value: 'replacement.invalid:4321' },
  })
  button(tree(), 'Save Changes').onClick()
  await flush()
  assert.equal(saved.line.exit.host, 'replacement.invalid')
  assert.deepEqual(saved.expected, state.config.lines[0])
})

test('finishing an old save does not close the next line editor', async () => {
  let finish
  const { tree } = editLine(() => new Promise(resolve => { finish = resolve }))
  button(tree(), 'Save Changes').onClick()
  button(tree(), 'Cancel').onClick()
  button(tree(), 'Add Line').onClick()
  finish()
  await flush()
  assert.ok(button(tree(), 'Save & Verify Now'))
})

test('settings preserve credentials for an unchanged endpoint only', async () => {
  const state = dashboard()
  const primary = { protocol: 'http', host: 'old.invalid', port: 7897, username: 'user', password: 'placeholder' }
  const backup = { ...primary, host: 'backup.invalid', port: 8080 }
  state.config.upstream = { primary, backup }
  const render = mount('SettingsView')
  let saved
  const tree = () => render({ state, onSaveSettings: async patch => { saved = patch.upstream } })
  find(tree(), p => p.value === 'old.invalid').onChange({ target: { value: 'new.invalid' } })
  button(tree(), 'Save Changes').onClick()
  await flush()
  assert.deepEqual(saved.primary, { ...primary, host: 'new.invalid', username: null, password: null })
  assert.deepEqual(saved.backup, backup)
})

test('MCP saves block overlapping edits and submissions from both save paths', async () => {
  for (const action of ['Save Changes', 'Save MCP Policy']) {
    const state = dashboard()
    state.config.mcpControl = { allowBrowserOrchestration: true, defaultBudgetMb: 200, allowedWorkspaceIds: [] }
    let finish
    const render = mount('SettingsView', {
      saveMcpControlSettings: () => new Promise(resolve => { finish = resolve }),
    })
    const tree = () => render({ state, onSaveSettings: async () => {} })
    const budget = () => find(tree(), p => p.max === 50000)
    budget().onChange({ target: { value: '77' } })
    button(tree(), action).onClick()
    await flush()
    assert.equal(button(tree(), 'Save Changes').disabled, true)
    assert.equal(budget().disabled, true)
    assert.equal(button(tree(), 'Discard').disabled, true)
    finish(state.config)
    await flush()
    assert.equal(budget().disabled, false)
  }
})

test('an incomplete replacement string cannot silently submit the previous proxy', async () => {
  const render = mount('LinesPoolView')
  const state = dashboard()
  const calls = []
  const tree = () => render({ state, onCreateAndProbeLine: async input => calls.push(input.exit.host) })
  button(tree(), 'Add Line').onClick()
  const input = value => find(tree(), p => p.placeholder?.startsWith('socks5://')).onChange({ target: { value } })
  input('old.invalid:1234')
  input('replacement.invalid:')
  button(tree(), 'Save & Verify Now').onClick()
  await flush()
  assert.deepEqual(calls, [])
})

test('a previous editor cannot enable a sticky session template on a different account', async () => {
  let finish
  const { tree } = editLine(empty, empty, {
    detectStickyTemplate: () => new Promise(resolve => { finish = resolve }),
  })
  find(tree(), p => p.placeholder?.startsWith('socks5://')).onChange({
    target: { value: 'socks5://first-session-abc@a.invalid:1234' },
  })
  button(tree(), 'Automation').onClick()
  button(tree(), 'Auto-Detect').onClick()
  button(tree(), 'Cancel').onClick()
  button(tree(), 'Add Line').onClick()
  button(tree(), 'Automation').onClick()
  finish({ templateUsername: 'first-session-{session}' })
  await flush()
  assert.equal(find(tree(), p => p.value === 'first-session-{session}'), undefined)
})

test('preview rejects stale line edits after the original route changed', async () => {
  const api = load('api.ts', { './utils/line-verification': verification })
  const line = { ...guideState().config.lines[0], id: 'preview-line', exit: { host: 'old.invalid' } }
  await api.upsertLine(line)
  await api.upsertLine({ ...line, exit: { host: 'new.invalid' } }, line)
  await assert.rejects(api.upsertLine({ ...line, name: 'renamed' }, line), /Line changed/)
})

test('extension pairing approval modal shows 4-digit confirm code and handles approve/reject', () => {
  const render = mount('ExtensionPairApprovalModal')
  const events = []
  const tree = render({
    prompts: [{ requestId: 'req_1', browser: 'chrome-mv3', confirmCode: '7391' }],
    onApprove: (id) => events.push(['approve', id]),
    onReject: (id) => events.push(['reject', id]),
  })
  assert.ok(find(tree, (p) => p.children === '7391'))
  button(tree, 'Allow & Enable Routing').onClick()
  button(tree, 'Reject').onClick()
  assert.deepEqual(events, [['approve', 'req_1'], ['reject', 'req_1']])
})

test('traffic monitor empty state diagnoses bypassing running apps and unpaired extension', () => {
  const state = dashboard()
  state.connections = []
  state.runningAppRadar = [
    { appId: 'antigravity', displayName: 'Google Antigravity', category: 'ai_client', status: 'bypassing', bypassCount: 2, viaAnchorCount: 0, processCount: 3, rootPid: 100, anchorPorts: [] },
  ]
  const render = mount('TrafficMonitorView')
  const tree = render({ state, sitePresets: [] })
  assert.ok(find(tree, (p) => typeof p.children === 'string' && p.children.includes('Smart Diagnostics')))
  assert.ok(find(tree, (p) => typeof p.children === 'string' && p.children.includes('Google Antigravity')))
})

test('running app radar card maps all 4 Rust status values distinctly', () => {
  const render = mount('RunningAppRadarCard')
  const tree = render({
    items: [
      { appId: 'cursor', displayName: 'Cursor IDE', category: 'ai_client', status: 'routed', bypassCount: 0, viaAnchorCount: 2, processCount: 2, rootPid: 1, anchorPorts: [18101] },
      { appId: 'chrome', displayName: 'Google Chrome', category: 'browser', status: 'partial_routed', bypassCount: 1, viaAnchorCount: 1, processCount: 2, rootPid: 2, anchorPorts: [18101] },
      { appId: 'antigravity', displayName: 'Google Antigravity', category: 'ai_client', status: 'bypassing', bypassCount: 2, viaAnchorCount: 0, processCount: 2, rootPid: 3, anchorPorts: [] },
      { appId: 'telegram', displayName: 'Telegram', category: 'messenger', status: 'running_idle', bypassCount: 0, viaAnchorCount: 0, processCount: 1, rootPid: 4, anchorPorts: [] },
    ],
    onLaunchAiClient: empty,
    onStartBrowserPairing: empty,
  })
  assert.ok(find(tree, (p) => p.children === 'On Fixed IP'))
  assert.ok(find(tree, (p) => p.children === 'Split-Routed'))
  assert.ok(find(tree, (p) => p.children === 'Bypassing'))
  assert.ok(find(tree, (p) => p.children === 'Idle'))
  assert.ok(button(tree, 'Quit & Launch Fixed IP'))
})

test('browser-rules focus mode cross-links desktop AI clients when antigravity is ticked', () => {
  const state = dashboard()
  state.config.pacRules = [{ id: 'r1', domain: 'antigravity.google', lineId: 'A', enabled: true, note: '' }]
  let openedAi = false
  const render = mount('WorkspacesView')
  const tree = render({
    state,
    sitePresets: [],
    subTab: 'pac',
    focusMode: 'browser-rules',
    onGoAiApps: () => { openedAi = true },
  })
  const btn = button(tree, 'Open AI Clients & Dev →')
  assert.ok(btn)
  btn.onClick()
  assert.equal(openedAi, true)
})

test('maskProxyUrlDisplay redacts userinfo, password, remote hosts, and ports', () => {
  assert.equal(
    geo.maskProxyUrlDisplay('http://alice:secret123@proxy.example.com:8080', true),
    'http://•••@•••:••••',
  )
  assert.equal(
    geo.maskProxyUrlDisplay('http://alice:secret123@proxy.example.com:8080', false),
    'http://alice:***@proxy.example.com:8080',
  )
  assert.equal(
    geo.maskProxyUrlDisplay('http://127.0.0.1:18100', true),
    'http://127.0.0.1:••••',
  )
})

test('parseCliArgs and formatCliArgs round-trip quoted Windows paths and flags with spaces', () => {
  const modal = load('components/CustomAiClientModal.tsx', {
    react: { useState: (i) => [i, empty], useEffect: empty, useMemo: (fn) => fn() },
    '../api': {},
  })
  const parsed = modal.parseCliArgs('--profile "C:\\Users\\Alice Smith\\App" --flag="a b" \'single arg\'')
  assert.deepEqual(parsed, ['--profile', 'C:\\Users\\Alice Smith\\App', '--flag=a b', 'single arg'])
  assert.deepEqual(modal.parseCliArgs(modal.formatCliArgs(parsed)), parsed)
})

test('WorkspacesView select-all scopes to visible folded presets and unchecking gemini clears shared residue', async () => {
  const state = dashboard()
  state.config.lines = [{ id: 'A', name: 'US-A', localPort: 18101, enabled: true, standby: false }]
  const sitePresets = [
    { id: 'site-gemini', category: 'ai', nameZh: 'Gemini', nameEn: 'Gemini', descZh: '', descEn: '', shortCode: 'GM', badgeBg: '#000', badgeFg: '#fff', featured: true, domains: ['gemini.google.com', 'generativelanguage.googleapis.com'] },
    { id: 'site-antigravity', category: 'ai', nameZh: 'Antigravity', nameEn: 'Antigravity', descZh: '', descEn: '', shortCode: 'AG', badgeBg: '#000', badgeFg: '#fff', featured: true, domains: ['antigravity.google', 'generativelanguage.googleapis.com'] },
    { id: 'site-hidden', category: 'ai', nameZh: 'Hidden', nameEn: 'Hidden', descZh: '', descEn: '', shortCode: 'HD', badgeBg: '#000', badgeFg: '#fff', featured: false, domains: ['hidden.example.com'] },
  ]
  const upserts = []
  const deletes = []
  const render = mount('WorkspacesView')
  const tree1 = render({
    state,
    sitePresets,
    subTab: 'pac',
    focusMode: 'browser-rules',
    onBatchUpsertPacRules: async (domains, lineId, note, onlyMissing, presetId) => {
      upserts.push({ domains, lineId, note, onlyMissing, presetId })
    },
    onBatchDeletePacRules: async (domains, label, sourcePresetId) => {
      deletes.push({ domains, label, sourcePresetId })
    },
  })
  const tickVisible = button(tree1, 'Tick Visible (2)')
  assert.ok(tickVisible)
  await tickVisible.onClick()
  assert.equal(upserts.length, 1)
  assert.ok(!upserts[0].domains.includes('hidden.example.com'))

  // Now simulate only site-gemini checked (shared domain has presetId site-gemini; antigravity.google is NOT bound)
  state.config.pacRules = [
    { id: 'r1', domain: 'gemini.google.com', lineId: 'A', enabled: true, note: 'Gemini', presetId: 'site-gemini' },
    { id: 'r2', domain: 'generativelanguage.googleapis.com', lineId: 'A', enabled: true, note: 'Gemini', presetId: 'site-gemini' },
  ]
  const tree2 = render({
    state,
    sitePresets,
    subTab: 'pac',
    focusMode: 'browser-rules',
    onBatchUpsertPacRules: async (domains, lineId, note, onlyMissing, presetId) => {
      upserts.push({ domains, lineId, note, onlyMissing, presetId })
    },
    onBatchDeletePacRules: async (domains, label, sourcePresetId) => {
      deletes.push({ domains, label, sourcePresetId })
    },
  })
  const hasText = (node, text) => {
    if (!node) return false
    if (typeof node === 'string') return node.includes(text)
    if (Array.isArray(node)) return node.some((c) => hasText(c, text))
    return hasText(node.props?.children, text)
  }
  const geminiBtn = find(tree2, (p, type) =>
    type === 'button' && p.role === 'checkbox' && hasText(p.children, 'Gemini'),
  )
  assert.ok(geminiBtn)
  await geminiBtn.onClick()
  assert.equal(deletes.length, 1)
  assert.deepEqual(
    [...deletes[0].domains].sort(),
    ['gemini.google.com', 'generativelanguage.googleapis.com'],
  )
  assert.equal(deletes[0].sourcePresetId, 'site-gemini')
})
