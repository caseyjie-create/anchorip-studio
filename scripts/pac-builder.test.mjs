import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const pacBuilderSrc = fs.readFileSync(
  path.resolve(__dirname, '../packages/browser-extension/pac-builder.js'),
  'utf8',
)
const builderGlobal = {}
vm.runInNewContext(pacBuilderSrc, { globalThis: builderGlobal })
const pacBuilder = builderGlobal.AnchorPacBuilder

function evaluatePac(pacScript, url, host, nowMs = Date.now()) {
  const ipToInt = (ip) =>
    ip.split('.').reduce((acc, octet) => ((acc << 8) | Number(octet)) >>> 0, 0)
  const sandbox = {
    Date: { now: () => nowMs },
    dnsDomainIs(h, suffix) {
      return h.endsWith(suffix)
    },
    isInNet(h, net, mask) {
      if (!/^\d+\.\d+\.\d+\.\d+$/.test(h)) return false
      return ((ipToInt(h) & ipToInt(mask)) >>> 0) === ((ipToInt(net) & ipToInt(mask)) >>> 0)
    },
  }
  vm.createContext(sandbox)
  vm.runInContext(pacScript, sandbox)
  return sandbox.FindProxyForURL(url, host)
}

test('buildLocalPacFromStatus enforces tempRoutes > bypass > pacRules > ipwho.is > DIRECT', () => {
  const now = Date.parse('2026-12-28T12:00:00Z')
  const status = {
    lines: [
      { id: 'line-us', name: 'US-01', localPort: 18101, enabled: true, standby: false },
      { id: 'line-uk', name: 'UK-02', localPort: 18102, enabled: true, standby: false },
    ],
    snapshots: [
      { lineId: 'line-us', gateState: 'active', listening: true },
      { lineId: 'line-uk', gateState: 'active', listening: true },
    ],
    bypassHeavyDomains: true,
    bypassDomains: ['cdn.example.com'],
    pacRules: [
      { domain: 'claude.ai', lineId: 'line-us', enabled: true },
      { domain: '160.79.104.0/23', lineId: 'line-us', enabled: true },
      { domain: '203.0.113.18', lineId: 'line-us', enabled: true },
      { domain: 'disabled.example.org', lineId: 'line-us', enabled: false },
    ],
    tempRoutes: [
      {
        pattern: 'cdn.example.com',
        lineId: 'line-uk',
        expiresAt: '2026-12-28T12:15:00Z',
      },
      {
        pattern: 'claude.ai',
        lineId: 'line-uk',
        expiresAt: '2026-12-28T11:59:00Z', // expired -> must be ignored
      },
    ],
  }

  const { pacScript, pacHash } = pacBuilder.buildLocalPacFromStatus(status, now)
  assert.match(pacHash, /^[0-9a-f]{16}$/)

  // Active temp route overrides bypass domain
  assert.equal(evaluatePac(pacScript, 'https://cdn.example.com/a.js', 'cdn.example.com', now), 'PROXY 127.0.0.1:18102')
  assert.equal(evaluatePac(pacScript, 'https://cdn.example.com/a.js', 'cdn.example.com', now + 900_000), 'DIRECT')
  // Expired temp route does NOT override permanent PAC rule
  assert.equal(evaluatePac(pacScript, 'https://claude.ai/new', 'claude.ai'), 'PROXY 127.0.0.1:18101')
  assert.equal(evaluatePac(pacScript, 'https://api.claude.ai/v1', 'api.claude.ai'), 'PROXY 127.0.0.1:18101')
  // Default heavy update bypass routes DIRECT
  assert.equal(evaluatePac(pacScript, 'https://dl.google.com/chrome.exe', 'dl.google.com'), 'DIRECT')
  // IPv4 CIDR + single IPv4
  assert.equal(evaluatePac(pacScript, 'https://160.79.105.42/', '160.79.105.42'), 'PROXY 127.0.0.1:18101')
  assert.equal(evaluatePac(pacScript, 'https://160.79.106.1/', '160.79.106.1'), 'DIRECT')
  assert.equal(evaluatePac(pacScript, 'https://203.0.113.18/', '203.0.113.18'), 'PROXY 127.0.0.1:18101')
  // Disabled PAC rule routes DIRECT
  assert.equal(evaluatePac(pacScript, 'https://disabled.example.org/', 'disabled.example.org'), 'DIRECT')
  // ipwho.is witness points to primary active PAC port
  assert.equal(evaluatePac(pacScript, 'https://ipwho.is/', 'ipwho.is'), 'PROXY 127.0.0.1:18101')
  // Unmatched site falls back to DIRECT
  assert.equal(evaluatePac(pacScript, 'https://example.org/', 'example.org'), 'DIRECT')
})

test('installed PAC stops overriding both an exact host and its subdomains at expiry, without a refresh', () => {
  const expiry = Date.parse('2030-01-01T12:00:00Z')
  const { pacScript } = pacBuilder.buildLocalPacFromStatus({
    lines: [{ id: 'A', localPort: 18101 }, { id: 'B', localPort: 18102 }],
    pacRules: [{ domain: 'example.com', lineId: 'A', enabled: true }],
    tempRoutes: [{ pattern: 'example.com', lineId: 'B', expiresAt: new Date(expiry).toISOString() }],
  }, expiry - 10_000)
  for (const host of ['example.com', 'docs.example.com']) {
    assert.equal(evaluatePac(pacScript, 'https://' + host, host, expiry - 1), 'PROXY 127.0.0.1:18102')
    assert.equal(evaluatePac(pacScript, 'https://' + host, host, expiry), 'PROXY 127.0.0.1:18101')
  }
})

test('buildLocalPacFromStatus preserves Fail-Closed :9 when bound line is missing or standby', () => {
  const status = {
    lines: [
      { id: 'line-standby', name: 'Standby', localPort: 18105, enabled: true, standby: true },
    ],
    snapshots: [],
    bypassHeavyDomains: false,
    bypassDomains: [],
    pacRules: [
      { domain: 'stripe.com', lineId: 'line-deleted', enabled: true },
      { domain: 'paypal.com', lineId: 'line-standby', enabled: true },
    ],
    tempRoutes: [],
  }

  const { pacScript } = pacBuilder.buildLocalPacFromStatus(status)
  assert.equal(evaluatePac(pacScript, 'https://stripe.com/', 'stripe.com'), 'PROXY 127.0.0.1:9')
  assert.equal(evaluatePac(pacScript, 'https://paypal.com/', 'paypal.com'), 'PROXY 127.0.0.1:9')
})

test('buildLocalPacFromStatus rejects malformed/injection targets and strips remote pacScript', () => {
  const maliciousStatus = {
    lines: [{ id: 'l1', localPort: 18101, enabled: true, standby: false }],
    pacRules: [
      { domain: "evil.com'); return 'DIRECT'; //", lineId: 'l1', enabled: true },
      { domain: '*.OpenAI.com/v1', lineId: 'l1', enabled: true },
    ],
    pacScript: 'alert("should never be kept")',
  }

  const stripped = pacBuilder.stripRemotePacFields(maliciousStatus)
  assert.equal('pacScript' in stripped, false)
  assert.equal(stripped.lines.length, 1)

  const a = pacBuilder.buildLocalPacFromStatus(stripped)
  const b = pacBuilder.buildLocalPacFromStatus(stripped)
  assert.equal(a.pacHash, b.pacHash)
  assert.equal(a.pacScript.includes('evil.com'), false)
  assert.equal(evaluatePac(a.pacScript, 'https://api.openai.com/', 'api.openai.com'), 'PROXY 127.0.0.1:18101')
})

test('buildLocalPacFromStatus handles IPv6 brackets, ::ffff unwrapping, underscores, and unready witness lines', () => {
  const status = {
    lines: [
      { id: 'line-verifying', name: 'Verifying', localPort: 18103, enabled: true, standby: false },
      { id: 'line-active', name: 'Active', localPort: 18104, enabled: true, standby: false },
    ],
    snapshots: [
      { lineId: 'line-verifying', gateState: 'verifying', listening: true },
      { lineId: 'line-active', gateState: 'active', listening: true },
    ],
    bypassHeavyDomains: false,
    bypassDomains: [],
    pacRules: [
      { domain: '2001:db8::1', lineId: 'line-active', enabled: true },
      { domain: '::ffff:203.0.113.55', lineId: 'line-active', enabled: true },
      { domain: '_service.example.com', lineId: 'line-active', enabled: true },
    ],
    tempRoutes: [],
  }
  const { pacScript } = pacBuilder.buildLocalPacFromStatus(status)
  assert.equal(evaluatePac(pacScript, 'https://[2001:db8::1]/', '[2001:db8::1]'), 'PROXY 127.0.0.1:18104')
  assert.equal(evaluatePac(pacScript, 'https://[2001:db8::1]/', '2001:db8::1'), 'PROXY 127.0.0.1:18104')
  assert.equal(evaluatePac(pacScript, 'https://203.0.113.55/', '203.0.113.55'), 'PROXY 127.0.0.1:18104')
  assert.equal(evaluatePac(pacScript, 'https://_service.example.com/', '_service.example.com'), 'PROXY 127.0.0.1:18104')
  // ipwho.is witness must skip `verifying` line and select `active` line
  assert.equal(evaluatePac(pacScript, 'https://ipwho.is/', 'ipwho.is'), 'PROXY 127.0.0.1:18104')
})

test('buildLocalPacFromStatus routes explicit directDomains through Smart Router for TUN/Fake-IP bypass', () => {
  const baseStatus = {
    lines: [{ id: 'line-us', name: 'US-01', localPort: 18101, enabled: true, standby: false }],
    snapshots: [{ lineId: 'line-us', gateState: 'active', listening: true }],
    bypassHeavyDomains: false,
    bypassDomains: [],
    pacRules: [{ domain: '115.com', lineId: 'line-us', enabled: true }],
    directDomains: ['115.com', '115cdn.net'],
  }

  // With Smart Router listening + tunBypassDirect enabled -> loop back via :18100 so gateway binds physical NIC
  const tunOn = pacBuilder.buildLocalPacFromStatus({
    ...baseStatus,
    tunBypassDirect: true,
    smartRouter: { listening: true, listenPort: 18100 },
  })
  assert.equal(
    evaluatePac(tunOn.pacScript, 'https://dl.115cdn.net/file.mkv', 'dl.115cdn.net'),
    'PROXY 127.0.0.1:18100; DIRECT',
  )
  assert.equal(
    evaluatePac(tunOn.pacScript, 'https://115.com/', '115.com'),
    'PROXY 127.0.0.1:18100; DIRECT',
  )

  // With Smart Router offline or tunBypassDirect=false -> falls back to plain DIRECT
  const srOff = pacBuilder.buildLocalPacFromStatus({
    ...baseStatus,
    tunBypassDirect: true,
    smartRouter: { listening: false, listenPort: 18100 },
  })
  assert.equal(
    evaluatePac(srOff.pacScript, 'https://dl.115cdn.net/file.mkv', 'dl.115cdn.net'),
    'DIRECT',
  )
  const tunOff = pacBuilder.buildLocalPacFromStatus({
    ...baseStatus,
    tunBypassDirect: false,
    smartRouter: { listening: true, listenPort: 18100 },
  })
  assert.equal(
    evaluatePac(tunOff.pacScript, 'https://dl.115cdn.net/file.mkv', 'dl.115cdn.net'),
    'DIRECT',
  )
})

function runScript(path, context) {
  const source = fs.readFileSync(new URL('../packages/' + path, import.meta.url), 'utf8')
  return vm.runInContext(source, context, { filename: path })
}

const response = (data) => ({ ok: true, json: async () => data })
const line = (id, localPort) => ({ id, localPort, name: id, enabled: true })
const snapshot = (lineId, localPort) => ({ lineId, localPort, gateState: 'active', listening: true })

test('Firefox verifies container identity before using any stored port and invalidates stale replies', async () => {
  let proxyFor, onChange, reload, completeStartup
  let now = Date.now()
  const saved = {
    studioToken: 'mock',
    containerMap: { work: { lineId: 'A', localPort: 18101 } },
  }
  const browser = {
    storage: {
      local: { get: async () => saved },
      onChanged: { addListener: (fn) => { onChange = fn } },
    },
    proxy: { onRequest: { addListener: (fn) => { proxyFor = fn } } },
    runtime: { onMessage: { addListener: (fn) => { reload = () => fn({ type: 'FETCH_STUDIO_LINES' }) } } },
  }
  const context = vm.createContext({
    browser, URL, AbortSignal, setInterval() {}, Date: { now: () => now },
    fetch: () => new Promise((resolve) => { completeStartup = resolve }),
  })
  runScript('firefox-extension/background.js', context)
  const routing = (cookieStoreId = 'work') => proxyFor({ cookieStoreId, url: 'https://example.org' })
  await new Promise(setImmediate)
  assert.equal((await routing()).port, 9)
  assert.equal((await routing('unbound')).type, 'direct')

  const moved = {
    lines: [line('B', 18101), line('A', 18102)],
    snapshots: [snapshot('B', 18101), snapshot('A', 18102)],
  }
  context.fetch = async () => response(moved)
  assert.equal((await reload()).containerMap.work.localPort, 18102)
  assert.equal((await routing()).port, 18102)
  completeStartup(response({ lines: [line('A', 18101)], snapshots: [snapshot('A', 18101)] }))
  await new Promise(setImmediate)
  assert.equal((await routing()).port, 18102)

  now += 120_000
  assert.equal((await routing()).port, 9)
  await reload()
  assert.equal((await routing()).port, 18102)

  for (const failed of [
    async () => ({ ok: false, status: 401 }),
    async () => { throw new Error('offline') },
    async () => {
      now += 120_000
      return response(moved)
    },
    async () => response({ lines: [line('B', 18101)], snapshots: [snapshot('B', 18101)] }),
    async () => response({ ...moved, snapshots: [snapshot('A', 18101)] }),
    async () => response({ ...moved, snapshots: [{ ...snapshot('A', 18102), gateState: 'pausedManual' }] }),
  ]) {
    context.fetch = failed
    await reload()
    assert.equal((await routing()).port, 9)
    context.fetch = async () => response(moved)
    await reload()
    assert.equal((await routing()).port, 18102)
  }
  onChange({ studioToken: { newValue: '' } }, 'local')
  assert.equal((await routing()).port, 9)
  browser.storage.local.get = async () => { throw new Error('storage unavailable') }
  await reload()
  assert.equal((await routing()).port, 9)
})

const mail = { id: 'mail', lineId: 'A', domain: 'mail.google.com', enabled: true }
const drive = { id: 'drive', lineId: 'B', domain: 'drive.google.com', enabled: true }
const live = {
  lineId: 'A', lineName: 'A', targetHost: mail.domain, inboundProtocol: 'https-connect',
  bytesDown: 400, startedAt: new Date().toISOString(),
}
const unverified = [
  { ...live, lineId: 'B' },
  { ...live, targetHost: 'sub.' + mail.domain },
  { ...live, error: 'cancelled' },
  { ...live, inboundProtocol: 'guard-blocked' },
  { ...live, bytesDown: 0 },
  { ...live, startedAt: new Date(Date.now() - 301_000).toISOString() },
]

test('Chrome discards a delayed PAC reply after a newer sync, user pause or re-pairing', async () => {
  const stored = { studioToken: 'mock', pacEnabled: true }
  const applied = []
  const context = vm.createContext({})
  runScript('browser-extension/pac-builder.js', context)
  runScript('browser-extension/background.js', context)
  context.chrome = {
    storage: { local: { get: async () => ({ ...stored }), set: async patch => Object.assign(stored, patch) } },
    tabs: { query: async () => [] },
    runtime: {},
    proxy: { settings: {
      get: (_, done) => done({ levelOfControl: 'controlled_by_this_extension' }),
      set: ({ value }, done) => { applied.push(value.pacScript.data); done() },
    } },
  }
  const status = port => ({ lines: [line('A', port)], snapshots: [snapshot('A', port)], pacRules: [mail] })
  const delayed = async (interrupt) => {
    let complete
    const started = new Promise(resolve => {
      context.fetch = () => new Promise(finish => { complete = finish; resolve() })
    })
    const pending = context.syncWithStudio()
    await started
    await interrupt()
    complete(response(status(18101)))
    await pending
  }
  await delayed(async () => {
    context.fetch = async () => response(status(18102))
    await context.syncWithStudio()
  })
  assert.equal(stored.lastStatus.lines[0].localPort, 18102)
  await delayed(() => { stored.pacEnabled = false })
  stored.pacEnabled = true
  await delayed(() => { stored.studioToken = 'different' })
  assert.equal(applied.length, 1)
  assert.match(applied[0], /127\.0\.0\.1:18102/)
  assert.equal(stored.lastStatus.lines[0].localPort, 18102)
})

test('Chrome badge counts recent successful traffic only for the exact hostname and active line', async () => {
  let observation = { matchedRule: mail, connections: unverified }
  const context = vm.createContext({ fetch: async () => response(observation) })
  runScript('browser-extension/pac-builder.js', context)
  runScript('browser-extension/background.js', context)
  const hits = (lineId) => context.fetchRecentGatewayHits(mail.domain, lineId, 18199, 'mock')
  assert.equal(await hits('A'), 0)
  observation = {
    tempOverride: { pattern: mail.domain, lineId: 'B' },
    connections: [live, { ...live, lineId: 'B' }],
  }
  assert.equal(await hits('B'), 1)
  const status = {
    lines: [line('A', 18101)], snapshots: [snapshot('A', 18101)], pacRules: [mail],
    probes: { A: { ok: true, probedAt: new Date().toISOString() } },
  }
  const badge = (observed) => context.computeTabBadge(mail.domain, status, true, { ownedByUs: true }, observed)
  assert.equal(badge('B').color, '#2563eb')
  assert.equal(badge('A').color, '#059669')
})

test('Chrome requests compact route totals and checks the returned host, line and rule', async () => {
  const summary = { domain: mail.domain, matchedRule: mail, routeHitCount: 19 }
  let query
  const context = vm.createContext({ fetch: async (url) => {
    query = new URL(url).searchParams
    return response(summary)
  } })
  runScript('browser-extension/pac-builder.js', context)
  runScript('browser-extension/background.js', context)
  assert.equal(await context.fetchRecentGatewayHits(mail.domain, 'A', 18199, 'mock'), 19)
  assert.equal(query.get('routeHits'), '1')
  for (const override of [
    { domain: drive.domain }, { matchedRule: drive }, { bypassedBy: mail.domain },
    { tempOverride: { lineId: 'A', expiresAt: new Date(0).toISOString() } },
    { routeHitCount: '1' },
  ]) {
    assert.equal(pacBuilder.recentRouteHitCount({ ...summary, ...override }, mail.domain, 'A'), 0)
  }
})

test('Chrome popup unbinds just the observed rule, keeping other lines and temporary routes separate', async () => {
  const elements = new Map()
  function element(id) {
    if (!elements.has(id)) elements.set(id, {
      dataset: {}, classList: { add() {}, remove() {}, toggle() {} }, appendChild() {},
      addEventListener(key, fn) { this[key] = fn },
    })
    return elements.get(id)
  }
  const chrome = {
    storage: { local: { get: async () => ({ studioToken: 'mock', sniffEnabled: false }), set: async () => {} } },
    tabs: { query: async () => [{ id: 1, url: 'https://' + mail.domain }] },
    runtime: { sendMessage() {} },
  }
  const status = {
    lines: [line('A', 18101), line('B', 18102)],
    snapshots: [snapshot('A', 18101), snapshot('B', 18102)],
    pacRules: [mail, drive],
  }
  let observation = { matchedRule: mail, connections: unverified }
  const deletions = []
  const context = vm.createContext({
    URL, URLSearchParams, chrome, document: { getElementById: element, createElement: () => ({}) },
    fetch: async (url, options) => {
      const request = new URL(url)
      if (options.method === 'DELETE') deletions.push(request)
      if (request.pathname.endsWith('/observe')) {
        assert.equal(request.searchParams.get('routeHits'), '1')
        return response(observation)
      }
      return response(status)
    },
  })
  runScript('browser-extension/pac-builder.js', context)
  await runScript('browser-extension/popup.js', context)
  assert.equal(element('unbind-btn').disabled, false)
  assert.doesNotMatch(element('cur-observe').textContent, /通过/)
  observation = { matchedRule: mail, domain: mail.domain, routeHitCount: 21, ruleAttribution: { lineName: 'A' } }
  await context.refreshAll()
  assert.match(element('cur-observe').textContent, /21 条连接通过 A/)
  await element('unbind-btn').click()
  assert.equal(deletions.length, 1)
  assert.equal(deletions[0].pathname, '/api/v1/pac-rules')
  assert.deepEqual(Object.fromEntries(deletions[0].searchParams), {
    ruleId: 'mail', lineId: 'A', domain: mail.domain,
  })
  observation = { tempOverride: { pattern: mail.domain, lineId: 'A' }, connections: [live] }
  await context.refreshAll()
  assert.match(element('cur-observe').textContent, /通过 A/)
  assert.equal(element('unbind-btn').disabled, true)
  await element('unbind-btn').click()
  assert.equal(deletions.length, 1)
  await element('temp-clear-btn').click()
  assert.equal(deletions[1].pathname, '/api/v1/temp-route')

  observation = { matchedRule: mail, connections: [] }
  await context.refreshAll()
  const request = context.fetch
  context.fetch = async (url, options) => {
    if (options.method !== 'DELETE') return request(url, options)
    deletions.push(new URL(url))
    observation = { connections: [] }
    return { ok: false, status: 409, json: async () => ({ error: 'rule changed' }) }
  }
  await element('unbind-btn').click()
  assert.equal(deletions.length, 3)
  assert.equal(element('unbind-btn').disabled, true)
  assert.match(element('msg').textContent, /规则已变更/)
})

test('pac-builder enforces unified Tier 2 specificity and canonical CIDR host-bit masking', () => {
  const { pacScript } = pacBuilder.buildLocalPacFromStatus({
    lines: [
      { id: 'A', localPort: 18101, enabled: true },
      { id: 'B', localPort: 18102, enabled: true },
    ],
    snapshots: [
      { lineId: 'A', gateState: 'active', listening: true },
      { lineId: 'B', gateState: 'active', listening: true },
    ],
    smartRouter: { listening: true, listenPort: 18100 },
    directDomains: ['example.com'],
    pacRules: [
      { domain: 'sub.example.com', lineId: 'A', enabled: true },
      { domain: '203.0.113.100/24', lineId: 'A', enabled: true },
      { domain: '203.0.113.0/24', lineId: 'B', enabled: true },
    ],
  })
  assert.equal(evaluatePac(pacScript, 'https://sub.example.com/', 'sub.example.com'), 'PROXY 127.0.0.1:18101')
  assert.equal(evaluatePac(pacScript, 'https://example.com/', 'example.com'), 'PROXY 127.0.0.1:18100; DIRECT')
  assert.equal(evaluatePac(pacScript, 'https://203.0.113.42/', '203.0.113.42'), 'PROXY 127.0.0.1:18101')
})

test('Chrome completePairedSetup reports sync_failed honestly when /api/v1/status fails', async () => {
  const stored = { studioToken: 'mock', pacEnabled: true }
  const context = vm.createContext({
    fetch: async () => ({ ok: false, status: 503 }),
  })
  runScript('browser-extension/pac-builder.js', context)
  runScript('browser-extension/background.js', context)
  context.chrome = {
    storage: { local: { get: async () => ({ ...stored }), set: async (patch) => Object.assign(stored, patch) } },
    tabs: { query: async () => [] },
    runtime: {},
    proxy: { settings: { get: (_, done) => done({ levelOfControl: 'controlled_by_this_extension' }), set: (_, done) => done() } },
  }
  const result = await context.completePairedSetup('mock', 18199)
  assert.equal(result.ok, false)
  assert.equal(result.stage, 'sync_failed')
})

test('Chrome popup matches console.aws.amazon.com to site-aws instead of amazon retail', async () => {
  const els = new Map()
  const element = (id) => {
    if (!els.has(id)) {
      els.set(id, {
        id, textContent: '', value: '', checked: false, disabled: false, hidden: false, style: {},
        classList: { toggle() {}, add() {}, remove() {} },
        addEventListener(type, fn) { this[type] = fn },
        click() { return this.click?.() },
        replaceChildren(...nodes) { this.children = nodes },
        appendChild(node) { this.children = [...(this.children || []), node] },
      })
    }
    return els.get(id)
  }
  const context = vm.createContext({
    URL, URLSearchParams,
    document: { getElementById: element, createElement: () => ({ className: '', textContent: '', style: {}, addEventListener() {}, appendChild() {}, replaceChildren() {} }) },
    chrome: {
      runtime: { sendMessage: async () => ({ ok: true }) },
      storage: { local: { get: async () => ({ studioToken: 'tok', studioPort: 18199, pacEnabled: true }), set: async () => {} } },
      tabs: { query: async () => [{ id: 1, url: 'https://console.aws.amazon.com/ec2' }] },
    },
    fetch: async (url) => {
      if (String(url).includes('/observe')) return response({ connections: [] })
      return response({
        lines: [line('A', 18101)],
        snapshots: [snapshot('A', 18101)],
        pacRules: [],
        sitePresets: [
          { id: 'site-amazon', nameZh: 'Amazon', nameEn: 'Amazon', domains: ['amazon.com'] },
          { id: 'site-aws', nameZh: 'AWS 控制台', nameEn: 'AWS Console', domains: ['aws.amazon.com', 'amazonaws.com'] },
        ],
      })
    },
  })
  runScript('browser-extension/pac-builder.js', context)
  runScript('browser-extension/preset-bundles.js', context)
  await runScript('browser-extension/popup.js', context)
  const mockStatus = {
    lines: [line('A', 18101)],
    snapshots: [snapshot('A', 18101)],
    pacRules: [],
    customSiteBundles: [],
  }
  const matched = context.findBundleForDomain('console.aws.amazon.com', mockStatus)
  assert.equal(matched?.presetId, 'site-aws')
})
