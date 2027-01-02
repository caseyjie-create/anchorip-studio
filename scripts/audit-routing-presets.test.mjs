import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'
import {
  buildAdminSuggestionsUrl,
  buildAuditMarkdownReport,
  extractCompanionHostsFromHtmlAndCsp,
  extractSitePresetsFromTs,
  isDomainCoveredByPreset,
  isIgnoredCommonHost,
  readBoundedResponseText,
} from './audit-routing-presets.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

test('extractSitePresetsFromTs parses all built-in official site presets (90+)', () => {
  const src = fs.readFileSync(path.resolve(__dirname, '../src/data/routing-presets.ts'), 'utf8')
  const presets = extractSitePresetsFromTs(src)
  assert.ok(presets.length >= 90, `expected >= 90 official site presets, got ${presets.length}`)
  const claude = presets.find((p) => p.id === 'site-claude')
  assert.ok(claude)
  assert.ok(claude.domains.includes('claude.ai'))
  assert.ok(claude.domains.includes('160.79.104.0/23'))
})

test('extractCompanionHostsFromHtmlAndCsp captures 2-label CSP wildcards, protocol-relative URLs, and filters trackers', () => {
  const html = `
    <script src="https://cdn.claudeusercontent.com/app.js"></script>
    <script src="//cdn.example.com/vendor.js"></script>
    <link rel="preconnect" href='//js.stripecdn.com' />
    <script src="https://www.googletagmanager.com/gtag.js"></script>
  `
  const csp =
    "default-src 'self'; connect-src https://api.anthropic.com *.claude.ai *.stripe.com *.new-edge.claude.ai wss://realtime.openai.com:443"
  const hosts = extractCompanionHostsFromHtmlAndCsp(html, csp)
  assert.ok(hosts.includes('cdn.claudeusercontent.com'))
  assert.ok(hosts.includes('cdn.example.com'))
  assert.ok(hosts.includes('js.stripecdn.com'))
  assert.ok(hosts.includes('api.anthropic.com'))
  assert.ok(hosts.includes('claude.ai'))
  assert.ok(hosts.includes('stripe.com'))
  assert.ok(hosts.includes('new-edge.claude.ai'))
  assert.ok(hosts.includes('realtime.openai.com'))
  assert.equal(isIgnoredCommonHost('www.googletagmanager.com'), true)
  assert.equal(isIgnoredCommonHost('cdn.claudeusercontent.com'), false)
  assert.equal(isDomainCoveredByPreset('api.anthropic.com', ['anthropic.com']), true)
})

test('buildAdminSuggestionsUrl normalizes base origin or full endpoint cleanly and readBoundedResponseText caps bytes', async () => {
  assert.equal(
    buildAdminSuggestionsUrl('https://api.anchor-ip.cc', 5),
    'https://api.anchor-ip.cc/api/admin/rule-suggestions?status=pending&minVotes=5',
  )
  assert.equal(
    buildAdminSuggestionsUrl('https://api.anchor-ip.cc/api/v1/admin/rule-suggestions?limit=50', 3),
    'https://api.anchor-ip.cc/api/v1/admin/rule-suggestions?limit=50&status=pending&minVotes=3',
  )

  const oversized = new Response('a'.repeat(1024))
  const truncated = await readBoundedResponseText(oversized, 100)
  assert.equal(truncated.length, 100)
})

test('buildAuditMarkdownReport merges static findings, high-vote community suggestions, and Track 1 status line', () => {
  const presets = [{ id: 'site-claude', domains: ['claude.ai', 'anthropic.com'] }]
  const staticFindings = new Map([
    ['site-claude', ['claude.ai', 'assets.claude-new.ai', 'www.google-analytics.com']],
  ])
  const communitySuggestions = [
    { preset_id: 'site-claude', candidate_domain: 'claude-pay.com', report_count: 5, flagged_common: 0 },
    { preset_id: 'site-claude', candidate_domain: 'low-vote.com', report_count: 1, flagged_common: 0 },
  ]
  const md = buildAuditMarkdownReport({
    presets,
    staticFindings,
    communitySuggestions,
    minVotes: 3,
    communitySourceStatus: 'ok (2 pending items fetched)',
  })
  assert.ok(md.includes('- Community Track 1 Source: ok (2 pending items fetched)'))
  assert.ok(md.includes('claude-pay.com'))
  assert.ok(md.includes('assets.claude-new.ai'))
  assert.ok(!md.includes('low-vote.com'))
  assert.ok(!md.includes('google-analytics.com'))
})

test('browser extension preset-bundles.js and local_api.rs match all official site presets in routing-presets.ts', () => {
  const tsSrc = fs.readFileSync(path.resolve(__dirname, '../src/data/routing-presets.ts'), 'utf8')
  const bundlesSrc = fs.readFileSync(
    path.resolve(__dirname, '../packages/browser-extension/preset-bundles.js'),
    'utf8',
  )
  const localApiSrc = fs.readFileSync(
    path.resolve(__dirname, '../src-tauri/src/local_api.rs'),
    'utf8',
  )
  const tsPresets = extractSitePresetsFromTs(tsSrc)
  assert.ok(tsPresets.length >= 90, `expected >= 90 official site presets, got ${tsPresets.length}`)

  const bundleCtx = vm.createContext({})
  vm.runInContext(bundlesSrc, bundleCtx)
  const extBundles = bundleCtx.ANCHOR_DOMAIN_BUNDLES
  assert.ok(Array.isArray(extBundles), 'globalThis.ANCHOR_DOMAIN_BUNDLES must be an array')
  assert.equal(extBundles.length, tsPresets.length)
  const extMap = new Map(extBundles.map((p) => [p.presetId, Array.from(p.domains)]))
  for (const tsPreset of tsPresets) {
    assert.ok(extMap.has(tsPreset.id), `missing ${tsPreset.id} in preset-bundles.js`)
    assert.deepEqual(extMap.get(tsPreset.id), tsPreset.domains, `domain mismatch for ${tsPreset.id}`)
  }

  const rsMatch = localApiSrc.match(/const OFFICIAL_SITE_PRESET_IDS: &\[&str\] = &\[([\s\S]*?)\];/)
  assert.ok(rsMatch, 'OFFICIAL_SITE_PRESET_IDS must exist in local_api.rs')
  const rsIds = Array.from(rsMatch[1].matchAll(/"(site-[a-z0-9-]+)"/g), (m) => m[1])
  assert.deepEqual(
    rsIds,
    tsPresets.map((p) => p.id),
    'OFFICIAL_SITE_PRESET_IDS must stay in exact 3-way parity with routing-presets.ts',
  )
})

test('browser extension popup helpers and background deep sniffer handle ccSLDs, multi-tenant hosts, 25 concurrent events, and permission revocation', async () => {
  const popupSrc = fs.readFileSync(
    path.resolve(__dirname, '../packages/browser-extension/popup.js'),
    'utf8',
  )
  // Evaluate popup pure functions up to DOM event wiring
  const purePopupCode = popupSrc.slice(0, popupSrc.indexOf('function showMsg'))
  const popupCtx = vm.createContext({ URL, Set, Array, Number, String, Math })
  vm.runInContext(
    `${purePopupCode}\nglobalThis.__fns = { extractWebHostname, extractRootDomain, isBypassedHost };`,
    popupCtx,
  )
  const { extractWebHostname, extractRootDomain, isBypassedHost } = popupCtx.__fns

  assert.equal(extractWebHostname('chrome://extensions'), '')
  assert.equal(extractWebHostname('edge://settings'), '')
  assert.equal(extractWebHostname('chrome://newtab'), '')
  assert.equal(extractWebHostname('http://127.0.0.1:18199/verify?port=18101'), '')
  assert.equal(extractWebHostname('http://localhost:3000/'), '')
  assert.equal(extractWebHostname('http://[::1]:8080/'), '')
  assert.equal(extractWebHostname('https://seller.shopee.co.th/portal'), 'seller.shopee.co.th')

  assert.equal(extractRootDomain('seller.shopee.co.th'), 'shopee.co.th')
  assert.equal(extractRootDomain('seller.shopee.com.my'), 'shopee.com.my')
  assert.equal(extractRootDomain('generativelanguage.googleapis.com'), 'generativelanguage.googleapis.com')
  assert.equal(extractRootDomain('store.myshopify.com'), 'store.myshopify.com')
  assert.equal(extractRootDomain('demo.workers.dev'), 'demo.workers.dev')
  assert.equal(extractRootDomain('api.anthropic.com'), 'anthropic.com')

  assert.equal(isBypassedHost('dl.google.com', { bypassHeavyDomains: true }), true)
  assert.equal(isBypassedHost('video.cdn.example.com', { bypassDomains: ['cdn.example.com'] }), true)
  assert.equal(isBypassedHost('api.anthropic.com', { bypassHeavyDomains: true }), false)

  // Evaluate background.js in a mock MV3 environment
  const bgSrc = fs.readFileSync(
    path.resolve(__dirname, '../packages/browser-extension/background.js'),
    'utf8',
  )
  let permGranted = true
  const webRequestListeners = new Set()
  const permRemovedListeners = []
  const tabUpdatedListeners = []
  const msgListeners = []
  const sessionStore = {}

  const mockChrome = {
    runtime: {
      lastError: null,
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
      onMessage: { addListener: (fn) => msgListeners.push(fn) },
    },
    alarms: { create() {}, onAlarm: { addListener() {} } },
    permissions: {
      contains: async () => permGranted,
      onAdded: { addListener() {} },
      onRemoved: { addListener: (fn) => permRemovedListeners.push(fn) },
    },
    webRequest: {
      onBeforeRequest: {
        addListener: (fn) => webRequestListeners.add(fn),
        removeListener: (fn) => webRequestListeners.delete(fn),
        hasListener: (fn) => webRequestListeners.has(fn),
      },
    },
    storage: {
      local: {
        get: async () => ({}),
        set: async () => {},
      },
      session: {
        get: async (keys) => {
          await new Promise((r) => setTimeout(r, 2))
          if (keys === null) return { ...sessionStore }
          const out = {}
          for (const k of keys) {
            if (k in sessionStore) out[k] = sessionStore[k]
          }
          return out
        },
        set: async (obj) => {
          await new Promise((r) => setTimeout(r, 2))
          Object.assign(sessionStore, obj)
        },
        remove: async (keys) => {
          for (const k of keys) delete sessionStore[k]
        },
      },
    },
    tabs: {
      query: async () => [],
      onActivated: { addListener() {} },
      onUpdated: { addListener: (fn) => tabUpdatedListeners.push(fn) },
      onRemoved: { addListener() {} },
    },
    action: {
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
    },
  }

  const bgCtx = vm.createContext({
    chrome: mockChrome,
    URL,
    Map,
    Set,
    Array,
    Object,
    Number,
    String,
    Boolean,
    Date,
    Math,
    Promise,
    setTimeout,
    fetch: async () => ({ ok: false }),
  })
  vm.runInContext(bgSrc, bgCtx)
  await new Promise((r) => setTimeout(r, 15))
  assert.equal(webRequestListeners.size, 1)

  const [listener] = Array.from(webRequestListeners)
  // Fire main_frame + 25 concurrent subresource requests
  listener({ tabId: 7, type: 'main_frame', url: 'https://claude.ai/' })
  for (let i = 1; i <= 25; i += 1) {
    listener({ tabId: 7, type: 'xmlhttprequest', url: `https://sub${i}.claudeusercontent.com/v1` })
  }
  // SPA pushState via tabs.onUpdated must NOT wipe captured companion hosts while deep sniff active
  for (const fn of tabUpdatedListeners) {
    fn(7, { url: 'https://claude.ai/chat/123' }, { id: 7, url: 'https://claude.ai/chat/123' })
  }
  await new Promise((r) => setTimeout(r, 25))

  const sendMsg = (msg) =>
    new Promise((resolve) => {
      msgListeners[0](msg, {}, resolve)
    })

  const activeRes = await sendMsg({ type: 'GET_TAB_SNIFF_HOSTS', tabId: 7 })
  assert.equal(activeRes.deepActive, true)
  assert.equal(activeRes.hosts.length, 26) // claude.ai + 25 sub-hosts, zero lost!

  // Partial permission revocation -> GET_TAB_SNIFF_HOSTS must verify live permission & purge
  permGranted = false
  const revokedRes = await sendMsg({ type: 'GET_TAB_SNIFF_HOSTS', tabId: 7 })
  assert.equal(revokedRes.deepActive, false)
  assert.deepEqual(Array.from(revokedRes.hosts), [])
  assert.equal(webRequestListeners.size, 0)
  assert.equal(sessionStore.sniff_tab_7, undefined)

  // Re-grant, record, then explicitly DISABLE_DEEP_SNIFF
  permGranted = true
  const reEnabled = await sendMsg({ type: 'ENABLE_DEEP_SNIFF' })
  assert.equal(reEnabled.ok, true)
  assert.equal(webRequestListeners.size, 1)
  Array.from(webRequestListeners)[0]({ tabId: 9, type: 'main_frame', url: 'https://stripe.com/' })
  await new Promise((r) => setTimeout(r, 15))
  assert.ok(Array.isArray(sessionStore.sniff_tab_9))

  await sendMsg({ type: 'DISABLE_DEEP_SNIFF' })
  assert.equal(webRequestListeners.size, 0)
  assert.equal(sessionStore.sniff_tab_9, undefined)
})
