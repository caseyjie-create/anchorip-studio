import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript'

const require = createRequire(import.meta.url)
function load(file, overrides = {}) {
  const source = readFileSync(new URL('../src/' + file, import.meta.url), 'utf8')
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  })
  const exports = {}
  new Function('exports', 'require', outputText)(exports, id => overrides[id] ?? require(id))
  return exports
}

const { inferGeoPlace, resolveRouteGeo, routeStatus, isRecentProbe, matchingUpstream } = load('data/geo-places.ts')
const { GlobalRouteMap } = load('components/GlobalRouteMap.tsx', {
  '../assets/world-land': load('assets/world-land.ts'),
})
const line = { name: 'Los Angeles 01', regionTag: 'US', chainMode: 'upstreamChain' }
const hop = { city: 'Tokyo', countryCode: 'JP', reachable: true }
const route = (city, countryCode) => ({
  ...resolveRouteGeo(line, { city, countryCode, ok: true }, hop),
  id: 'demo', selected: true, port: 18555, status: 'ok',
})
const draw = (routes, props) => renderToStaticMarkup(createElement(GlobalRouteMap, { routes, ...props }))

test('whole city tokens and observed countries win over aliases and stale line names', () => {
  for (const [city, cc, expected] of [
    ['Manila', 'PH', 'Manila'], ['Kuala Lumpur', 'MY', 'Kuala Lumpur'],
    ['Dallas', 'US', 'Dallas'], ['Atlanta', 'US', 'Atlanta'], ['Zürich', 'CH', 'Zurich'],
    ['Toronto', 'CA', 'Toronto'], ['Hanoi', 'VN', 'Hanoi'], ['LA', 'US', 'Los Angeles'],
    ['London', 'UK', 'London'], ['London', 'CA', 'Canada'], ['Los Angeles', 'PH', 'Philippines'],
    [null, 'JP', 'Japan'], ['Reykjavik', 'IS', undefined],
  ]) {
    assert.equal(route(city, cc).to?.nameEn, expected, String(city))
  }
  assert.equal(inferGeoPlace(null, null, 'business-class'), undefined)
  assert.equal(inferGeoPlace(null, null, 'LA-01').nameEn, 'Los Angeles')
})

test('unknown or invalidated locations never inherit a fabricated hop or exit', () => {
  assert.equal(resolveRouteGeo(line, { ok: false }).to, undefined)
  assert.equal(resolveRouteGeo(line, { ok: true, exitIp: '192.0.2.2', lockTriggered: true }).to, undefined)
  assert.equal(resolveRouteGeo(line, { ok: true, countryCode: 'CA' }).from, undefined)
  const historical = resolveRouteGeo(line, { ok: false, city: 'Manila', countryCode: 'PH' }, hop)
  assert.equal(historical.to.nameEn, 'Manila')
  assert.doesNotMatch(draw([route('Reykjavik', 'IS')]), /animateMotion|Los Angeles|18555/)
  assert.doesNotMatch(draw([route('Tokyo', 'JP')]), /animateMotion|本机/)
})

test('only a reachable hop on the actual path can appear on the map', () => {
  const primary = { ...hop, activeSlot: 'primary' }
  assert.equal(matchingUpstream(primary, { activeUpstream: 'backup:http://localhost' }), undefined)
  assert.equal(matchingUpstream(primary, { activeUpstream: 'primary:http://localhost' }), primary)
  const jumpLine = { ...line, chainMode: 'jumpChain' }
  for (const host of ['localhost.', '127.8.0.5', '[::1]', '[::ffff:127.0.0.1]', 'service.localhost']) {
    assert.equal(resolveRouteGeo({ ...jumpLine, jump: { host } }, null, hop).from, undefined)
  }
  for (const viaLocalProxy of [false, true]) {
    const geo = resolveRouteGeo({ ...jumpLine, sshJump: { viaLocalProxy } }, null, hop)
    assert.equal(geo.from?.nameEn, viaLocalProxy ? 'Tokyo' : undefined)
  }
  assert.equal(resolveRouteGeo(line, null, { ...hop, reachable: false }).from, undefined)
  assert.equal(resolveRouteGeo({ ...line, chainMode: 'direct' }, null, hop).from.nameEn, 'Local')
})

test('stale, paused, unverified or missing listeners never animate as a verified route', () => {
  const live = { ...line, enabled: true }
  const snap = { gateState: 'active', listening: true }
  const probe = { ok: true, probedAt: new Date().toISOString(), grade: 'A' }
  const then = Date.parse(probe.probedAt)
  assert.equal(isRecentProbe(probe, then + 299_999), true)
  assert.equal(isRecentProbe(probe, then + 300_000), false)
  assert.equal(isRecentProbe(probe, then - 1), false)
  assert.equal(isRecentProbe({ ...probe, sentinelCheckedAt: new Date(then + 500).toISOString() }, then + 300_000), true)
  assert.equal(routeStatus(live, snap, probe), 'ok')
  for (const [cfg, listener, report, expected] of [
    [{}, undefined, {}, 'idle'], [{}, { listening: false }, {}, 'idle'],
    [{ enabled: false }, snap, {}, 'idle'], [{}, { gateState: 'stopped' }, {}, 'idle'],
    [{ manualPaused: true }, undefined, {}, 'blocked'], [{ quotaPaused: true }, snap, {}, 'blocked'],
    [{}, { gateState: 'pausedByLock' }, {}, 'blocked'], [{}, snap, { lockTriggered: true }, 'blocked'],
    [{}, snap, { rotationDetected: true }, 'bad'], [{}, { gateState: 'verifying' }, {}, 'warn'],
    [{}, snap, { grade: '-' }, 'warn'], [{}, snap, { probedAt: 'invalid' }, 'warn'],
    [{}, snap, { ok: false, error: null }, 'warn'],
  ]) {
    const status = routeStatus({ ...live, ...cfg }, listener && { ...snap, ...listener }, { ...probe, ...report })
    assert.equal(status, expected)
    assert.doesNotMatch(draw([{ ...route('Manila', 'PH'), status }]), /<animate/)
  }
})

test('dense East Asian routes keep the active labels and beacons distinct', () => {
  for (const [cc, other, origin] of [['TW', 'SG'], ['JP', 'HK'], ['HK', 'TW'], ['PH', 'JP'], ['TW', 'JP', 'HK']]) {
    const from = origin ? inferGeoPlace(null, origin) : resolveRouteGeo({ ...line, chainMode: 'direct' }).from
    const html = draw([{ ...route(null, cc), from }, { ...route(null, other), from, id: 'other', selected: false }], { isEn: true })
    const labels = [...html.matchAll(/<g transform="translate\(([\d.]+) ([\d.]+)\)"><rect x="-[\d.]+" y="-15" width="([\d.]+)"/g)]
    const points = [...html.matchAll(/<g transform="translate\(([\d.]+) ([\d.]+)\)"><circle/g)]
    assert.ok(labels.length >= (origin ? 1 : 2) && points.length >= 2)
    for (const [i, [, x, y, width]] of labels.entries()) {
      for (const [, px, py] of points) assert.ok(Math.abs(x - px) > width / 2 + 5 || Math.abs(y - py) > 20, cc)
      for (const [, lx, ly, lw] of labels.slice(i + 1)) {
        assert.ok(Math.abs(x - lx) >= (+width + +lw) / 2 || Math.abs(y - ly) >= 30, cc)
      }
    }
  }
})

test('selected route labels stay on the map without truncating city names or disclosing masked ports', () => {
  for (const [city, cc] of [['New York', 'US'], ['Los Angeles', 'US'], ['London', 'GB'], ['Sao Paulo', 'BR'], ['Sydney', 'AU']]) {
    const item = route(city, cc)
    const html = draw([item], { isEn: true })
    assert.match(html, /preserveAspectRatio="xMidYMid meet"/)
    assert.ok(html.includes('>' + city + ' :18555</text>'))
    assert.match(html, /animateMotion/)
    const boxes = [...html.matchAll(/<g transform="translate\(([\d.]+) ([\d.]+)\)"><rect x="-[\d.]+" y="-15" width="([\d.]+)"/g)]
    assert.equal(boxes.length, 2)
    for (const [, x, y, width] of boxes) {
      assert.ok(+x >= width / 2 && +x + width / 2 <= 880 && +y >= 15 && +y <= 295, city)
    }
    assert.doesNotMatch(draw([{ ...item, status: 'bad' }], { masked: true }), /18555|animateMotion/)
  }
})
