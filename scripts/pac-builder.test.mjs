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

function evaluatePac(pacScript, url, host) {
  const ipToInt = (ip) =>
    ip.split('.').reduce((acc, octet) => ((acc << 8) | Number(octet)) >>> 0, 0)
  const sandbox = {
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
  assert.equal(evaluatePac(pacScript, 'https://cdn.example.com/a.js', 'cdn.example.com'), 'PROXY 127.0.0.1:18102')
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
