import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import {
  createAmoJwt,
  extractOperationId,
  publishChromeWebStore,
  publishEdgeAddons,
  publishFirefoxAmo,
  redactSecrets,
  runStorePublishCli,
} from './publish-browser-stores.mjs'

const noopSleep = async () => {}

function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}

test('createAmoJwt builds a valid HS256 JWT with short expiry', () => {
  const secret = 'super-secret-amo-key-0123456789abcdef'
  const token = createAmoJwt({
    issuer: 'user:12345:678',
    secret,
    nowSec: 1700000000,
    jti: 'test-jti-1',
  })
  const parts = token.split('.')
  assert.equal(parts.length, 3)

  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'))
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
  assert.deepEqual(header, { alg: 'HS256', typ: 'JWT' })
  assert.deepEqual(payload, {
    iss: 'user:12345:678',
    jti: 'test-jti-1',
    iat: 1700000000,
    exp: 1700000180,
  })
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`${parts[0]}.${parts[1]}`)
    .digest('base64url')
  assert.equal(parts[2], expectedSig)
})

test('redactSecrets scrubs all secret tokens from errors and logs', () => {
  const msg = 'failed for tok-alpha-1234 and tok-beta-5678\nrepeat tok-alpha-1234'
  assert.equal(
    redactSecrets(msg, ['tok-alpha-1234', 'tok-beta-5678', '']),
    'failed for ***REDACTED*** and ***REDACTED***\nrepeat ***REDACTED***',
  )
})

test('extractOperationId parses both full Location URL and bare ID', () => {
  assert.equal(
    extractOperationId(
      'https://api.addons.microsoftedge.microsoft.com/v1/products/pid/submissions/draft/package/operations/op-123/',
    ),
    'op-123',
  )
  assert.equal(extractOperationId('op-456'), 'op-456')
  assert.throws(() => extractOperationId(''), /missing Location/)
})

test('publishChromeWebStore runs OAuth exchange, async upload polling, and publish', async () => {
  const calls = []
  let statusChecks = 0
  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method, headers: init.headers })
    if (url === 'https://oauth2.googleapis.com/token') {
      return jsonResponse({ access_token: 'short-lived-access-token' })
    }
    if (url.endsWith(':upload')) {
      assert.equal(init.headers.Authorization, 'Bearer short-lived-access-token')
      assert.equal(init.headers['Content-Type'], 'application/zip')
      return jsonResponse({ uploadState: 'IN_PROGRESS' })
    }
    if (url.endsWith(':fetchStatus')) {
      statusChecks += 1
      return jsonResponse({
        lastAsyncUploadState: statusChecks === 1 ? 'IN_PROGRESS' : 'SUCCEEDED',
      })
    }
    if (url.endsWith(':publish')) {
      assert.equal(init.body, '{}')
      return jsonResponse({ state: 'PENDING_REVIEW' })
    }
    throw new Error(`Unexpected URL: ${url}`)
  }

  const res = await publishChromeWebStore({
    zipBuffer: Buffer.from('PK\x03\x04fake-zip'),
    clientId: 'cid-1234',
    clientSecret: 'csec-5678',
    refreshToken: 'rtok-9999',
    publisherId: 'pub-001',
    extensionId: 'kdpogkpgcchbcicaajdnbofbdhndmjph',
    fetchImpl: mockFetch,
    sleepImpl: noopSleep,
  })
  assert.deepEqual(res, { store: 'chrome', status: 'submitted', state: 'PENDING_REVIEW' })
  assert.equal(statusChecks, 2)
  assert.equal(calls.length, 5)
})

test('publishEdgeAddons executes v1.1 ApiKey upload, polling, and submission', async () => {
  let pkgPolls = 0
  let subPolls = 0
  const mockFetch = async (url, init = {}) => {
    assert.equal(init.headers.Authorization, 'ApiKey edge-key-1234')
    assert.equal(init.headers['X-ClientID'], 'edge-client-5678')
    if (url.endsWith('/submissions/draft/package')) {
      return new Response('', {
        status: 202,
        headers: {
          Location:
            'https://api.addons.microsoftedge.microsoft.com/v1/products/prod-1/submissions/draft/package/operations/pkg-op-1',
        },
      })
    }
    if (url.endsWith('/submissions/draft/package/operations/pkg-op-1')) {
      pkgPolls += 1
      return jsonResponse({ status: pkgPolls === 1 ? 'InProgress' : 'Succeeded' })
    }
    if (url.endsWith('/submissions')) {
      const parsed = JSON.parse(init.body)
      assert.equal(parsed.notes, 'v1.3.4 maintenance fix')
      return new Response('', {
        status: 202,
        headers: { Location: 'sub-op-2' },
      })
    }
    if (url.endsWith('/submissions/operations/sub-op-2')) {
      subPolls += 1
      return jsonResponse({ status: 'Succeeded' })
    }
    throw new Error(`Unexpected URL: ${url}`)
  }

  const res = await publishEdgeAddons({
    zipBuffer: Buffer.from('PK\x03\x04fake-edge-zip'),
    clientId: 'edge-client-5678',
    apiKey: 'edge-key-1234',
    productId: 'prod-1',
    notes: 'v1.3.4 maintenance fix',
    fetchImpl: mockFetch,
    sleepImpl: noopSleep,
  })
  assert.deepEqual(res, { store: 'edge', status: 'submitted', operationId: 'sub-op-2' })
  assert.equal(pkgPolls, 2)
  assert.equal(subPolls, 1)
})

test('publishFirefoxAmo uploads listed multipart package, validates, and creates version', async () => {
  let polls = 0
  const mockFetch = async (url, init = {}) => {
    assert.match(init.headers.Authorization, /^JWT [^.]+\.[^.]+\.[^.]+$/)
    if (url === 'https://addons.mozilla.org/api/v5/addons/upload/') {
      assert.equal(init.method, 'POST')
      assert.ok(init.body instanceof FormData)
      assert.equal(init.body.get('channel'), 'listed')
      return jsonResponse({ uuid: 'amo-uuid-1', processed: false, valid: false }, 201)
    }
    if (url === 'https://addons.mozilla.org/api/v5/addons/upload/amo-uuid-1/') {
      polls += 1
      return jsonResponse({
        uuid: 'amo-uuid-1',
        processed: polls >= 2,
        valid: polls >= 2,
        validation: { messages: [] },
      })
    }
    if (
      url ===
      'https://addons.mozilla.org/api/v5/addons/addon/container-router%40anchor-ip.cc/versions/'
    ) {
      const payload = JSON.parse(init.body)
      assert.deepEqual(payload, {
        upload: 'amo-uuid-1',
        release_notes: { 'en-US': 'Fix container lock', 'zh-CN': '修复容器锁校验' },
      })
      return jsonResponse({ id: 99, version: '1.3.4' }, 201)
    }
    throw new Error(`Unexpected URL: ${url}`)
  }

  const res = await publishFirefoxAmo({
    zipBuffer: Buffer.from('PK\x03\x04fake-ff-zip'),
    zipFileName: 'AnchorIP-Firefox-Extension_v1.3.4.zip',
    jwtIssuer: 'user:123:456',
    jwtSecret: 'amo-secret-xyz-1234',
    notesEn: 'Fix container lock',
    notesZh: '修复容器锁校验',
    fetchImpl: mockFetch,
    sleepImpl: noopSleep,
  })
  assert.deepEqual(res, {
    store: 'firefox',
    status: 'submitted',
    version: '1.3.4',
    uploadUuid: 'amo-uuid-1',
  })
  assert.equal(polls, 2)
})

test('runStorePublishCli skips missing secrets, supports dry-run, and redacts soft-fail errors', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'anchor-pub-test-'))
  const chromeZip = path.join(tmp, 'chrome.zip')
  const firefoxZip = path.join(tmp, 'firefox.zip')
  fs.writeFileSync(chromeZip, Buffer.from('PK\x03\x04chrome'))
  fs.writeFileSync(firefoxZip, Buffer.from('PK\x03\x04firefox'))

  try {
    // 1. All missing + soft-fail => exit 0, all skipped
    const logs1 = []
    const r1 = await runStorePublishCli({
      argv: ['--chrome-zip', chromeZip, '--firefox-zip', firefoxZip, '--soft-fail'],
      env: {},
      log: (m) => logs1.push(m),
    })
    assert.equal(r1.exitCode, 0)
    assert.deepEqual(
      r1.results.map((x) => x.status),
      ['skipped', 'skipped', 'skipped'],
    )

    // 2. require-any with zero secrets => exit 1
    const r2 = await runStorePublishCli({
      argv: ['--chrome-zip', chromeZip, '--firefox-zip', firefoxZip, '--require-any'],
      env: {},
      log: () => {},
    })
    assert.equal(r2.exitCode, 1)

    // 3. dry-run with firefox secret present => no fetch called
    let fetchCalled = false
    const r3 = await runStorePublishCli({
      argv: ['--firefox-zip', firefoxZip, '--stores', 'firefox', '--dry-run'],
      env: { AMO_JWT_ISSUER: 'user:1:2', AMO_JWT_SECRET: 'secret-value-9999' },
      fetchImpl: async () => {
        fetchCalled = true
        throw new Error('must not call fetch in dry-run')
      },
      log: () => {},
    })
    assert.equal(fetchCalled, false)
    assert.equal(r3.exitCode, 0)
    assert.equal(r3.results[0].status, 'dry_run_ready')

    // 4. soft-fail on HTTP 400 error => exit 0 and secret redacted
    const logs4 = []
    const r4 = await runStorePublishCli({
      argv: ['--chrome-zip', chromeZip, '--stores', 'edge', '--soft-fail'],
      env: {
        EDGE_CLIENT_ID: 'edge-cid-secret',
        EDGE_API_KEY: 'edge-key-super-secret',
        EDGE_PRODUCT_ID: 'prod-abc',
      },
      fetchImpl: async () =>
        new Response('bad key edge-key-super-secret', { status: 401 }),
      log: (m) => logs4.push(m),
    })
    assert.equal(r4.exitCode, 0)
    assert.equal(r4.results[0].status, 'failed_soft')
    assert.ok(!logs4.join('\n').includes('edge-key-super-secret'))
    assert.ok(logs4.join('\n').includes('***REDACTED***'))
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true })
  }
})
