#!/usr/bin/env node
/**
 * Zero-dependency automated publisher for the 3 official browser extension stores:
 *   1. Google Chrome Web Store API v2 (OAuth2 refresh token)
 *   2. Microsoft Edge Add-ons Publish API v1.1 (ApiKey + X-ClientID)
 *   3. Mozilla Firefox Add-ons / AMO API v5 (HS256 JWT)
 *
 * Security invariants:
 * - No hardcoded secrets or private Partner Center GUIDs.
 * - All secret values are redacted from logs and thrown error messages.
 * - Supports --soft-fail so tag releases never break when a store key is missing/expired
 *   or a previous revision is still queued for review.
 */
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const DEFAULT_CWS_EXTENSION_ID = 'kdpogkpgcchbcicaajdnbofbdhndmjph'
export const DEFAULT_AMO_ADDON_ID = 'container-router@anchor-ip.cc'

const DEFAULT_NOTES = 'Automated maintenance update (no permission changes).'

export function redactSecrets(text, secrets = []) {
  let out = String(text ?? '')
  const sorted = [...new Set(secrets.filter((s) => typeof s === 'string' && s.length >= 4))].sort(
    (a, b) => b.length - a.length,
  )
  for (const s of sorted) {
    out = out.split(s).join('***REDACTED***')
  }
  return out
}

export function createAmoJwt({
  issuer,
  secret,
  nowSec = Math.floor(Date.now() / 1000),
  jti = crypto.randomUUID(),
}) {
  if (!issuer || !secret) {
    throw new Error('AMO JWT issuer and secret are required')
  }
  const encode = (obj) => Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url')
  const header = encode({ alg: 'HS256', typ: 'JWT' })
  const payload = encode({
    iss: issuer,
    jti,
    iat: nowSec,
    exp: nowSec + 180,
  })
  const signingInput = `${header}.${payload}`
  const signature = crypto
    .createHmac('sha256', secret)
    .update(signingInput)
    .digest('base64url')
  return `${signingInput}.${signature}`
}

export function extractOperationId(locationHeader) {
  const raw = String(locationHeader ?? '').trim()
  if (!raw) {
    throw new Error('Edge API response missing Location header with operation ID')
  }
  const cleaned = raw.split('?')[0].replace(/\/+$/, '')
  const parts = cleaned.split('/').filter(Boolean)
  const last = parts[parts.length - 1]
  if (!last) {
    throw new Error(`Unable to parse Edge operation ID from Location header: ${raw}`)
  }
  return last
}

async function readResponsePayload(res) {
  const text = await res.text()
  if (!text) return { text: '', json: null }
  try {
    return { text, json: JSON.parse(text) }
  } catch {
    return { text, json: null }
  }
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function formatHttpError(label, res, payload, secrets) {
  const detail = payload.json ? JSON.stringify(payload.json) : payload.text
  const snippet = detail.length > 600 ? `${detail.slice(0, 600)}...` : detail
  return new Error(redactSecrets(`${label} failed (HTTP ${res.status}): ${snippet}`, secrets))
}

export async function publishChromeWebStore({
  zipBuffer,
  clientId,
  clientSecret,
  refreshToken,
  publisherId,
  extensionId = DEFAULT_CWS_EXTENSION_ID,
  fetchImpl = fetch,
  sleepImpl = defaultSleep,
  maxPolls = 30,
  pollIntervalMs = 4000,
}) {
  const secrets = [clientId, clientSecret, refreshToken]
  if (!zipBuffer || zipBuffer.length === 0) {
    throw new Error('Chrome Web Store ZIP buffer is empty')
  }
  if (!clientId || !clientSecret || !refreshToken || !publisherId || !extensionId) {
    throw new Error('Missing required Chrome Web Store API v2 credentials')
  }

  // 1. Exchange refresh token for short-lived access token
  const tokenRes = await fetchImpl('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      refresh_token: refreshToken,
      grant_type: 'refresh_token',
    }).toString(),
  })
  const tokenPayload = await readResponsePayload(tokenRes)
  if (!tokenRes.ok || !tokenPayload.json?.access_token) {
    throw formatHttpError('Chrome OAuth token exchange', tokenRes, tokenPayload, secrets)
  }
  const accessToken = tokenPayload.json.access_token
  secrets.push(accessToken)

  const authHeader = { Authorization: `Bearer ${accessToken}` }
  const pubPath = `publishers/${encodeURIComponent(publisherId)}/items/${encodeURIComponent(extensionId)}`

  // 2. Upload package ZIP
  const uploadRes = await fetchImpl(
    `https://chromewebstore.googleapis.com/upload/v2/${pubPath}:upload`,
    {
      method: 'POST',
      headers: {
        ...authHeader,
        'Content-Type': 'application/zip',
      },
      body: zipBuffer,
    },
  )
  const uploadPayload = await readResponsePayload(uploadRes)
  if (!uploadRes.ok) {
    throw formatHttpError('Chrome Web Store upload', uploadRes, uploadPayload, secrets)
  }

  let uploadState = uploadPayload.json?.uploadState || 'SUCCEEDED'
  if (uploadState === 'FAILED') {
    throw new Error(
      redactSecrets(`Chrome Web Store upload failed: ${JSON.stringify(uploadPayload.json)}`, secrets),
    )
  }

  // 3. Poll async upload processing if still IN_PROGRESS
  if (uploadState !== 'SUCCEEDED') {
    let settled = false
    for (let i = 0; i < maxPolls; i += 1) {
      await sleepImpl(pollIntervalMs)
      const statusRes = await fetchImpl(
        `https://chromewebstore.googleapis.com/v2/${pubPath}:fetchStatus`,
        {
          method: 'GET',
          headers: authHeader,
        },
      )
      const statusPayload = await readResponsePayload(statusRes)
      if (!statusRes.ok) {
        throw formatHttpError('Chrome Web Store fetchStatus', statusRes, statusPayload, secrets)
      }
      uploadState = statusPayload.json?.lastAsyncUploadState || statusPayload.json?.uploadState || ''
      if (uploadState === 'SUCCEEDED') {
        settled = true
        break
      }
      if (uploadState === 'FAILED') {
        throw new Error(
          redactSecrets(
            `Chrome Web Store async upload failed: ${JSON.stringify(statusPayload.json)}`,
            secrets,
          ),
        )
      }
    }
    if (!settled) {
      throw new Error(
        `Chrome Web Store async upload timed out (last state: ${uploadState || 'unknown'})`,
      )
    }
  }

  // 4. Submit draft for review / publish
  const pubRes = await fetchImpl(`https://chromewebstore.googleapis.com/v2/${pubPath}:publish`, {
    method: 'POST',
    headers: {
      ...authHeader,
      'Content-Type': 'application/json',
    },
    body: '{}',
  })
  const pubPayload = await readResponsePayload(pubRes)
  if (!pubRes.ok) {
    throw formatHttpError('Chrome Web Store publish', pubRes, pubPayload, secrets)
  }

  return {
    store: 'chrome',
    status: 'submitted',
    state: pubPayload.json?.state || 'SUBMITTED',
  }
}

export async function publishEdgeAddons({
  zipBuffer,
  clientId,
  apiKey,
  productId,
  notes = '',
  fetchImpl = fetch,
  sleepImpl = defaultSleep,
  maxPolls = 40,
  pollIntervalMs = 5000,
}) {
  const secrets = [clientId, apiKey]
  if (!zipBuffer || zipBuffer.length === 0) {
    throw new Error('Edge Add-ons ZIP buffer is empty')
  }
  if (!clientId || !apiKey || !productId) {
    throw new Error('Missing required Microsoft Edge Add-ons v1.1 credentials')
  }

  const base = `https://api.addons.microsoftedge.microsoft.com/v1/products/${encodeURIComponent(productId)}`
  const baseHeaders = {
    Authorization: `ApiKey ${apiKey}`,
    'X-ClientID': clientId,
  }

  // 1. Upload draft package
  const pkgRes = await fetchImpl(`${base}/submissions/draft/package`, {
    method: 'POST',
    headers: {
      ...baseHeaders,
      'Content-Type': 'application/zip',
    },
    body: zipBuffer,
  })
  if (!pkgRes.ok && pkgRes.status !== 202) {
    const payload = await readResponsePayload(pkgRes)
    throw formatHttpError('Edge Add-ons package upload', pkgRes, payload, secrets)
  }
  const pkgOpId = extractOperationId(pkgRes.headers.get('location'))

  // 2. Poll package validation operation
  let pkgDone = false
  for (let i = 0; i < maxPolls; i += 1) {
    await sleepImpl(pollIntervalMs)
    const opRes = await fetchImpl(
      `${base}/submissions/draft/package/operations/${encodeURIComponent(pkgOpId)}`,
      { method: 'GET', headers: baseHeaders },
    )
    const opPayload = await readResponsePayload(opRes)
    if (!opRes.ok) {
      throw formatHttpError('Edge Add-ons package status', opRes, opPayload, secrets)
    }
    const status = opPayload.json?.status
    if (status === 'Succeeded') {
      pkgDone = true
      break
    }
    if (status === 'Failed') {
      throw new Error(
        redactSecrets(
          `Edge Add-ons package validation failed: ${JSON.stringify(opPayload.json)}`,
          secrets,
        ),
      )
    }
  }
  if (!pkgDone) {
    throw new Error(`Edge Add-ons package operation timed out (${pkgOpId})`)
  }

  // 3. Submit draft for certification & publish
  const subRes = await fetchImpl(`${base}/submissions`, {
    method: 'POST',
    headers: {
      ...baseHeaders,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ notes: notes.trim() || DEFAULT_NOTES }),
  })
  if (!subRes.ok && subRes.status !== 202) {
    const payload = await readResponsePayload(subRes)
    throw formatHttpError('Edge Add-ons publish submission', subRes, payload, secrets)
  }
  const subOpId = extractOperationId(subRes.headers.get('location'))

  // 4. Poll submission operation
  let subDone = false
  for (let i = 0; i < maxPolls; i += 1) {
    await sleepImpl(pollIntervalMs)
    const opRes = await fetchImpl(
      `${base}/submissions/operations/${encodeURIComponent(subOpId)}`,
      { method: 'GET', headers: baseHeaders },
    )
    const opPayload = await readResponsePayload(opRes)
    if (!opRes.ok) {
      throw formatHttpError('Edge Add-ons submission status', opRes, opPayload, secrets)
    }
    const status = opPayload.json?.status
    if (status === 'Succeeded') {
      subDone = true
      break
    }
    if (status === 'Failed') {
      throw new Error(
        redactSecrets(
          `Edge Add-ons submission failed: ${JSON.stringify(opPayload.json)}`,
          secrets,
        ),
      )
    }
  }
  if (!subDone) {
    throw new Error(`Edge Add-ons submission operation timed out (${subOpId})`)
  }

  return {
    store: 'edge',
    status: 'submitted',
    operationId: subOpId,
  }
}

export async function publishFirefoxAmo({
  zipBuffer,
  zipFileName = 'AnchorIP-Firefox-Extension.zip',
  jwtIssuer,
  jwtSecret,
  addonId = DEFAULT_AMO_ADDON_ID,
  notesEn = '',
  notesZh = '',
  fetchImpl = fetch,
  sleepImpl = defaultSleep,
  maxPolls = 45,
  pollIntervalMs = 5000,
}) {
  const secrets = [jwtIssuer, jwtSecret]
  if (!zipBuffer || zipBuffer.length === 0) {
    throw new Error('Firefox AMO ZIP buffer is empty')
  }
  if (!jwtIssuer || !jwtSecret || !addonId) {
    throw new Error('Missing required Firefox AMO API v5 credentials')
  }

  const mintAuth = () => ({
    Authorization: `JWT ${createAmoJwt({ issuer: jwtIssuer, secret: jwtSecret })}`,
  })

  // 1. Upload package as multipart/form-data on listed channel
  const form = new FormData()
  form.append('upload', new Blob([zipBuffer], { type: 'application/zip' }), zipFileName)
  form.append('channel', 'listed')

  const uploadRes = await fetchImpl('https://addons.mozilla.org/api/v5/addons/upload/', {
    method: 'POST',
    headers: mintAuth(),
    body: form,
  })
  const uploadPayload = await readResponsePayload(uploadRes)
  if (!uploadRes.ok || !uploadPayload.json?.uuid) {
    throw formatHttpError('Firefox AMO upload', uploadRes, uploadPayload, secrets)
  }
  const uploadUuid = uploadPayload.json.uuid

  // 2. Poll validation detail until processed === true
  let detail = uploadPayload.json
  for (let i = 0; i < maxPolls && !detail?.processed; i += 1) {
    await sleepImpl(pollIntervalMs)
    const pollRes = await fetchImpl(
      `https://addons.mozilla.org/api/v5/addons/upload/${encodeURIComponent(uploadUuid)}/`,
      { method: 'GET', headers: mintAuth() },
    )
    const pollPayload = await readResponsePayload(pollRes)
    if (!pollRes.ok) {
      throw formatHttpError('Firefox AMO upload validation poll', pollRes, pollPayload, secrets)
    }
    detail = pollPayload.json
  }
  if (!detail?.processed) {
    throw new Error(`Firefox AMO validation timed out (${uploadUuid})`)
  }
  if (detail.valid !== true) {
    const messages = detail.validation?.messages || []
    throw new Error(
      redactSecrets(`Firefox AMO package validation failed: ${JSON.stringify(messages)}`, secrets),
    )
  }

  // 3. Create new version on existing add-on listing
  const releaseNotes = {}
  if (notesEn.trim()) releaseNotes['en-US'] = notesEn.trim()
  if (notesZh.trim()) releaseNotes['zh-CN'] = notesZh.trim()
  const versionBody = {
    upload: uploadUuid,
    ...(Object.keys(releaseNotes).length > 0 ? { release_notes: releaseNotes } : {}),
  }

  const verRes = await fetchImpl(
    `https://addons.mozilla.org/api/v5/addons/addon/${encodeURIComponent(addonId)}/versions/`,
    {
      method: 'POST',
      headers: {
        ...mintAuth(),
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(versionBody),
    },
  )
  const verPayload = await readResponsePayload(verRes)
  if (!verRes.ok) {
    throw formatHttpError('Firefox AMO create version', verRes, verPayload, secrets)
  }

  return {
    store: 'firefox',
    status: 'submitted',
    version: verPayload.json?.version || null,
    uploadUuid,
  }
}

function parseCliArgs(argv) {
  const opts = {
    chromeZip: null,
    firefoxZip: null,
    stores: ['chrome', 'edge', 'firefox'],
    notes: '',
    notesZh: '',
    dryRun: false,
    softFail: false,
    requireAny: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--chrome-zip' && i + 1 < argv.length) {
      opts.chromeZip = argv[++i]
    } else if (arg === '--firefox-zip' && i + 1 < argv.length) {
      opts.firefoxZip = argv[++i]
    } else if (arg === '--stores' && i + 1 < argv.length) {
      const parsed = argv[++i]
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
      const allowed = new Set(['chrome', 'edge', 'firefox'])
      for (const s of parsed) {
        if (!allowed.has(s)) {
          throw new Error(`Unsupported store name: ${s} (expected chrome, edge, firefox)`)
        }
      }
      opts.stores = [...new Set(parsed)]
    } else if (arg === '--notes' && i + 1 < argv.length) {
      opts.notes = argv[++i]
    } else if (arg === '--notes-zh' && i + 1 < argv.length) {
      opts.notesZh = argv[++i]
    } else if (arg === '--dry-run') {
      opts.dryRun = true
    } else if (arg === '--soft-fail') {
      opts.softFail = true
    } else if (arg === '--require-any') {
      opts.requireAny = true
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`)
    }
  }
  return opts
}

function readZipFile(filePath, label) {
  if (!filePath) {
    throw new Error(`Missing required ${label} ZIP path`)
  }
  const abs = path.resolve(filePath)
  if (!fs.existsSync(abs)) {
    throw new Error(`${label} ZIP not found: ${abs}`)
  }
  const buf = fs.readFileSync(abs)
  if (buf.length === 0) {
    throw new Error(`${label} ZIP is empty: ${abs}`)
  }
  return { abs, name: path.basename(abs), buf }
}

export async function runStorePublishCli({
  argv = process.argv.slice(2),
  env = process.env,
  fetchImpl = fetch,
  sleepImpl = defaultSleep,
  log = console.log,
} = {}) {
  const opts = parseCliArgs(argv)
  const needsChromeZip = opts.stores.includes('chrome') || opts.stores.includes('edge')
  const needsFirefoxZip = opts.stores.includes('firefox')

  const chromePkg = needsChromeZip ? readZipFile(opts.chromeZip, 'Chrome/Edge') : null
  const firefoxPkg = needsFirefoxZip ? readZipFile(opts.firefoxZip, 'Firefox') : null

  const storeConfigs = {
    chrome: {
      requiredVars: ['CWS_CLIENT_ID', 'CWS_CLIENT_SECRET', 'CWS_REFRESH_TOKEN', 'CWS_PUBLISHER_ID'],
      allSecrets: () => [
        env.CWS_CLIENT_ID,
        env.CWS_CLIENT_SECRET,
        env.CWS_REFRESH_TOKEN,
        env.CWS_PUBLISHER_ID,
      ],
      run: () =>
        publishChromeWebStore({
          zipBuffer: chromePkg.buf,
          clientId: env.CWS_CLIENT_ID,
          clientSecret: env.CWS_CLIENT_SECRET,
          refreshToken: env.CWS_REFRESH_TOKEN,
          publisherId: env.CWS_PUBLISHER_ID,
          extensionId: env.CWS_EXTENSION_ID || DEFAULT_CWS_EXTENSION_ID,
          fetchImpl,
          sleepImpl,
        }),
    },
    edge: {
      requiredVars: ['EDGE_CLIENT_ID', 'EDGE_API_KEY', 'EDGE_PRODUCT_ID'],
      allSecrets: () => [env.EDGE_CLIENT_ID, env.EDGE_API_KEY],
      run: () =>
        publishEdgeAddons({
          zipBuffer: chromePkg.buf,
          clientId: env.EDGE_CLIENT_ID,
          apiKey: env.EDGE_API_KEY,
          productId: env.EDGE_PRODUCT_ID,
          notes: opts.notes,
          fetchImpl,
          sleepImpl,
        }),
    },
    firefox: {
      requiredVars: ['AMO_JWT_ISSUER', 'AMO_JWT_SECRET'],
      allSecrets: () => [env.AMO_JWT_ISSUER, env.AMO_JWT_SECRET],
      run: () =>
        publishFirefoxAmo({
          zipBuffer: firefoxPkg.buf,
          zipFileName: firefoxPkg.name,
          jwtIssuer: env.AMO_JWT_ISSUER,
          jwtSecret: env.AMO_JWT_SECRET,
          addonId: env.AMO_ADDON_ID || DEFAULT_AMO_ADDON_ID,
          notesEn: opts.notes,
          notesZh: opts.notesZh,
          fetchImpl,
          sleepImpl,
        }),
    },
  }

  const results = []
  let configuredCount = 0
  let hardFailed = false

  for (const store of opts.stores) {
    const cfg = storeConfigs[store]
    const missing = cfg.requiredVars.filter((name) => !String(env[name] ?? '').trim())
    if (missing.length > 0) {
      log(`[${store}] skipped: missing ${missing.join(', ')}`)
      results.push({ store, status: 'skipped', missing })
      continue
    }
    configuredCount += 1

    if (opts.dryRun) {
      log(`[${store}] ready (dry-run): credentials present and package verified`)
      results.push({ store, status: 'dry_run_ready' })
      continue
    }

    try {
      const outcome = await cfg.run()
      log(`[${store}] submitted successfully (${JSON.stringify(outcome)})`)
      results.push(outcome)
    } catch (err) {
      const msg = redactSecrets(err?.message || String(err), cfg.allSecrets())
      if (opts.softFail) {
        log(`::warning::[${store}] ${msg}`)
        results.push({ store, status: 'failed_soft', error: msg })
      } else {
        log(`::error::[${store}] ${msg}`)
        results.push({ store, status: 'failed', error: msg })
        hardFailed = true
      }
    }
  }

  if (opts.requireAny && !opts.dryRun && configuredCount === 0) {
    log(
      '::error::No store publishing credentials are configured. Set Chrome/Edge/Firefox secrets in GitHub repository settings.',
    )
    return { exitCode: 1, results }
  }

  return { exitCode: hardFailed ? 1 : 0, results }
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isMain) {
  runStorePublishCli()
    .then(({ exitCode }) => {
      process.exitCode = exitCode
    })
    .catch((err) => {
      console.error(err?.message || err)
      process.exitCode = 1
    })
}
