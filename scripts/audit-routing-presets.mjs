#!/usr/bin/env node
/**
 * AnchorIP Studio · Track 2 Weekly Preset Routing Audit Script (Zero External Dependencies)
 *
 * Scans built-in official site presets (`src/data/routing-presets.ts`) for newly discovered
 * companion domains from public landing HTML / CSP headers, filters out common trackers & broad
 * infrastructure CDNs, optionally merges high-vote Track 1 community rule suggestions from
 * `GET /api/v1/admin/rule-suggestions`, and emits a human-reviewable Markdown Diff report.
 *
 * SECURITY INVARIANT: This script NEVER auto-mutates `routing-presets.ts` or auto-publishes
 * `resources.json` — human review + Ed25519 signing (`sign-catalog.mjs`) is always required.
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(__dirname, '..')
const PRESETS_TS_PATH = path.join(REPO_ROOT, 'src', 'data', 'routing-presets.ts')

export const IGNORED_TRACKER_AND_COMMON_DOMAINS = new Set([
  'google.com',
  'googleapis.com',
  'gstatic.com',
  'googletagmanager.com',
  'google-analytics.com',
  'doubleclick.net',
  'googlesyndication.com',
  'cloudflare.com',
  'cloudflareinsights.com',
  'w3.org',
  'schema.org',
  'sentry.io',
  'segment.io',
  'segment.com',
  'hotjar.com',
  'intercom.io',
  'datadoghq.com',
  'newrelic.com',
  'facebook.net',
  'windowsupdate.com',
  'gvt1.com',
])

export function extractSitePresetsFromTs(tsSource) {
  const startIdx = tsSource.indexOf('export const SITE_ROUTING_PRESETS')
  const slice = startIdx >= 0 ? tsSource.slice(startIdx) : tsSource
  const endIdx = slice.indexOf('export const DESKTOP_APP_PRESETS')
  const scoped = endIdx > 0 ? slice.slice(0, endIdx) : slice
  const presets = []
  const blockRe = /\{\s*id:\s*'(site-[a-z0-9-]+)'[\s\S]*?domains:\s*\[([\s\S]*?)\]/g
  let match
  while ((match = blockRe.exec(scoped)) !== null) {
    const id = match[1]
    const rawDomains = match[2]
    const domains = []
    const strRe = /'([^']+)'/g
    let dm
    while ((dm = strRe.exec(rawDomains)) !== null) {
      domains.push(dm[1].trim().toLowerCase())
    }
    if (domains.length > 0) {
      presets.push({ id, domains })
    }
  }
  return presets
}

export function isDomainCoveredByPreset(host, presetDomains) {
  const h = String(host || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '')
  if (!h) return true
  for (const rule of presetDomains) {
    if (rule.includes('/')) continue
    if (h === rule || h.endsWith(`.${rule}`)) return true
  }
  return false
}

export function isIgnoredCommonHost(host) {
  const h = String(host || '').trim().toLowerCase()
  for (const base of IGNORED_TRACKER_AND_COMMON_DOMAINS) {
    if (h === base || h.endsWith(`.${base}`)) return true
  }
  return false
}

export function extractCompanionHostsFromHtmlAndCsp(html = '', cspHeader = '') {
  const found = new Set()
  const addIfValidHost = (rawHost) => {
    const host = String(rawHost || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '')
    if (!host || host.length > 253 || host.endsWith('.local')) return
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return
    if (
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,24}$/.test(
        host,
      )
    ) {
      found.add(host)
    }
  }

  // 1. Explicit http(s):// and ws(s):// URLs in HTML and CSP
  const urlRe =
    /(?:https?|wss?):\/\/(?:\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)/gi
  for (const src of [html, cspHeader]) {
    let m
    while ((m = urlRe.exec(String(src || ''))) !== null) {
      addIfValidHost(m[1])
    }
  }

  // 2. Protocol-relative HTML URLs (e.g. src="//cdn.example.com/app.js", href="//assets.stripe.com")
  const protoRelRe =
    /(?:(?:src|href|action|poster|content|data-[a-z0-9_-]+)\s*=\s*["']|["'])\/\/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,24})(?=[/"'?:;#\s]|$)/gi
  let pm
  while ((pm = protoRelRe.exec(String(html || ''))) !== null) {
    addIfValidHost(pm[1])
  }

  // 3. CSP directive host-source tokens including 2-label wildcards (`*.claude.ai`, `*.stripe.com`)
  for (const rawToken of String(cspHeader || '').split(/[;\s]+/)) {
    if (!rawToken || rawToken.startsWith("'") || rawToken.endsWith(':')) continue
    const withoutScheme = rawToken.replace(/^(?:https?|wss?):\/\//i, '')
    const hostPort = withoutScheme.split('/')[0] || ''
    const bareHost = hostPort.split(':')[0].replace(/^\*\./, '')
    addIfValidHost(bareHost)
  }

  return Array.from(found).sort()
}

export function buildAdminSuggestionsUrl(rawBaseUrl, minVotes = 3) {
  const trimmed = String(rawBaseUrl || '').trim()
  if (!trimmed) return null
  const u = new URL(trimmed)
  if (!u.pathname || u.pathname === '/') {
    u.pathname = '/api/admin/rule-suggestions'
  }
  u.searchParams.set('status', 'pending')
  u.searchParams.set('minVotes', String(minVotes))
  return u.toString()
}

export function buildAuditMarkdownReport({
  presets,
  staticFindings,
  communitySuggestions = [],
  minVotes = 3,
  communitySourceStatus = '',
}) {
  const sourceLabel =
    communitySourceStatus ||
    (communitySuggestions.length > 0
      ? `loaded (${communitySuggestions.length} items)`
      : 'not configured (static audit only)')
  const lines = [
    '# AnchorIP Studio · Weekly Routing Presets Audit Report',
    '',
    `- Generated: ${new Date().toISOString()}`,
    `- Built-in Site Presets Checked: ${presets.length}`,
    `- Community Suggestion Vote Threshold: >= ${minVotes}`,
    `- Community Track 1 Source: ${sourceLabel}`,
    '- Policy: **Human review + Ed25519 signature required before publishing `resources.json`.**',
    '',
  ]

  const presetMap = new Map(presets.map((p) => [p.id, p.domains]))
  const communityByPreset = new Map()
  for (const s of communitySuggestions) {
    const pid = String(s.preset_id || s.presetId || '').toLowerCase()
    const dom = String(s.candidate_domain || s.candidateDomain || '').toLowerCase()
    const votes = Number(s.report_count ?? s.reportCount ?? 0)
    const flagged = Boolean(s.flagged_common ?? s.flaggedCommon)
    if (!pid || !dom || votes < minVotes) continue
    if (!communityByPreset.has(pid)) communityByPreset.set(pid, [])
    communityByPreset.get(pid).push({ domain: dom, votes, flagged })
  }

  let totalCandidates = 0
  lines.push('## Candidate Companion Domains for Review', '')
  for (const preset of presets) {
    const existing = preset.domains
    const fromStatic = (staticFindings.get(preset.id) || []).filter(
      (h) => !isDomainCoveredByPreset(h, existing) && !isIgnoredCommonHost(h),
    )
    const fromCommunity = (communityByPreset.get(preset.id) || []).filter(
      (item) => !isDomainCoveredByPreset(item.domain, existing),
    )
    if (fromStatic.length === 0 && fromCommunity.length === 0) continue

    totalCandidates += fromStatic.length + fromCommunity.length
    lines.push(`### \`${preset.id}\``)
    if (fromCommunity.length > 0) {
      for (const c of fromCommunity) {
        lines.push(
          `- [ ] **Community (${c.votes} votes${c.flagged ? ' · ⚠ common infra' : ''})**: \`${c.domain}\``,
        )
      }
    }
    for (const h of fromStatic.slice(0, 12)) {
      lines.push(`- [ ] **Static HTML/CSP**: \`${h}\``)
    }
    lines.push('')
  }

  if (totalCandidates === 0) {
    lines.push('_No new uncaptured companion domains detected in this cycle._', '')
  }

  // Flag any community suggestions for presets not found locally
  const orphan = []
  for (const [pid, items] of communityByPreset.entries()) {
    if (!presetMap.has(pid)) {
      for (const it of items) orphan.push(`${pid}: ${it.domain} (${it.votes})`)
    }
  }
  if (orphan.length > 0) {
    lines.push('## Unmatched Preset IDs', ...orphan.map((x) => `- ${x}`), '')
  }

  return lines.join('\n')
}

export async function readBoundedResponseText(resp, maxBytes = 200_000) {
  if (!resp?.body?.getReader) {
    return (await resp.text()).slice(0, maxBytes)
  }
  const reader = resp.body.getReader()
  const chunks = []
  let total = 0
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read()
      if (done || !value) break
      const remaining = maxBytes - total
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining))
        total += remaining
        await reader.cancel().catch(() => {})
        break
      }
      chunks.push(value)
      total += value.byteLength
    }
  } finally {
    reader.releaseLock?.()
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    merged.set(c, offset)
    offset += c.byteLength
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(merged)
}

async function fetchStaticPresetHosts(primaryDomain, timeoutMs = 6000) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const resp = await fetch(`https://${primaryDomain}/`, {
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'User-Agent': 'AnchorIP-Studio-PresetAudit/1.2 (+https://github.com/caseyjie-create/anchorip-studio)',
      },
    })
    const csp = resp.headers.get('content-security-policy') || ''
    const html = await readBoundedResponseText(resp, 200_000)
    const finalHost = (() => {
      try {
        return new URL(resp.url).hostname.toLowerCase()
      } catch {
        return ''
      }
    })()
    const hosts = extractCompanionHostsFromHtmlAndCsp(html, csp)
    if (finalHost && !hosts.includes(finalHost)) hosts.push(finalHost)
    return hosts
  } catch {
    return []
  } finally {
    clearTimeout(timer)
  }
}

async function main() {
  const args = process.argv.slice(2)
  const getArg = (name, fallback = '') => {
    const hit = args.find((a) => a.startsWith(`--${name}=`))
    return hit ? hit.slice(name.length + 3) : fallback
  }

  const outFile = getArg('out', '')
  const minVotes = Math.max(1, Number(getArg('min-votes', '3')) || 3)
  const adminSuggestionsUrl = getArg(
    'admin-suggestions-url',
    process.env.ANCHORIP_SUGGESTIONS_URL || process.env.ANCHORIP_TELEMETRY_URL || '',
  )
  const adminToken = process.env.ANCHORIP_ADMIN_TOKEN || process.env.TELEMETRY_ADMIN_TOKEN || ''
  const offline = args.includes('--offline')

  const tsSource = fs.readFileSync(PRESETS_TS_PATH, 'utf8')
  const presets = extractSitePresetsFromTs(tsSource)
  if (presets.length === 0) {
    throw new Error(`No site presets extracted from ${PRESETS_TS_PATH}`)
  }

  const staticFindings = new Map()
  if (!offline) {
    const queue = presets
      .map((preset) => ({ preset, primary: preset.domains.find((d) => !d.includes('/')) }))
      .filter((item) => Boolean(item.primary))
    const concurrency = Math.min(6, queue.length)
    let cursor = 0
    await Promise.all(
      Array.from({ length: concurrency }, async () => {
        while (cursor < queue.length) {
          const item = queue[cursor++]
          const hosts = await fetchStaticPresetHosts(item.primary)
          staticFindings.set(item.preset.id, hosts)
        }
      }),
    )
  }

  let communitySuggestions = []
  let communitySourceStatus = 'skipped (offline mode)'
  if (!offline) {
    if (!adminSuggestionsUrl || !adminToken) {
      communitySourceStatus = 'not configured (static audit only)'
    } else {
      try {
        const targetUrl = buildAdminSuggestionsUrl(adminSuggestionsUrl, minVotes)
        const resp = await fetch(targetUrl, {
          headers: { Authorization: `Bearer ${adminToken}` },
        })
        if (resp.ok) {
          const data = await resp.json()
          if (Array.isArray(data.items)) communitySuggestions = data.items
          communitySourceStatus = `ok (${communitySuggestions.length} pending items fetched)`
        } else {
          communitySourceStatus = `error (HTTP ${resp.status})`
          console.warn(
            `[audit-routing-presets] Failed to fetch Track 1 community suggestions: HTTP ${resp.status}`,
          )
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        communitySourceStatus = `error (${msg})`
        console.warn(`[audit-routing-presets] Error fetching Track 1 community suggestions: ${msg}`)
      }
    }
  }

  const report = buildAuditMarkdownReport({
    presets,
    staticFindings,
    communitySuggestions,
    minVotes,
    communitySourceStatus,
  })

  if (outFile) {
    fs.writeFileSync(path.resolve(outFile), report, 'utf8')
    console.log(`Wrote preset audit report to ${outFile}`)
  } else {
    process.stdout.write(report)
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err)
    process.exit(1)
  })
}
