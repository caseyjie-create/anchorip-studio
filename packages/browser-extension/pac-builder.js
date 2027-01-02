// AnchorIP Studio — Deterministic Local PAC Synthesizer (MV3 Store Compliant)
// Builds FindProxyForURL(url, host) strictly locally from structured JSON rules fetched
// over loopback 127.0.0.1. Zero remotely fetched executable code is ever applied.
;(function attachAnchorPacBuilder(root) {
  const DEFAULT_HEAVY_BYPASS_DOMAINS = [
    'gvt1.com',
    'update.googleapis.com',
    'dl.google.com',
    'windowsupdate.com',
    'swcdn.apple.com',
  ]

  function parseIpv4Uint(raw) {
    const parts = String(raw || '').trim().split('.')
    if (parts.length !== 4) return null
    let acc = 0
    for (const part of parts) {
      if (!/^\d{1,3}$/.test(part)) return null
      const num = Number(part)
      if (!Number.isInteger(num) || num < 0 || num > 255) return null
      acc = ((acc << 8) | num) >>> 0
    }
    return acc
  }

  function uintToIpv4(num) {
    const u = num >>> 0
    return `${(u >>> 24) & 255}.${(u >>> 16) & 255}.${(u >>> 8) & 255}.${u & 255}`
  }

  function isValidIpv6Literal(raw) {
    const s = String(raw || '').trim().toLowerCase()
    if (!s.includes(':') || !/^[0-9a-f:.]+$/.test(s)) return false
    if (s.includes(':::')) return false
    const doubleColons = s.split('::').length - 1
    if (doubleColons > 1) return false
    const hasIpv4Tail = s.includes('.')
    if (hasIpv4Tail) {
      const lastColon = s.lastIndexOf(':')
      if (lastColon < 0 || parseIpv4Uint(s.slice(lastColon + 1)) === null) return false
      const head = s.slice(0, lastColon).replace(/::$/, '')
      const headGroups = head ? head.split(':').filter((g) => g.length > 0) : []
      if (!headGroups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return false
      return doubleColons === 1 ? headGroups.length <= 6 : headGroups.length === 6
    }
    const parts = s.split('::')
    if (doubleColons === 1) {
      const left = parts[0] ? parts[0].split(':') : []
      const right = parts[1] ? parts[1].split(':') : []
      const all = [...left, ...right]
      return all.length < 8 && all.every((g) => /^[0-9a-f]{1,4}$/.test(g))
    }
    const groups = s.split(':')
    return groups.length === 8 && groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))
  }

  function unwrapIpv4MappedIpv6(ipv6) {
    const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(String(ipv6 || '').trim())
    if (!m) return null
    const parsed = parseIpv4Uint(m[1])
    return parsed === null ? null : uintToIpv4(parsed)
  }

  function normalizeRuleTarget(raw) {
    let s = String(raw || '').trim()
    if (!s) return ''
    if (/^https?:\/\//i.test(s)) {
      s = s.replace(/^https?:\/\//i, '').trim()
    }
    // Check IPv4 CIDR before stripping path slashes
    if (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(s)) {
      const [ipStr, prefixStr] = s.split('/')
      const ipUint = parseIpv4Uint(ipStr)
      const prefix = Number(prefixStr)
      if (ipUint !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
        const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0
        return `${uintToIpv4((ipUint & mask) >>> 0)}/${prefix}`
      }
      return ''
    }
    // Strip path/query/hash for URLs or host entries
    const cutIdx = s.search(/[/?#]/)
    if (cutIdx >= 0) s = s.slice(0, cutIdx)
    s = s.trim()
    if (!s || /[\s@\\'"();{}]/.test(s)) return ''

    // Bracketed IPv6 literal with optional :port
    if (s.startsWith('[')) {
      const end = s.indexOf(']')
      if (end < 0) return ''
      const inner = s.slice(1, end).toLowerCase()
      if (!isValidIpv6Literal(inner)) return ''
      return unwrapIpv4MappedIpv6(inner) || inner
    }

    // Bare IPv6 literal
    if (s.includes(':') && isValidIpv6Literal(s)) {
      const lower = s.toLowerCase()
      return unwrapIpv4MappedIpv6(lower) || lower
    }

    // Strip optional :port on hostname or IPv4
    const colon = s.indexOf(':')
    if (colon >= 0) {
      const portPart = s.slice(colon + 1)
      if (/^\d+$/.test(portPart)) {
        s = s.slice(0, colon)
      } else {
        return ''
      }
    }

    s = s.replace(/^\*\./, '').replace(/^\.+|\.+$/g, '').toLowerCase()
    if (!s || s.length > 253) return ''

    if (parseIpv4Uint(s) !== null) {
      return s
    }

    // Strict hostname characters only (allow `_` for service/CDN subdomains)
    if (!/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*$/.test(s)) {
      return ''
    }
    return s
  }

  function ipv4CidrToPacExpr(target) {
    const slash = target.indexOf('/')
    if (slash < 0) return null
    const ipUint = parseIpv4Uint(target.slice(0, slash))
    const prefixStr = target.slice(slash + 1)
    if (ipUint === null || !/^\d{1,2}$/.test(prefixStr)) return null
    const prefix = Number(prefixStr)
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null
    const maskUint = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0
    const netIp = uintToIpv4((ipUint & maskUint) >>> 0)
    const maskIp = uintToIpv4(maskUint)
    // Guard isInNet with an IPv4 regex so Chrome PAC never triggers OS DNS resolution on domain hosts.
    return `(/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host) && isInNet(host, '${netIp}', '${maskIp}'))`
  }

  function pacConditionForRule(target) {
    const clean = normalizeRuleTarget(target)
    if (!clean) return ''
    const cidrExpr = ipv4CidrToPacExpr(clean)
    if (cidrExpr) return cidrExpr
    if (parseIpv4Uint(clean) !== null) {
      return `host === '${clean}'`
    }
    if (isValidIpv6Literal(clean)) {
      return `(host === '${clean}' || host === '[${clean}]')`
    }
    return `host === '${clean}' || dnsDomainIs(host, '.${clean}')`
  }

  function validLocalPort(port) {
    const n = Number(port)
    return Number.isInteger(n) && n > 0 && n <= 65535 ? n : 0
  }

  const OBSERVE_WINDOW_MS = 5 * 60_000

  function recentRouteHitCount(observation, hostname, lineId, nowMs = Date.now()) {
    const rule = observation?.tempOverride || (!observation?.bypassedBy && observation?.matchedRule)
    const host = normalizeRuleTarget(hostname)
    if (!host || !lineId || rule?.lineId !== lineId) return 0
    if (rule.expiresAt != null && !(Date.parse(rule.expiresAt) > nowMs)) return 0
    if (observation.routeHitCount != null) {
      const count = observation.routeHitCount
      return normalizeRuleTarget(observation.domain) === host && Number.isSafeInteger(count) && count > 0 ? count : 0
    }
    // Older desktop versions only return a sample, including failed and unrelated connections.
    if (!Array.isArray(observation.connections)) return 0
    return observation.connections.filter((c) => {
      if (!c || c.lineId !== lineId || c.error || /blocked$/.test(c.inboundProtocol)) return false
      if (!(c.bytesUp > 0 || c.bytesDown > 0) || normalizeRuleTarget(c.targetHost) !== host) return false
      const started = Date.parse(c.startedAt)
      return started >= nowMs - OBSERVE_WINDOW_MS && started <= nowMs
    }).length
  }

  function hashPacScript(script) {
    // Deterministic dual 32-bit FNV-1a hex digest (16 hex chars)
    let h1 = 0x811c9dc5
    let h2 = 0x9e3779b9
    for (let i = 0; i < script.length; i += 1) {
      const c = script.charCodeAt(i)
      h1 ^= c
      h1 = Math.imul(h1, 0x01000193) >>> 0
      h2 ^= c + (i & 0xff)
      h2 = Math.imul(h2, 0x85ebca6b) >>> 0
    }
    return `${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`
  }

  /**
   * Builds the standards-compliant PAC script deterministically from AnchorIP Studio's
   * structured JSON `/api/v1/status` payload.
   *
   * Precedence (100% aligned with Rust `local_api::render_pac_script_with_temp`):
   *   1. Active non-expired temporary overrides (`tempRoutes`)
   *   2. Direct bypass domains (`bypassHeavyDomains` defaults + `bypassDomains`)
   *   3. Permanent enabled PAC rules (`pacRules`) — Fail-Closed `:9` when line is disabled/standby/missing
   *   4. `ipwho.is` witness route pointing to an active non-paused PAC line
   *   5. `DIRECT` fallback
   */
  function ruleSpecificity(raw) {
    const target = normalizeRuleTarget(raw)
    if (!target) return [0, 0, 0]
    if (parseIpv4Uint(target) !== null || isValidIpv6Literal(target)) return [3, 128, target.length]
    const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(target)
    if (cidr) return [2, Number(cidr[2]), target.length]
    return [1, target.split('.').length, target.length]
  }

  function compareRuleSpecificityDesc(a, b) {
    const ca = normalizeRuleTarget(a)
    const cb = normalizeRuleTarget(b)
    const sa = ruleSpecificity(ca)
    const sb = ruleSpecificity(cb)
    if (sb[0] !== sa[0]) return sb[0] - sa[0]
    if (sb[1] !== sa[1]) return sb[1] - sa[1]
    if (sb[2] !== sa[2]) return sb[2] - sa[2]
    return ca.localeCompare(cb)
  }

  function buildLocalPacFromStatus(status, nowMs = Date.now()) {
    const lines = Array.isArray(status?.lines) ? status.lines : []
    const snapshots = Array.isArray(status?.snapshots) ? status.snapshots : []
    const pacRules = Array.isArray(status?.pacRules) ? status.pacRules : []
    const tempRoutes = Array.isArray(status?.tempRoutes) ? status.tempRoutes : []
    const bypassDomains = Array.isArray(status?.bypassDomains) ? status.bypassDomains : []
    const bypassHeavy = status?.bypassHeavyDomains !== false
    const directDomains = Array.isArray(status?.directDomains) ? status.directDomains : []
    const srPort =
      status?.tunBypassDirect !== false && status?.smartRouter?.listening
        ? validLocalPort(status.smartRouter.listenPort)
        : 0

    const snapByLineId = new Map()
    for (const s of snapshots) {
      if (s?.lineId) snapByLineId.set(s.lineId, s)
    }

    const isLinePaused = (line) => {
      if (!line) return true
      if (line.manualPaused || line.quotaPaused) return true
      const snap = snapByLineId.get(line.id)
      if (!snap || snap.listening === false) return true
      return snap.gateState !== 'active'
    }

    const findBoundLine = (lineId) =>
      lines.find((l) => l && l.id === lineId && !l.standby && validLocalPort(l.localPort) > 0) ||
      null

    const bypassSet = new Set()
    if (bypassHeavy) {
      for (const d of DEFAULT_HEAVY_BYPASS_DOMAINS) {
        bypassSet.add(d)
      }
    }
    for (const d of bypassDomains) {
      const clean = normalizeRuleTarget(d)
      if (clean) bypassSet.add(clean)
    }
    const sortedBypass = Array.from(bypassSet).sort(compareRuleSpecificityDesc)

    let hasIpwhoRule = bypassSet.has('ipwho.is')
    let primaryActivePacPort = 0
    let fallbackEnabledPacPort = 0
    const rulesJs = []

    // 1. Temporary 15-min overrides sit ABOVE bypass & permanent PAC rules (most-specific first)
    const activeTemps = tempRoutes
      .filter((tr) => {
        if (!tr?.pattern || !tr?.lineId) return false
        const expires = tr.expiresAt == null ? null : Date.parse(tr.expiresAt)
        return expires === null || expires > nowMs
      })
      .sort((a, b) => compareRuleSpecificityDesc(a.pattern, b.pattern))
    for (const tr of activeTemps) {
      const expires = tr.expiresAt == null ? null : Date.parse(tr.expiresAt)
      const target = normalizeRuleTarget(tr.pattern)
      if (!target) continue
      const cond = pacConditionForRule(target)
      if (!cond) continue
      const matchedLine = findBoundLine(tr.lineId)
      const targetPort = matchedLine ? validLocalPort(matchedLine.localPort) || 9 : 9
      // A cached PAC must expire the override even when the local API is offline.
      const test = expires === null ? cond : `Date.now() < ${expires} && (${cond})`
      rulesJs.push(`  if (${test}) return 'PROXY 127.0.0.1:${targetPort}'; // temp override`)
    }

    // 2. Unified specificity-sorted merge across CustomDirect (2), Bypass (1), FixedLine (0).
    // Specificity wins first so a more-specific fixed-IP subdomain ALWAYS beats a parent direct/bypass rule;
    // tie-break priority applies ONLY on equal specificity.
    const unified = []
    directDomains.forEach((d, idx) => {
      const target = normalizeRuleTarget(d)
      if (!target) return
      unified.push({ kind: 'direct', target, spec: ruleSpecificity(target), prio: 2, idx })
    })
    sortedBypass.forEach((target, idx) => {
      unified.push({ kind: 'bypass', target, spec: ruleSpecificity(target), prio: 1, idx })
    })
    pacRules.forEach((rule, idx) => {
      if (!rule || rule.enabled === false) return
      const target = normalizeRuleTarget(rule.domain)
      if (!target) return
      unified.push({ kind: 'line', target, rule, spec: ruleSpecificity(target), prio: 0, idx })
    })
    unified.sort((a, b) => {
      if (b.spec[0] !== a.spec[0]) return b.spec[0] - a.spec[0]
      if (b.spec[1] !== a.spec[1]) return b.spec[1] - a.spec[1]
      if (b.spec[2] !== a.spec[2]) return b.spec[2] - a.spec[2]
      if (b.prio !== a.prio) return b.prio - a.prio
      const cmp = a.target.localeCompare(b.target)
      if (cmp !== 0) return cmp
      return a.idx - b.idx
    })
    for (const entry of unified) {
      const cond = pacConditionForRule(entry.target)
      if (!cond) continue
      if (entry.kind === 'direct') {
        if (srPort > 0) {
          rulesJs.push(`  if (${cond}) return 'PROXY 127.0.0.1:${srPort}; DIRECT'; // physical direct`)
        } else {
          rulesJs.push(`  if (${cond}) return 'DIRECT'; // physical direct`)
        }
      } else if (entry.kind === 'bypass') {
        rulesJs.push(`  if (${cond}) return 'DIRECT';`)
      } else {
        if (entry.target === 'ipwho.is') hasIpwhoRule = true
        const matchedLine = findBoundLine(entry.rule.lineId)
        const targetPort = matchedLine ? validLocalPort(matchedLine.localPort) || 9 : 9
        if (matchedLine && matchedLine.enabled && !matchedLine.standby && targetPort > 0) {
          if (!isLinePaused(matchedLine) && !primaryActivePacPort) {
            primaryActivePacPort = targetPort
          } else if (!fallbackEnabledPacPort) {
            fallbackEnabledPacPort = targetPort
          }
        }
        rulesJs.push(`  if (${cond}) return 'PROXY 127.0.0.1:${targetPort}';`)
      }
    }

    // 4. Dedicated in-browser PAC witness (`ipwho.is`) for `127.0.0.1:<port>/verify`
    if (!hasIpwhoRule) {
      let witnessPort = primaryActivePacPort
      if (!witnessPort) {
        const activeNonPaused = lines.find(
          (l) => l && l.enabled && !l.standby && validLocalPort(l.localPort) > 0 && !isLinePaused(l),
        )
        if (activeNonPaused) witnessPort = validLocalPort(activeNonPaused.localPort)
      }
      if (!witnessPort) witnessPort = fallbackEnabledPacPort
      if (!witnessPort) {
        const anyEnabled = lines.find(
          (l) => l && l.enabled && !l.standby && validLocalPort(l.localPort) > 0,
        )
        if (anyEnabled) witnessPort = validLocalPort(anyEnabled.localPort)
      }
      if (witnessPort > 0) {
        rulesJs.push(`  if (host === 'ipwho.is') return 'PROXY 127.0.0.1:${witnessPort}';`)
      }
    }

    const body = rulesJs.length > 0 ? `${rulesJs.join('\n')}\n` : ''
    const pacScript =
      `// AnchorIP Studio Locally Synthesized PAC (Domains, IPs & IPv4 CIDRs -> Fixed-IP Channels)\n` +
      `function FindProxyForURL(url, host) {\n` +
      body +
      `  return 'DIRECT';\n` +
      `}\n`

    return {
      pacScript,
      pacHash: hashPacScript(pacScript),
      ruleCount: rulesJs.length,
    }
  }

  function stripRemotePacFields(status) {
    if (!status || typeof status !== 'object') return status
    const { pacScript: _ignoredPacScript, ...safeStatus } = status
    return safeStatus
  }

  const api = {
    DEFAULT_HEAVY_BYPASS_DOMAINS,
    OBSERVE_WINDOW_MS,
    recentRouteHitCount,
    normalizeRuleTarget,
    ruleSpecificity,
    pacConditionForRule,
    buildLocalPacFromStatus,
    hashPacScript,
    stripRemotePacFields,
  }

  if (root) {
    root.AnchorPacBuilder = api
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api
  }
})(typeof globalThis !== 'undefined' ? globalThis : this)
