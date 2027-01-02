const $ = (id) => document.getElementById(id)

const BUILTIN_DOMAIN_BUNDLES = Array.isArray(globalThis.ANCHOR_DOMAIN_BUNDLES) ? globalThis.ANCHOR_DOMAIN_BUNDLES : []

const DEFAULT_HEAVY_BYPASS = [
  'gvt1.com',
  'update.googleapis.com',
  'dl.google.com',
  'windowsupdate.com',
  'swcdn.apple.com',
]

let cfg = { port: 18199, token: '', pacEnabled: false, sniffEnabled: true }
let currentTabId = null
let currentDomain = ''
let currentRootDomain = ''
let currentTempPattern = null
let currentMatchedRule = null
let refreshVersion = 0
let currentBundle = null
let latestStatus = null
let pendingSuggestion = null

const EXTRA_MULTI_PART_TLDS = new Set(['ne.jp', 'or.jp', 'go.jp', 'or.kr', 'go.kr'])

const MULTI_TENANT_SHARED_SUFFIXES = new Set([
  'googleapis.com',
  'github.io',
  'workers.dev',
  'pages.dev',
  'vercel.app',
  'cloudfront.net',
  'hf.space',
  'myshopify.com',
  'notion.site',
  'figma.site',
  'supabase.co',
  'netlify.app',
  'lovable.app',
  'replit.app',
  'up.railway.app',
  'onrender.com',
  'fly.dev',
])

function isMultiPartCcSld(lastTwo) {
  return (
    /^(?:co|com|org|net|ac|gov|edu|mil)\.[a-z]{2}$/.test(lastTwo) ||
    EXTRA_MULTI_PART_TLDS.has(lastTwo)
  )
}

function extractWebHostname(url) {
  try {
    const parsed = new URL(String(url || ''))
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return ''
    const rawHost = parsed.hostname.toLowerCase()
    const bareHost = rawHost.replace(/^\[|\]$/g, '')
    if (
      !bareHost ||
      bareHost === 'localhost' ||
      bareHost.endsWith('.localhost') ||
      bareHost === '127.0.0.1' ||
      bareHost === '::1' ||
      rawHost === '[::1]'
    ) {
      return ''
    }
    return bareHost
  } catch {
    return ''
  }
}

function extractRootDomain(host) {
  const clean = String(host || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '')
  if (!clean || parseIpv4Uint(clean) !== null || clean.includes(':')) return clean
  const parts = clean.split('.').filter(Boolean)
  if (parts.length <= 2) return clean
  const lastTwo = parts.slice(-2).join('.')
  if (
    (isMultiPartCcSld(lastTwo) || MULTI_TENANT_SHARED_SUFFIXES.has(lastTwo)) &&
    parts.length >= 3
  ) {
    return parts.slice(-3).join('.')
  }
  return lastTwo
}

function isBypassedHost(hostname, status) {
  if (!hostname) return false
  const pool = [
    ...(status?.bypassHeavyDomains !== false ? DEFAULT_HEAVY_BYPASS : []),
    ...(Array.isArray(status?.bypassDomains) ? status.bypassDomains : []),
  ]
  return pool.some((d) => domainMatches(hostname, d))
}

function findActiveTempRoute(hostname, status) {
  if (!hostname || !Array.isArray(status?.tempRoutes)) return null
  const now = Date.now()
  return (
    status.tempRoutes.find((r) => {
      if (!r?.pattern || !r?.lineId) return false
      if (r.expiresAt != null) {
        const exp = Date.parse(r.expiresAt)
        if (!(exp > now)) return false
      }
      return domainMatches(hostname, r.pattern)
    }) || null
  )
}

function parseIpv4Uint(ip) {
  const parts = String(ip || '').trim().split('.')
  if (parts.length !== 4) return null
  let acc = 0
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null
    const n = Number(p)
    if (n < 0 || n > 255) return null
    acc = ((acc << 8) | n) >>> 0
  }
  return acc
}

function domainMatches(host, ruleDomain) {
  const h = String(host || '').trim().replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase()
  const r = String(ruleDomain || '')
    .trim()
    .replace(/^\*\./, '')
    .replace(/^\.+/, '')
    .replace(/\.+$/, '')
    .toLowerCase()
  if (!h || !r) return false
  if (r.includes('/')) {
    const [netStr, prefixStr] = r.split('/')
    const netInt = parseIpv4Uint(netStr)
    const hostInt = parseIpv4Uint(h)
    const prefix = /^\d{1,2}$/.test(prefixStr || '') ? Number(prefixStr) : NaN
    if (netInt !== null && hostInt !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0
      return ((hostInt & mask) >>> 0) === ((netInt & mask) >>> 0)
    }
  }
  return h === r || h.endsWith(`.${r}`)
}

function getEffectiveDomainBundles(status) {
  const customRaw = Array.isArray(status?.customSiteBundles) ? status.customSiteBundles : []
  const custom = customRaw
    .filter((b) => b && b.presetId && Array.isArray(b.domains) && b.domains.length > 0)
    .map((b) => ({
      presetId: String(b.presetId),
      name: String(b.nameZh || b.name || b.presetId),
      nameEn: String(b.nameEn || b.nameZh || b.name || b.presetId),
      domains: b.domains.map((d) => String(d).trim().toLowerCase()).filter(Boolean),
      isCustom: true,
    }))
    .filter((b) => b.domains.length > 0)
  return [...custom, ...BUILTIN_DOMAIN_BUNDLES]
}

function bundleDisplayName(bundle) {
  if (!bundle) return ''
  return IS_EN && bundle.nameEn ? bundle.nameEn : bundle.name
}

function findBundleForDomain(host, status) {
  if (!host) return null
  const pb = typeof globalThis !== 'undefined' ? globalThis.AnchorPacBuilder : null
  const specScore = (raw) => {
    if (pb?.ruleSpecificity) {
      const [k, p, l] = pb.ruleSpecificity(raw)
      return k * 1_000_000 + p * 1_000 + l
    }
    const clean = String(raw || '').trim().replace(/^\*\./, '').replace(/^\.+|\.+$/g, '').toLowerCase()
    if (!clean) return 0
    if (parseIpv4Uint(clean) !== null) return 3_128_000 + clean.length
    if (clean.includes('/')) {
      const pref = Number(clean.split('/')[1] || 0)
      return 2_000_000 + pref * 1_000 + clean.length
    }
    return 1_000_000 + clean.split('.').length * 1_000 + clean.length
  }
  let best = null
  let bestScore = -1
  for (const b of getEffectiveDomainBundles(status)) {
    let bundleMax = -1
    for (const d of b.domains) {
      if (domainMatches(host, d)) {
        const sc = specScore(d)
        if (sc > bundleMax) bundleMax = sc
      }
    }
    if (bundleMax < 0) continue
    const finalScore = bundleMax + (b.isCustom ? 1 : 0)
    if (finalScore > bestScore) {
      bestScore = finalScore
      best = b
    }
  }
  return best
}

function showMsg(text, isErr = false) {
  const el = $('msg')
  el.textContent = text
  el.className = isErr ? 'msg err' : 'msg'
}

function clearMsg() {
  const el = $('msg')
  if (!el) return
  el.textContent = ''
  el.className = 'msg hidden'
}

function isEnglishUi() {
  const raw =
    (typeof chrome !== 'undefined' && chrome.i18n?.getUILanguage?.()) ||
    (typeof navigator !== 'undefined' && navigator.language) ||
    'zh-CN'
  return !String(raw).toLowerCase().startsWith('zh')
}

const IS_EN = isEnglishUi()

function applyStaticLocale() {
  if (!IS_EN) return
  document.documentElement.lang = 'en'
  document.title = 'AnchorIP Studio Browser Helper'
  const setText = (id, text) => {
    const el = $(id)
    if (el) el.textContent = text
  }
  const setHtml = (id, html) => {
    const el = $(id)
    if (el) el.innerHTML = html
  }
  setText('onboard-pill', 'Desktop Companion')
  setText('onboard-title', 'Pair with Local AnchorIP Studio')
  setHtml(
    'onboard-desc',
    'Talks only to local loopback <code>127.0.0.1</code> to bind fixed residential IP PAC rules, lock WebRTC leaks, and detect proxy conflicts — zero browsing telemetry.',
  )
  setHtml('step-1', 'Launch the free open-source <strong>AnchorIP Studio</strong> desktop app (v1.3.5+)')
  setHtml('step-2', 'Click <strong>Connect Local AnchorIP Studio</strong> below and confirm the 4-digit code in the desktop app')
  setHtml('step-3', 'Or expand manual mode to paste <code>18199:ast_...</code> from <strong>Settings → Browser Extension</strong>')
  setText('one-click-pair', '⚡ Connect Local AnchorIP Studio')
  setText('pair-confirm-label', 'Confirm this 4-digit code in the desktop app and click Allow:')
  setText('manual-pair-summary', 'Or paste pairing code manually (Settings → Browser Extension)')
  setText('pair-label', 'Pairing Code (port:token)')
  setText('pair-save', 'Pair')
  setText('offline-lock-label', 'Desktop offline anti-leak lock (block sensitive sites)')
  setText('retry-connect', 'Retry Local Connection')
  setText('download-studio', 'Download Desktop App (anchor-ip.cc) ↗')
  setText('verdict-label', 'Active Tab Routing Verdict')
  setText('bind-label', 'Route Active Website Through a Fixed IP')
  setText('bind-btn', 'Subdomain Only')
  setText('unbind-btn', 'Unbind')
  setText('temp-route-btn', '⏱ 15-Min Temp Route')
  setText('direct-root-btn', '⚡ Physical Direct')
  setText('temp-clear-btn', 'Clear Temp')
  setText('sniff-title', 'Page Subdomain Leak Sniffer')
  setText('sniff-summary', 'Analyzes third-party hosts on the active tab locally on click. Never auto-uploads.')
  setText('sniff-unbound-head', 'Not Routed via Fixed IP (Direct / Default)')
  setText('sniff-bound-head', 'Companion Hosts on Fixed IP')
  setText('suggest-title', 'Confirm Public Rule Suggestion (Reviewed Before Release)')
  setText('suggest-sub', 'Only sends these 2 public fields — zero browsing history, device ID, or IP:')
  setText('suggest-cancel', 'Cancel')
  setText('suggest-submit', 'Submit')
  setText('check-btn', 'Verify Live Exit ↗')
  setText('foot-note', 'Local PAC synthesis · Zero OS proxy hijack')
  setText('privacy-link', 'Privacy')
  setText('reset-pair', 'Re-pair')
}

function notifyBackground(type, extra = {}) {
  try {
    chrome.runtime.sendMessage({ type, ...extra }, () => {
      void chrome.runtime.lastError
    })
  } catch {
    // Ignore when service worker inactive
  }
}

async function getProxySovereignty() {
  if (!chrome.proxy?.settings?.get) {
    return { levelOfControl: 'unknown', ownedByUs: false, hijackedByOther: false }
  }
  return new Promise((resolve) => {
    chrome.proxy.settings.get({ incognito: false }, (details) => {
      if (chrome.runtime.lastError || !details) {
        resolve({ levelOfControl: 'unknown', ownedByUs: false, hijackedByOther: false })
        return
      }
      const loc = details.levelOfControl || 'unknown'
      resolve({
        levelOfControl: loc,
        ownedByUs: loc === 'controlled_by_this_extension',
        hijackedByOther: loc === 'controlled_by_other_extensions' || loc === 'not_controllable',
      })
    })
  })
}

async function getWebrtcPolicy() {
  if (!chrome.privacy?.network?.webRTCIPHandlingPolicy?.get) {
    return { value: null, hijacked: false, ownedByUs: false }
  }
  return new Promise((resolve) => {
    chrome.privacy.network.webRTCIPHandlingPolicy.get({}, (details) => {
      if (chrome.runtime.lastError || !details) {
        resolve({ value: null, hijacked: false, ownedByUs: false })
        return
      }
      const loc = details.levelOfControl || 'unknown'
      resolve({
        value: details.value || null,
        ownedByUs: loc === 'controlled_by_this_extension',
        hijacked: loc === 'controlled_by_other_extensions' || loc === 'not_controllable',
      })
    })
  })
}

function formatProbeAge(probe) {
  if (!probe) return IS_EN ? 'unverified' : '未体检'
  const raw = probe.sentinelCheckedAt || probe.probedAt
  const ts = raw ? Date.parse(raw) : NaN
  if (!Number.isFinite(ts)) return IS_EN ? 'unverified' : '未体检'
  const secs = Math.max(0, Math.floor((Date.now() - ts) / 1000))
  if (secs < 60) return IS_EN ? `verified ${secs}s ago` : `${secs}秒前核验`
  if (secs < 3600) {
    const mins = Math.floor(secs / 60)
    return IS_EN ? `verified ${mins}m ago` : `${mins}分钟前核验`
  }
  const hrs = Math.floor(secs / 3600)
  return IS_EN ? `${hrs}h ago (stale)` : `${hrs}小时前（待复核）`
}

async function loadStorage() {
  const res = await chrome.storage.local.get([
    'studioPort',
    'studioToken',
    'pacEnabled',
    'offlineFailClosed',
  ])
  cfg.port = Number(res.studioPort) || 18199
  cfg.token = res.studioToken || ''
  cfg.pacEnabled = Boolean(res.pacEnabled)
  cfg.offlineFailClosed = res.offlineFailClosed !== false
}

async function apiFetch(path, options = {}) {
  const res = await fetch(`http://127.0.0.1:${cfg.port}${path}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${cfg.token}`,
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const err = new Error(data.message || data.error || `HTTP ${res.status}`)
    err.status = res.status
    throw err
  }
  return data
}

function buildLocalPac(status) {
  const builder = typeof globalThis !== 'undefined' ? globalThis.AnchorPacBuilder : null
  if (!builder) {
    throw new Error(IS_EN ? 'Local PAC builder unavailable' : '本地 PAC 生成器未加载')
  }
  return builder.buildLocalPacFromStatus(status)
}

function sanitizeStatus(rawStatus) {
  const builder = typeof globalThis !== 'undefined' ? globalThis.AnchorPacBuilder : null
  return builder ? builder.stripRemotePacFields(rawStatus) : rawStatus
}

async function syncAndApplyLocalPac(enablePac = true) {
  const rawStatus = await apiFetch('/api/v1/status')
  const safeStatus = sanitizeStatus(rawStatus)
  latestStatus = safeStatus
  if (enablePac) {
    const localPac = buildLocalPac(safeStatus)
    await applyChromePac(localPac.pacScript, localPac.pacHash)
  } else {
    notifyBackground('SYNC_NOW')
  }
  return safeStatus
}

async function applyChromePac(pacScript, pacHash) {
  if (!chrome.proxy?.settings) return
  await new Promise((resolve, reject) => {
    chrome.proxy.settings.set(
      { value: { mode: 'pac_script', pacScript: { data: pacScript } }, scope: 'regular' },
      () => (chrome.runtime.lastError ? reject(chrome.runtime.lastError) : resolve()),
    )
  })
  cfg.pacEnabled = true
  await chrome.storage.local.set({
    pacEnabled: true,
    ...(pacHash ? { lastPacHash: pacHash } : {}),
  })
  updatePacBadge()
  notifyBackground('SYNC_NOW')
  const sov = await getProxySovereignty()
  if (sov.hijackedByOther) {
    void refreshAll()
    throw new Error(
      IS_EN
        ? 'Proxy settings are controlled by another extension or policy. Disable conflicting proxy extensions first.'
        : '代理控制权正被其他扩展（如 SwitchyOmega）或系统策略占用，请先停用冲突扩展！',
    )
  }
}

async function clearChromePac() {
  if (!chrome.proxy?.settings) return
  await new Promise((resolve) => {
    chrome.proxy.settings.clear({ scope: 'regular' }, () => resolve())
  })
  cfg.pacEnabled = false
  await chrome.storage.local.set({ pacEnabled: false })
  updatePacBadge()
  notifyBackground('UPDATE_BADGE')
}

function updatePacBadge() {
  const b = $('pac-badge')
  const toggle = $('pac-toggle')
  if (cfg.pacEnabled) {
    b.textContent = IS_EN ? 'PAC Active' : 'PAC 自动同步中'
    b.className = 'badge on'
    toggle.textContent = IS_EN ? 'Pause PAC Routing' : '停用 PAC 分流'
  } else {
    b.textContent = IS_EN ? 'PAC Off' : 'PAC 未启用'
    b.className = 'badge'
    toggle.textContent = IS_EN ? 'Enable PAC Routing' : '启用 PAC 自动分流'
  }
}

async function refreshAll() {
  const version = ++refreshVersion
  const unbindBtn = $('unbind-btn')
  unbindBtn.disabled = true
  unbindBtn.title = ''
  currentMatchedRule = null
  currentTempPattern = null
  $('temp-clear-btn')?.classList.add('hidden')
  updatePacBadge()
  const offlineBanner = $('offline-banner')
  const retryBtn = $('retry-connect')
  if (!cfg.token) {
    $('pair-box').classList.remove('hidden')
    $('main-box').classList.add('hidden')
    offlineBanner?.classList.add('hidden')
    retryBtn?.classList.add('hidden')
    $('status-sub').textContent = IS_EN ? 'Ready to pair with desktop app' : '等待与本地桌面端配对'
    return
  }

  try {
    const [tabs, rawStatus, sovereignty, webrtcVal] = await Promise.all([
      chrome.tabs.query({ active: true, currentWindow: true }),
      apiFetch('/api/v1/status'),
      getProxySovereignty(),
      getWebrtcPolicy(),
    ])
    if (version !== refreshVersion) return
    const status = sanitizeStatus(rawStatus)
    latestStatus = status
    offlineBanner?.classList.add('hidden')
    retryBtn?.classList.add('hidden')
    const activeLines = (status.lines || []).filter((l) => !l.standby && l.localPort > 0)
    await chrome.storage.local.set({
      lastStatus: status,
      proxySovereignty: sovereignty,
      studioOnline: true,
    })
    if (version !== refreshVersion) return
    $('pair-box').classList.add('hidden')
    $('main-box').classList.remove('hidden')
    $('status-sub').textContent = IS_EN
      ? `Connected Studio v${status.version} · ${activeLines.length} lines`
      : `已连接 Studio v${status.version} · ${activeLines.length} 条专线`

    const sovPill = $('sovereignty-pill')
    if (sovPill) {
      if (sovereignty.hijackedByOther) {
        sovPill.textContent = IS_EN
          ? '🔴 Proxy hijacked by another extension!'
          : '🔴 代理权被其他扩展抢占！'
      } else if (cfg.pacEnabled && sovereignty.ownedByUs) {
        sovPill.textContent = IS_EN
          ? '🛡️ Proxy Control: AnchorIP Exclusive'
          : '🛡️ 代理控制权：AnchorIP 独占'
      } else {
        sovPill.textContent = IS_EN
          ? '⚪ Proxy Control: Enable PAC'
          : '⚪ 代理控制权：待启用 PAC'
      }
    }

    const webrtcBtn = $('webrtc-toggle')
    if (webrtcBtn) {
      const locked = webrtcVal?.value === 'disable_non_proxied_udp' && !webrtcVal?.hijacked
      webrtcBtn.dataset.locked = locked ? '1' : '0'
      webrtcBtn.textContent = webrtcVal?.hijacked
        ? IS_EN
          ? '🔴 WebRTC locked by another extension'
          : '🔴 WebRTC 被其他扩展占用'
        : locked
          ? IS_EN
            ? '🛡️ WebRTC Guard: Locked'
            : '🛡️ WebRTC 防漏：已锁'
          : IS_EN
            ? '⚠️ Enable WebRTC Guard'
            : '⚠️ 开启 WebRTC 防漏'
    }

    const activeUrl = tabs?.[0]?.url || ''
    currentDomain = extractWebHostname(activeUrl)
    currentRootDomain = extractRootDomain(currentDomain)
    $('cur-domain').textContent = currentDomain || (IS_EN ? 'Browser page' : '非网页标签')

    const rootBtn = $('bind-root-btn')
    const subBtn = $('bind-btn')
    rootBtn.disabled = !currentDomain
    subBtn.disabled = !currentDomain
    if (currentRootDomain && currentRootDomain !== currentDomain) {
      rootBtn.textContent = IS_EN
        ? `Route site (*.${currentRootDomain})`
        : `整站走固定 IP (*.${currentRootDomain})`
      subBtn.classList.remove('hidden')
    } else {
      rootBtn.textContent = IS_EN ? 'Route this site to fixed IP' : '当前网站走此固定 IP'
      subBtn.classList.add('hidden')
    }

    currentBundle = findBundleForDomain(currentDomain, status)
    const bundleBtn = $('bundle-btn')
    if (currentBundle && currentBundle.domains.length > 1) {
      const label = bundleDisplayName(currentBundle)
      bundleBtn.textContent = IS_EN
        ? `Bind bundle "${label}" (${currentBundle.domains.length} domains)`
        : `一键绑定「${label}」(${currentBundle.domains.length} 个关联域名)`
      bundleBtn.classList.remove('hidden')
    } else {
      bundleBtn.classList.add('hidden')
    }

    const select = $('line-select')
    select.innerHTML = ''
    if (activeLines.length === 0) {
      const placeholder = document.createElement('option')
      placeholder.value = ''
      placeholder.textContent = IS_EN ? 'No active fixed lines' : '暂无可用固定专线'
      select.appendChild(placeholder)
    } else {
      for (const line of activeLines) {
        const probe = status.probes?.[line.id]
        const opt = document.createElement('option')
        opt.value = line.id
        opt.textContent = `${line.name} (:${line.localPort})${!line.enabled ? (IS_EN ? ' [Disabled]' : ' [已禁用]') : ''}${probe?.exitIp ? ` · ${probe.exitIp} (${probe.grade})` : ''}`
        select.appendChild(opt)
      }
    }

    const lockAlert = $('lock-alert')
    const verdictCard = $('verdict-card')
    lockAlert.classList.add('hidden')
    verdictCard.className = 'card verdict-neutral'

    if (!currentDomain) {
      $('cur-match').textContent = IS_EN
        ? '⚪ Built-in browser or loopback page (not proxied)'
        : '⚪ 当前为浏览器内置页或本地回环页（不走外部代理）'
      if ($('cur-attribution')) $('cur-attribution').textContent = ''
      $('cur-observe').textContent = ''
    } else {
      const since = Date.now() - globalThis.AnchorPacBuilder.OBSERVE_WINDOW_MS
      const obs = await apiFetch(`/api/v1/observe?domain=${encodeURIComponent(currentDomain)}&since=${since}&routeHits=1`)
      if (version !== refreshVersion) return
      currentTempPattern = obs.tempOverride?.pattern || null
      currentMatchedRule = !currentTempPattern && !obs.bypassedBy ? obs.matchedRule : null
      unbindBtn.disabled = !(currentMatchedRule?.id && currentMatchedRule.lineId && currentMatchedRule.domain)
      if (!unbindBtn.disabled) unbindBtn.title = currentMatchedRule.domain
      const matched = obs.tempOverride
        ? { domain: obs.tempOverride.pattern, lineId: obs.tempOverride.lineId, isTemp: true, expiresAt: obs.tempOverride.expiresAt }
        : obs.matchedRule
      const hitCount = globalThis.AnchorPacBuilder.recentRouteHitCount(obs, currentDomain, matched?.lineId)
      const hitLineName = obs.ruleAttribution?.lineName || activeLines.find((l) => l.id === matched?.lineId)?.name || matched?.lineId
      const attrEl = $('cur-attribution')
      const tempClearBtn = $('temp-clear-btn')
      if (tempClearBtn) {
        if (obs.tempOverride) tempClearBtn.classList.remove('hidden')
        else tempClearBtn.classList.add('hidden')
      }
      if (attrEl && obs.ruleAttribution) {
        const a = obs.ruleAttribution
        if (a.source === 'temp_override') {
          const leftMins = a.expiresAt ? Math.max(1, Math.ceil((Date.parse(a.expiresAt) - Date.now()) / 60000)) : 15
          attrEl.textContent = IS_EN
            ? `Rule: ⏱ 15m temp route (${a.ruleDomain} → ${a.lineName || a.lineId}, ~${leftMins}m left)`
            : `规则归因：⏱ 15分钟临时试走 (${a.ruleDomain} → ${a.lineName || a.lineId}，剩余约 ${leftMins} 分钟)`
        } else if (a.source === 'physical_direct') {
          attrEl.textContent = IS_EN
            ? `Rule: 🏠 Physical NIC Direct (${a.ruleDomain})`
            : `规则归因：🏠 物理网卡真直连 (${a.ruleDomain})`
        } else if (a.source === 'bypass') {
          attrEl.textContent = IS_EN
            ? `Rule: ⚡ Direct bypass (${a.ruleDomain})`
            : `规则归因：⚡ 省流排除直连 (${a.ruleDomain})`
        } else if (a.source === 'pac_rule') {
          attrEl.textContent = IS_EN
            ? `Rule: 📌 Permanent PAC rule (${a.ruleDomain} → ${a.lineName || a.lineId})`
            : `规则归因：📌 永久 PAC 规则 (${a.ruleDomain} → ${a.lineName || a.lineId})`
        } else {
          attrEl.textContent = IS_EN
            ? 'Rule: Unmatched (default network)'
            : '规则归因：默认未命中（沿用当前网络）'
        }
      }
      const directRootBtn = $('direct-root-btn')
      if (directRootBtn) {
        const directTarget = currentRootDomain || currentDomain
        const isDirectActive =
          Boolean(directTarget) &&
          Array.isArray(status.directDomains) &&
          status.directDomains.some((d) => domainMatches(directTarget, d))
        directRootBtn.textContent = isDirectActive
          ? (IS_EN ? '✓ Physical Direct (Remove)' : '✓ 已设真直连（点击取消）')
          : (IS_EN ? '⚡ Physical Direct' : '⚡ 设物理直连')
        directRootBtn.classList.toggle('active', isDirectActive)
        directRootBtn.title = isDirectActive
          ? (IS_EN ? 'Click to remove from Physical NIC Direct' : '点击从物理网卡真直连列表中移除')
          : (IS_EN ? 'Pin to Physical NIC Direct (bypass TUN / Fake-IP)' : '加入物理网卡真直连（绕过 TUN / Fake-IP）')
      }
      if (cfg.pacEnabled && sovereignty.hijackedByOther) {
        verdictCard.className = 'card verdict-err'
        $('cur-match').textContent = IS_EN
          ? '🔴 Proxy controlled by another extension (not on fixed IP!)'
          : '🔴 代理控制权被其他扩展抢占（当前未走固定 IP！）'
        lockAlert.textContent = IS_EN
          ? '🔴 Warning: Another proxy extension or policy controls browser proxy settings. Disable conflicting extensions and re-enable PAC.'
          : '🔴 严重警告：检测到 SwitchyOmega / ZeroOmega / 其他代理扩展或系统策略接管了浏览器代理设置，AnchorIP PAC 当前无法生效！请停用冲突的代理扩展后重新启用。'
        lockAlert.classList.remove('hidden')
      } else if (obs.customDirectMatched && !obs.tempOverride) {
        if (obs.overriddenPacRule) {
          verdictCard.className = 'card verdict-warn'
          $('cur-match').textContent = IS_EN
            ? `⚠️ Direct override: forced DIRECT by ${obs.customDirectMatched}`
            : `⚠️ 直连覆盖：已被自定义真直连 (${obs.customDirectMatched}) 覆盖固定 IP`
          lockAlert.textContent = IS_EN
            ? `⚠️ Custom direct rule "${obs.customDirectMatched}" overrides fixed-IP rule "${obs.overriddenPacRule.domain}". Click Bind Fixed IP below to clear an exact override.`
            : `⚠️ 当前域名虽有固定 IP 规则「${obs.overriddenPacRule.domain}」，但被自定义直连规则「${obs.customDirectMatched}」覆盖（未走固定 IP）！重新点击「绑定固定 IP」可自动清除同名直连覆盖。`
          lockAlert.classList.remove('hidden')
        } else if (obs.physicalDirectActive) {
          verdictCard.className = 'card verdict-ok'
          $('cur-match').textContent = IS_EN
            ? `🏠 Physical NIC Direct (${obs.customDirectMatched}) — bypasses TUN / Fake-IP`
            : `🏠 物理网卡真直连（命中 ${obs.customDirectMatched} · 经智能总口绕过 TUN / Fake-IP）`
        } else {
          verdictCard.className = 'card verdict-warn'
          $('cur-match').textContent = IS_EN
            ? `⚠️ Plain DIRECT (${obs.customDirectMatched}) — Smart Router offline / TUN-bypass off`
            : `⚠️ 普通直连（${obs.customDirectMatched} · 智能总口未开启，未穿透 TUN / Fake-IP）`
          lockAlert.textContent = IS_EN
            ? 'Smart Router is offline or TUN bypass is disabled in AnchorIP Studio, so this rule uses plain browser DIRECT and may still traverse TUN adapters.'
            : '当前智能总口未监听或已关闭「穿透 TUN / Fake-IP」，浏览器仅执行普通 DIRECT，仍可能被 Clash TUN 虚拟网卡接管。'
          lockAlert.classList.remove('hidden')
        }
      } else if (obs.bypassedBy && !obs.tempOverride) {
        verdictCard.className = 'card verdict-warn'
        if (obs.overriddenPacRule) {
          $('cur-match').textContent = IS_EN
            ? `⚠️ Bypass override: forced DIRECT by ${obs.bypassedBy}`
            : `⚠️ 直连覆盖：已被省流规则 (${obs.bypassedBy}) 置顶改为直连`
          lockAlert.textContent = IS_EN
            ? `⚠️ This host matches bypass rule "${obs.bypassedBy}", overriding its fixed-IP rule to DIRECT.`
            : `⚠️ 当前域名虽在分流名单中，但命中了省流排除规则「${obs.bypassedBy}」，已优先直连（未走固定 IP）！如需走固定出口，请在客户端将其移出省流排除。`
          lockAlert.classList.remove('hidden')
        } else {
          $('cur-match').textContent = IS_EN
            ? `🟠 Data-saver DIRECT bypass (${obs.bypassedBy})`
            : `🟠 省流直连中（命中排除规则 ${obs.bypassedBy}）`
        }
      } else if (matched) {
        const line = activeLines.find((l) => l.id === matched.lineId)
        const probe = line ? status.probes?.[line.id] : null
        const snap = line ? (status.snapshots || []).find((s) => s.lineId === line.id) : null
        const probeRawTs = probe?.sentinelCheckedAt || probe?.probedAt
        const ageSecs = probeRawTs ? Math.max(0, Math.floor((Date.now() - Date.parse(probeRawTs)) / 1000)) : Infinity
        if (line) select.value = matched.lineId
        if (snap?.gateState === 'pausedByLock') {
          verdictCard.className = 'card verdict-err'
          $('cur-match').textContent = IS_EN
            ? `🔴 Drift lock blocked: ${line?.name || ''}`
            : `🔴 已触发防漂移断网拦截：${line?.name || ''}`
          lockAlert.textContent = IS_EN
            ? `🔴 Line "${line?.name || ''}" is paused by drift lock (Fail-Closed). Confirm exit swap in AnchorIP Studio to resume.`
            : `🔴 专线「${line?.name || ''}」已触发防漂移物理熔断，已拦截流量！请在 AnchorIP Studio 确认更换出口后恢复。`
          lockAlert.classList.remove('hidden')
        } else if (snap?.gateState === 'verifying') {
          verdictCard.className = 'card verdict-warn'
          $('cur-match').textContent = IS_EN
            ? `🟡 Verifying exit before opening gate: ${line?.name || ''}`
            : `🟡 零真空复核中（放行前核验出口一致性）：${line?.name || ''}`
          lockAlert.textContent = IS_EN
            ? `🟡 Line "${line?.name || ''}" is verifying exit consistency; connections held briefly.`
            : `🟡 专线「${line?.name || ''}」正在开机/唤醒复核中，核验通过前暂不放行连接（约 1~2 秒）。`
          lockAlert.classList.remove('hidden')
        } else if (!line || !line.enabled || !snap?.listening) {
          verdictCard.className = 'card verdict-err'
          $('cur-match').textContent = IS_EN
            ? '🔴 Bound line unavailable (Fail-Closed :9)'
            : `🔴 绑定专线未启用（防漏阻断中）`
          lockAlert.textContent = IS_EN
            ? `🔴 Bound line "${line?.name || 'deleted'}" is unavailable — direct fallback blocked.`
            : `🔴 绑定的专线「${line?.name || '已删除'}」当前未启用，已按防漏策略阻断直连！请改绑可用专线或在客户端启用。`
          lockAlert.classList.remove('hidden')
        } else if (snap?.gateState === 'pausedManual') {
          verdictCard.className = 'card verdict-warn'
          $('cur-match').textContent = IS_EN
            ? `🟠 Line "${line.name}" manually paused`
            : `🟠 专线「${line.name}」手动暂停中`
          lockAlert.textContent = IS_EN
            ? `🟠 Line "${line.name}" is paused manually — connections blocked.`
            : `🟠 专线「${line.name}」当前处于手动暂停状态，已阻断连接。`
          lockAlert.classList.remove('hidden')
        } else if (!cfg.pacEnabled || !sovereignty.ownedByUs) {
          verdictCard.className = 'card verdict-warn'
          $('cur-match').textContent = IS_EN
            ? `⚠️ Bound to "${line.name}", but PAC switch below is Off`
            : `⚠️ 已绑定「${line.name}」，但尚未开启下方 PAC 分流开关！`
        } else if (probe?.rotationDetected) {
          verdictCard.className = 'card verdict-err'
          $('cur-match').textContent = IS_EN
            ? `🔴 Rotating exit suspected: ${probe.exitIp || ''} · ${line.name}`
            : `🔴 疑似伪静态/轮换出口：${probe.exitIp || ''} · ${line.name}`
          lockAlert.textContent = IS_EN
            ? '🔴 Multiple exit IPs detected on double-check — avoid using for sensitive accounts!'
            : `🔴 检测到该线路多源/二次建连吐出多个出口 IP，疑似轮换代理，请勿用于高敏账号！`
          lockAlert.classList.remove('hidden')
        } else if (!probe?.ok || ageSecs > 300) {
          verdictCard.className = 'card verdict-warn'
          $('cur-match').textContent = IS_EN
            ? `🟡 Needs re-verify (${formatProbeAge(probe)}): ${probe?.exitIp || line.lockedIp || '—'} · ${line.name}`
            : `🟡 待复核（${formatProbeAge(probe)}）：${probe?.exitIp || line.lockedIp || '—'} · ${line.name}`
        } else if (hitCount > 0) {
          verdictCard.className = 'card verdict-ok'
          $('cur-match').textContent = IS_EN
            ? `🟢 Recent gateway traffic via ${line.name} · ${probe.exitIp || line.lockedIp} [${probe.countryCode || 'IP'}] · ${formatProbeAge(probe)}`
            : `🟢 网关近期命中「${line.name}」· ${probe.exitIp || line.lockedIp} [${probe.countryCode || 'IP'}] · ${formatProbeAge(probe)}`
        } else {
          verdictCard.className = 'card verdict-ok'
          $('cur-match').textContent = IS_EN
            ? `🔵 Rule ready (${formatProbeAge(probe)}): ${probe.exitIp || line.lockedIp} · reload tab to verify`
            : `🔵 规则已就绪（${formatProbeAge(probe)}）：${probe.exitIp || line.lockedIp} · 刷新页面产生实测命中`
        }
      } else {
        $('cur-match').textContent = IS_EN
          ? '⚪ Not bound to a fixed line (default network)'
          : '⚪ 未绑定固定专线（沿用原网络）'
      }
      $('cur-observe').textContent = hitCount
        ? IS_EN
          ? `Last 5 minutes: ${hitCount} connection(s) via ${hitLineName}`
          : `近 5 分钟内有 ${hitCount} 条连接通过 ${hitLineName} 转发`
        : IS_EN
          ? 'Reload this tab to see live requests hit the fixed port.'
          : '刷新网页后这里将实时显示命中该端口的连接数'
    }
    await refreshSubdomainSniffer()
    notifyBackground('UPDATE_BADGE')
  } catch (err) {
    if (version !== refreshVersion) return
    await chrome.storage.local.set({ studioOnline: false })
    notifyBackground('UPDATE_BADGE')
    $('pair-box').classList.remove('hidden')
    $('main-box').classList.add('hidden')
    const isAuthErr = err?.status === 401
    $('status-sub').textContent = isAuthErr
      ? IS_EN
        ? 'Pairing code expired'
        : '配对码已失效'
      : IS_EN
        ? `Desktop app offline (127.0.0.1:${cfg.port})`
        : `桌面端未启动 (127.0.0.1:${cfg.port})`
    if (offlineBanner) {
      offlineBanner.textContent = isAuthErr
        ? IS_EN
          ? 'The saved pairing token was rejected by AnchorIP Studio. Copy the latest pairing code from Settings → Browser Extension and pair again.'
          : '已保存的配对令牌校验未通过，请在桌面端「设置 → 浏览器扩展」复制最新配对码重新配对。'
        : IS_EN
          ? `AnchorIP Studio desktop app is not listening on 127.0.0.1:${cfg.port} yet. Start AnchorIP Studio and click Retry, or download it below.`
          : `本机 127.0.0.1:${cfg.port} 暂未检测到 AnchorIP Studio 运行。请先启动桌面端后点击「重试连接本机」，或点击下方链接免费下载。`
      offlineBanner.classList.remove('hidden')
    }
    if (retryBtn && !isAuthErr) {
      retryBtn.classList.remove('hidden')
    } else if (retryBtn) {
      retryBtn.classList.add('hidden')
    }
  }
}

async function scanActiveTabResourceHosts(tabId) {
  const hosts = new Set()
  if (tabId && currentDomain && chrome.scripting?.executeScript) {
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId },
        func: () => {
          const out = new Set()
          try {
            for (const entry of performance.getEntriesByType('resource')) {
              if (entry?.name) {
                try {
                  const u = new URL(entry.name)
                  if (u.protocol === 'http:' || u.protocol === 'https:') {
                    out.add(u.hostname.toLowerCase())
                  }
                } catch {}
              }
            }
            for (const frame of document.querySelectorAll('iframe[src]')) {
              try {
                const u = new URL(frame.src, location.href)
                if (u.protocol === 'http:' || u.protocol === 'https:') {
                  out.add(u.hostname.toLowerCase())
                }
              } catch {}
            }
          } catch {}
          return Array.from(out)
        },
      })
      for (const item of results || []) {
        if (Array.isArray(item?.result)) {
          for (const h of item.result) {
            const clean = extractWebHostname(`https://${h}`)
            if (clean) hosts.add(clean)
          }
        }
      }
    } catch {
      // Restricted pages (chrome://, Web Store) cannot be scanned; degrade gracefully
    }
  }
  if (tabId) {
    const deep = await new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: 'GET_TAB_SNIFF_HOSTS', tabId }, (res) => {
        if (chrome.runtime.lastError || !res) resolve({ hosts: [], deepActive: false })
        else resolve(res)
      })
    })
    if (currentDomain) {
      for (const h of deep.hosts || []) {
        const clean = extractWebHostname(`https://${String(h).toLowerCase()}`)
        if (clean) hosts.add(clean)
      }
    }
    const deepBtn = $('deep-sniff-btn')
    if (deepBtn) {
      deepBtn.textContent = deep.deepActive
        ? IS_EN
          ? 'Deep Listen: On'
          : '深度监听：开'
        : IS_EN
          ? 'Deep Listen'
          : '深度监听'
      deepBtn.classList.toggle('active-deep', Boolean(deep.deepActive))
    }
  }
  hosts.delete('')
  if (currentDomain) hosts.delete(currentDomain)
  return Array.from(hosts).sort()
}

function openSuggestionConfirm(presetId, host) {
  const rootOrHost = extractRootDomain(host) || host
  pendingSuggestion = { presetId, candidateDomain: rootOrHost }
  $('suggest-preview').textContent = JSON.stringify(pendingSuggestion, null, 2)
  $('suggest-confirm-box').classList.remove('hidden')
}

async function refreshSubdomainSniffer() {
  const toggleBtn = $('sniff-toggle')
  if (toggleBtn) {
    toggleBtn.textContent = cfg.sniffEnabled
      ? IS_EN
        ? 'Scan: On'
        : '扫描：开'
      : IS_EN
        ? 'Scan: Off'
        : '扫描：关'
  }
  const unboundWrap = $('sniff-unbound-wrap')
  const boundWrap = $('sniff-bound-wrap')
  const unboundList = $('sniff-unbound-list')
  const boundList = $('sniff-bound-list')
  const summaryEl = $('sniff-summary')
  $('suggest-confirm-box')?.classList.add('hidden')
  pendingSuggestion = null

  if (!cfg.sniffEnabled) {
    unboundWrap.classList.add('hidden')
    boundWrap.classList.add('hidden')
    summaryEl.textContent = IS_EN
      ? 'Subdomain leak sniffer is paused (local setting).'
      : '已关闭当前页子域名防漏嗅探（纯本地开关）。'
    return
  }

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  currentTabId = tab?.id ?? null
  const hosts = await scanActiveTabResourceHosts(currentTabId)
  if (!hosts.length) {
    unboundWrap.classList.add('hidden')
    boundWrap.classList.add('hidden')
    summaryEl.textContent = IS_EN
      ? 'No third-party companion hosts on this tab.'
      : '当前页暂无第三方伴生域名（或为浏览器内置页面）。'
    return
  }

  const pacRules = Array.isArray(latestStatus?.pacRules) ? latestStatus.pacRules : []
  const boundHosts = []
  const bypassedHosts = []
  const unboundHosts = []
  const directList = Array.isArray(latestStatus?.directDomains) ? latestStatus.directDomains : []
  for (const h of hosts) {
    const tempHit = Boolean(findActiveTempRoute(h, latestStatus))
    const directHit = !tempHit && directList.some((d) => domainMatches(h, d))
    if (directHit || (!tempHit && isBypassedHost(h, latestStatus))) {
      bypassedHosts.push(h)
      continue
    }
    const isBound =
      tempHit ||
      pacRules.some((r) => r.enabled && domainMatches(h, r.domain))
    if (isBound) boundHosts.push(h)
    else unboundHosts.push(h)
  }

  const bypassSuffix =
    bypassedHosts.length > 0
      ? IS_EN
        ? ` · ${bypassedHosts.length} direct bypass`
        : ` · ${bypassedHosts.length} 个省流直连`
      : ''
  summaryEl.textContent = IS_EN
    ? `Found ${hosts.length} companion host(s): ${boundHosts.length} fixed IP · ${unboundHosts.length} unbound${bypassSuffix}.`
    : `共发现 ${hosts.length} 个伴生域：${boundHosts.length} 个已走固定 IP · ${unboundHosts.length} 个未绑定${bypassSuffix}。`
  const canSuggest = Boolean(
    currentBundle?.presetId && !currentBundle.isCustom && latestStatus?.ruleSuggestionsEnabled !== false,
  )

  unboundList.innerHTML = ''
  if (unboundHosts.length > 0) {
    unboundWrap.classList.remove('hidden')
    for (const h of unboundHosts.slice(0, 24)) {
      const row = document.createElement('div')
      row.className = 'sniff-row'

      const label = document.createElement('span')
      label.className = 'sniff-host'
      label.textContent = h
      label.title = h

      const actions = document.createElement('div')
      actions.className = 'row gap-4'

      const addBtn = document.createElement('button')
      addBtn.className = 'mini-btn'
      addBtn.textContent = IS_EN ? '+ Bind' : '+ 补绑'
      addBtn.title = IS_EN
        ? `Add ${extractRootDomain(h) || h} to the current fixed-IP PAC rules`
        : `将 ${extractRootDomain(h) || h} 加入当前固定 IP 的 PAC 规则`
      addBtn.addEventListener('click', () => {
        void bindTargetDomain(extractRootDomain(h) || h)
      })
      actions.appendChild(addBtn)

      const directBtn = document.createElement('button')
      directBtn.className = 'mini-btn'
      directBtn.textContent = IS_EN ? 'Direct' : '直连'
      directBtn.title = IS_EN
        ? `Pin ${extractRootDomain(h) || h} to Physical NIC Direct (bypasses Clash TUN / Fake-IP)`
        : `将 ${extractRootDomain(h) || h} 设为物理真直连（绕过 Clash TUN / Fake-IP）`
      directBtn.addEventListener('click', () => {
        void pinDirectDomain(extractRootDomain(h) || h)
      })
      actions.appendChild(directBtn)

      if (canSuggest) {
        const sugBtn = document.createElement('button')
        sugBtn.className = 'mini-btn'
        sugBtn.textContent = IS_EN ? 'Suggest' : '贡献规则'
        sugBtn.title = IS_EN
          ? `Submit a public rule suggestion for "${bundleDisplayName(currentBundle)}" (previewed before sending)`
          : `显式提交到「${bundleDisplayName(currentBundle)}」公共规则建议（提交前会先预览确认）`
        sugBtn.addEventListener('click', () => {
          openSuggestionConfirm(currentBundle.presetId, h)
        })
        actions.appendChild(sugBtn)
      }

      row.appendChild(label)
      row.appendChild(actions)
      unboundList.appendChild(row)
    }
  } else {
    unboundWrap.classList.add('hidden')
  }

  boundList.innerHTML = ''
  if (boundHosts.length > 0) {
    boundWrap.classList.remove('hidden')
    for (const h of boundHosts.slice(0, 18)) {
      const row = document.createElement('div')
      row.className = 'sniff-row'
      const label = document.createElement('span')
      label.className = 'sniff-host'
      label.textContent = h
      const tag = document.createElement('span')
      tag.className = 'sniff-tag-ok'
      tag.textContent = IS_EN ? '✓ Fixed IP' : '✓ 固定 IP'
      row.appendChild(label)
      row.appendChild(tag)
      boundList.appendChild(row)
    }
  } else {
    boundWrap.classList.add('hidden')
  }
}

function parsePairingInput(rawInput) {
  const cleaned = String(rawInput || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/^(?:127\.0\.0\.1|localhost):/i, '')
  const sep = cleaned.lastIndexOf(':')
  if (sep < 0) {
    return { port: 18199, token: cleaned }
  }
  const portCandidate = Number(cleaned.slice(0, sep).trim())
  const token = cleaned.slice(sep + 1).trim()
  const port =
    Number.isInteger(portCandidate) && portCandidate > 0 && portCandidate <= 65535
      ? portCandidate
      : 18199
  return { port, token }
}

$('pair-save').addEventListener('click', async () => {
  stopPairPolling()
  $('pair-confirm-box')?.classList.add('hidden')
  const { port, token } = parsePairingInput($('pair-input').value)
  if (!token) {
    return showMsg(
      IS_EN ? 'Enter a valid pairing code (format: 18199:ast_...)' : '请输入有效配对码（格式 18199:ast_...）',
      true,
    )
  }
  cfg.port = port
  cfg.token = token
  await chrome.storage.local.set({ studioPort: cfg.port, studioToken: cfg.token })
  showMsg(IS_EN ? 'Pairing code saved. Connecting locally…' : '已保存配对码，正在同步…')
  notifyBackground('SYNC_NOW')
  await refreshAll()
})

$('retry-connect')?.addEventListener('click', async () => {
  clearMsg()
  showMsg(IS_EN ? 'Retrying local connection to AnchorIP Studio…' : '正在重试连接本机 AnchorIP Studio…')
  await refreshAll()
})

$('download-studio')?.addEventListener('click', () => {
  chrome.tabs.create({
    url: IS_EN ? 'https://anchor-ip.cc/en/download/' : 'https://anchor-ip.cc/download/',
  })
})

$('privacy-link')?.addEventListener('click', () => {
  chrome.tabs.create({
    url: IS_EN
      ? 'https://anchor-ip.cc/en/extension-privacy/'
      : 'https://anchor-ip.cc/extension-privacy/',
  })
})

async function bindTargetDomain(targetDomain) {
  if (!targetDomain) return showMsg(IS_EN ? 'Cannot bind this tab URL' : '当前标签页无法绑定域名', true)
  const lineId = $('line-select').value
  if (!lineId) return showMsg(IS_EN ? 'Add a fixed line in AnchorIP Studio first' : '请先在客户端添加固定专线', true)
  try {
    const res = await apiFetch('/api/v1/pac-rules', {
      method: 'POST',
      body: JSON.stringify({ domain: targetDomain, lineId }),
    })
    await syncAndApplyLocalPac(true)
    const cleared = Array.isArray(res?.clearedOverrides) ? res.clearedOverrides : []
    const childConflicts = Array.isArray(res?.childDirectConflicts) ? res.childDirectConflicts : []
    let msg = IS_EN
      ? `✅ Bound ${targetDomain} to fixed IP & synced local PAC. Reload tab to verify.`
      : `✅ 已将 ${targetDomain} 绑定至固定 IP 并本地同步 PAC，刷新网页即可走固定出口`
    if (cleared.length > 0) {
      msg += IS_EN
        ? ` (cleared direct/bypass override: ${cleared.join(', ')})`
        : `（已自动清除直连/省流覆盖：${cleared.join(', ')}）`
    }
    if (childConflicts.length > 0) {
      msg += IS_EN
        ? ` ⚠️ Child direct rules still active: ${childConflicts.join(', ')}`
        : ` ⚠️ 注意：以下子域直连规则仍优先生效：${childConflicts.join(', ')}`
    }
    showMsg(msg, childConflicts.length > 0)
    await refreshAll()
  } catch (err) {
    showMsg(err.message, true)
  }
}

async function pinDirectDomain(target) {
  if (!target) return showMsg(IS_EN ? 'Cannot set direct rule for this tab' : '当前标签页无法设为物理直连', true)
  try {
    const existing = Array.isArray(latestStatus?.directDomains) ? latestStatus.directDomains : []
    const matchedEntry = existing.find((d) => domainMatches(target, d))
    if (matchedEntry) {
      await apiFetch(`/api/v1/direct-domains?domain=${encodeURIComponent(matchedEntry)}`, {
        method: 'DELETE',
      })
      await syncAndApplyLocalPac(true)
      showMsg(
        IS_EN
          ? `Removed ${matchedEntry} from Physical NIC Direct.`
          : `已将 ${matchedEntry} 移出物理真直连列表`,
      )
    } else {
      await apiFetch('/api/v1/direct-domains', {
        method: 'POST',
        body: JSON.stringify({ domain: target }),
      })
      await syncAndApplyLocalPac(true)
      showMsg(
        IS_EN
          ? `⚡ ${target} pinned to Physical NIC Direct (bypasses TUN / Fake-IP).`
          : `⚡ 已将 ${target} 设为物理网卡真直连（绕过 Clash TUN / Fake-IP）`,
      )
    }
    await refreshAll()
  } catch (err) {
    showMsg(err.message, true)
  }
}

$('bind-root-btn').addEventListener('click', () => {
  void bindTargetDomain(currentRootDomain || currentDomain)
})

$('direct-root-btn')?.addEventListener('click', () => {
  void pinDirectDomain(currentRootDomain || currentDomain)
})

$('bind-btn').addEventListener('click', () => {
  void bindTargetDomain(currentDomain)
})

$('temp-route-btn')?.addEventListener('click', async () => {
  const target = currentRootDomain || currentDomain
  if (!target) return showMsg(IS_EN ? 'Cannot temp-route this tab URL' : '当前标签页无法临时试走', true)
  const lineId = $('line-select').value
  if (!lineId) return showMsg(IS_EN ? 'Add a fixed line in AnchorIP Studio first' : '请先在客户端添加固定专线', true)
  try {
    await apiFetch('/api/v1/temp-route', {
      method: 'POST',
      body: JSON.stringify({ domain: target, lineId, ttlMins: 15 }),
    })
    await syncAndApplyLocalPac(true)
    showMsg(
      IS_EN
        ? `⏱ Enabled 15-min temp route for ${target} (in-memory only, auto-reverts).`
        : `⏱ 已为 ${target} 开启 15 分钟临时试走（不写入永久规则，到期自动恢复）`,
    )
    await refreshAll()
  } catch (err) {
    showMsg(err.message, true)
  }
})

$('temp-clear-btn')?.addEventListener('click', async () => {
  const target = currentTempPattern
  if (!target) return
  try {
    await apiFetch(`/api/v1/temp-route?domain=${encodeURIComponent(target)}`, {
      method: 'DELETE',
    })
    await syncAndApplyLocalPac(cfg.pacEnabled)
    showMsg(IS_EN ? `Cleared temp route for ${target}` : `已取消 ${target} 的临时试走覆盖`)
    await refreshAll()
  } catch (err) {
    showMsg(err.message, true)
  }
})

$('bundle-btn').addEventListener('click', async () => {
  if (!currentBundle) return
  const lineId = $('line-select').value
  if (!lineId) return showMsg(IS_EN ? 'Add a fixed line in AnchorIP Studio first' : '请先在客户端添加固定专线', true)
  try {
    const res = await apiFetch('/api/v1/pac-rules/batch', {
      method: 'POST',
      body: JSON.stringify({
        domains: currentBundle.domains,
        lineId,
        note: bundleDisplayName(currentBundle),
        presetId: currentBundle.presetId || undefined,
      }),
    })
    await syncAndApplyLocalPac(true)
    showMsg(
      IS_EN
        ? `Bound ${res.appliedCount} companion rules for "${bundleDisplayName(currentBundle)}".`
        : `已一键绑定「${bundleDisplayName(currentBundle)}」共 ${res.appliedCount} 个关联域名，登录与 API 出口一致`,
    )
    await refreshAll()
  } catch (err) {
    showMsg(err.message, true)
  }
})

$('unbind-btn').addEventListener('click', async () => {
  const rule = currentMatchedRule
  if (!rule?.id || !rule.lineId || !rule.domain || currentTempPattern) return
  try {
    // Related domains can be independently bound. Only remove the exact rule shown in this popup.
    const query = new URLSearchParams({ ruleId: rule.id, lineId: rule.lineId, domain: rule.domain })
    await apiFetch(`/api/v1/pac-rules?${query}`, {
      method: 'DELETE',
    })
    await syncAndApplyLocalPac(cfg.pacEnabled)
    showMsg(IS_EN ? `Unbound ${rule.domain}` : `已解绑 ${rule.domain}`)
    await refreshAll()
  } catch (err) {
    if (err.status === 409) {
      await refreshAll()
      showMsg(IS_EN ? 'The rule changed. Review the updated binding.' : '规则已变更，请核对最新绑定。', true)
    } else {
      showMsg(err.message, true)
    }
  }
})

$('pac-toggle').addEventListener('click', async () => {
  try {
    if (cfg.pacEnabled) {
      await clearChromePac()
      showMsg(
        IS_EN
          ? 'PAC routing paused. Browser proxy settings restored.'
          : '已停用 PAC 自动分流，恢复浏览器原有代理设置',
      )
    } else if (latestStatus) {
      const localPac = buildLocalPac(latestStatus)
      await applyChromePac(localPac.pacScript, localPac.pacHash)
      showMsg(
        IS_EN
          ? 'Local PAC routing enabled (auto-syncs every minute).'
          : '已本地生成并启用 PAC 自动分流（后续变更每分钟自动同步）',
      )
    } else {
      await syncAndApplyLocalPac(true)
      showMsg(
        IS_EN
          ? 'Local PAC routing enabled (auto-syncs every minute).'
          : '已本地生成并启用 PAC 自动分流（后续变更每分钟自动同步）',
      )
    }
    await refreshAll()
  } catch (err) {
    showMsg(err.message, true)
  }
})

$('webrtc-toggle')?.addEventListener('click', () => {
  const btn = $('webrtc-toggle')
  const next = btn?.dataset.locked !== '1'
  chrome.runtime.sendMessage({ type: 'SET_WEBRTC_LOCK', enabled: next }, (res) => {
    if (chrome.runtime.lastError || !res?.ok) {
      showMsg(
        res?.hijacked
          ? IS_EN
            ? 'WebRTC policy is controlled by another extension or policy. Disable conflicts first.'
            : 'WebRTC 策略当前被其他浏览器扩展或企业策略抢占，请先停用冲突扩展'
          : IS_EN
            ? 'Unable to update WebRTC policy (may be locked by another extension or policy).'
            : '无法修改浏览器 WebRTC 策略（可能被其他扩展或系统策略锁定）',
        true,
      )
      void refreshAll()
    } else {
      showMsg(
        next
          ? IS_EN
            ? 'WebRTC leak guard locked (non-proxied UDP disabled).'
            : '已锁定 WebRTC 防泄漏（禁止非代理 UDP 直连）'
          : IS_EN
            ? 'Restored default WebRTC policy.'
            : '已恢复浏览器默认 WebRTC 策略',
      )
      void refreshAll()
    }
  })
})

$('check-btn').addEventListener('click', () => {
  const lineId = $('line-select')?.value
  const line = latestStatus?.lines?.find((l) => l.id === lineId)
  const portParam = line?.localPort ? `?port=${line.localPort}` : ''
  chrome.tabs.create({ url: `http://127.0.0.1:${cfg.port}/verify${portParam}` })
})

$('reset-pair').addEventListener('click', async () => {
  stopPairPolling()
  $('pair-confirm-box')?.classList.add('hidden')
  cfg.token = ''
  if ($('pair-input')) $('pair-input').value = ''
  await chrome.storage.local.remove(['studioToken', 'lastStatus', 'lastPacHash'])
  clearMsg()
  await refreshAll()
})

$('sniff-toggle')?.addEventListener('click', async () => {
  cfg.sniffEnabled = !cfg.sniffEnabled
  await chrome.storage.local.set({ sniffEnabled: cfg.sniffEnabled })
  await refreshSubdomainSniffer()
})

function sendRuntimeMessageAsync(payload) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(payload, (res) => {
        if (chrome.runtime.lastError) resolve(null)
        else resolve(res)
      })
    } catch {
      resolve(null)
    }
  })
}

$('deep-sniff-btn')?.addEventListener('click', async () => {
  if (!chrome.permissions?.request || !chrome.permissions?.contains) {
    showMsg(
      IS_EN ? 'Optional permissions are not supported by this browser.' : '当前浏览器不支持可选权限申请',
      true,
    )
    return
  }
  const permSpec = {
    permissions: ['webRequest'],
    origins: ['http://*/*', 'https://*/*'],
  }
  try {
    const hasPerm = await chrome.permissions.contains(permSpec)
    if (hasPerm) {
      await chrome.permissions.remove(permSpec)
      await sendRuntimeMessageAsync({ type: 'DISABLE_DEEP_SNIFF' })
      showMsg(
        IS_EN
          ? 'Deep live listener disabled — back to zero-permission instant scan.'
          : '已关闭深度实时监听权限，回到零权限瞬时扫描模式',
      )
      await refreshSubdomainSniffer()
      return
    }
    const granted = await chrome.permissions.request(permSpec)
    if (granted) {
      await sendRuntimeMessageAsync({ type: 'ENABLE_DEEP_SNIFF' })
      showMsg(
        IS_EN
          ? 'Deep live listener enabled (session memory only, never uploaded).'
          : '已开启深度实时监听（仅存会话内存，关闭浏览器即清零，绝不自动上传）',
      )
      await refreshSubdomainSniffer()
    }
  } catch (err) {
    showMsg(
      IS_EN
        ? `Failed to toggle deep listener: ${err?.message || err}`
        : `切换深度监听权限失败：${err?.message || err}`,
      true,
    )
  }
})

$('suggest-cancel')?.addEventListener('click', () => {
  pendingSuggestion = null
  $('suggest-confirm-box').classList.add('hidden')
})

$('suggest-submit')?.addEventListener('click', async () => {
  if (!pendingSuggestion) return
  try {
    const res = await apiFetch('/api/v1/rule-suggestions', {
      method: 'POST',
      body: JSON.stringify(pendingSuggestion),
    })
    $('suggest-confirm-box').classList.add('hidden')
    pendingSuggestion = null
    showMsg(
      IS_EN
        ? 'Public rule suggestion submitted. Thank you!'
        : res.message || '已提交公共规则建议，感谢贡献！',
    )
  } catch (err) {
    showMsg(err.message, true)
  }
})

function updateOfflineLockUi() {
  const btn = $('offline-lock-toggle')
  const lbl = $('offline-lock-label')
  const on = cfg.offlineFailClosed !== false
  if (btn) {
    btn.textContent = IS_EN
      ? on
        ? 'Fail-Closed: ON'
        : 'Fail-Closed: OFF'
      : on
        ? '防裸奔：开'
        : '防裸奔：关'
  }
  if (lbl) {
    lbl.textContent = IS_EN
      ? 'Offline anti-leak lock (keep bound sites blocked if desktop is off)'
      : '桌面端未开时防裸奔锁（阻止高敏站直连）'
  }
}

let pairPollTimer = null

function stopPairPolling() {
  if (pairPollTimer) {
    clearInterval(pairPollTimer)
    pairPollTimer = null
  }
}

$('one-click-pair')?.addEventListener('click', async () => {
  stopPairPolling()
  const btn = $('one-click-pair')
  const box = $('pair-confirm-box')
  const codeEl = $('pair-confirm-code')
  const labelEl = $('pair-confirm-label')
  if (btn) btn.disabled = true
  const res = await sendRuntimeMessageAsync({
    type: 'START_ONE_CLICK_PAIR',
    port: cfg.port || 18199,
  })
  if (btn) btn.disabled = false
  if (!res?.ok) {
    showMsg(
      IS_EN
        ? 'Desktop app not reachable on 127.0.0.1. Launch AnchorIP Studio first.'
        : '未检测到本机 AnchorIP Studio（请先启动桌面端后再点一键连接）',
      true,
    )
    return
  }
  if (box && codeEl) {
    box.classList.remove('hidden')
    codeEl.textContent = res.confirmCode || '----'
    if (labelEl) {
      labelEl.textContent = IS_EN
        ? 'Confirm this 4-digit code in AnchorIP Studio and click Allow:'
        : '请在桌面端核对 4 位确认码并点击「允许」：'
    }
  }
  let attempts = 0
  pairPollTimer = setInterval(async () => {
    attempts += 1
    if (attempts > 60) {
      stopPairPolling()
      if (box) box.classList.add('hidden')
      showMsg(IS_EN ? 'Pairing request timed out.' : '配对请求已超时，请重试', true)
      return
    }
    const poll = await sendRuntimeMessageAsync({
      type: 'POLL_ONE_CLICK_PAIR',
      port: res.port || cfg.port || 18199,
      requestId: res.requestId,
      pollSecret: res.pollSecret,
    })
    if (poll?.status === 'approved') {
      stopPairPolling()
      if (box) box.classList.add('hidden')
      await loadStorage()
      showMsg(
        IS_EN
          ? 'Paired automatically! Rules synced and WebRTC locked.'
          : '已自动配对成功！规则已同步并锁定 WebRTC 防漏',
      )
      await refreshAll()
    } else if (poll?.status === 'rejected' || poll?.status === 'expired') {
      stopPairPolling()
      if (box) box.classList.add('hidden')
      showMsg(
        IS_EN
          ? 'Pairing request was rejected or expired.'
          : '配对请求已在桌面端拒绝或过期',
        true,
      )
    }
  }, 1200)
})

$('offline-lock-toggle')?.addEventListener('click', async () => {
  cfg.offlineFailClosed = cfg.offlineFailClosed === false
  await chrome.storage.local.set({ offlineFailClosed: cfg.offlineFailClosed })
  updateOfflineLockUi()
  showMsg(
    cfg.offlineFailClosed
      ? IS_EN
        ? 'Offline anti-leak lock enabled (bound sites stay blocked when desktop app is closed).'
        : '已开启桌面端离线防裸奔锁（桌面端未开时高敏站不会降级直连）'
      : IS_EN
        ? 'Offline anti-leak lock disabled (falls back to direct when desktop app is closed).'
        : '已关闭离线防裸奔锁（桌面端未开时将恢复浏览器默认直连）',
    !cfg.offlineFailClosed,
  )
})

applyStaticLocale()
loadStorage().then(async () => {
  const extra = await chrome.storage.local.get(['sniffEnabled'])
  cfg.sniffEnabled = extra.sniffEnabled !== false
  updateOfflineLockUi()
  await refreshAll()
})
