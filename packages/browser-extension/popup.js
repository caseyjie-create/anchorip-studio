const $ = (id) => document.getElementById(id)

const DOMAIN_BUNDLES = [
  {
    name: 'Claude 全套 (含 IP 段)',
    domains: [
      'claude.ai',
      'claude.com',
      'anthropic.com',
      'claudeusercontent.com',
      '160.79.104.0/23',
      '153.61.224.0/22',
    ],
  },
  {
    name: 'ChatGPT / OpenAI 全套',
    domains: [
      'chatgpt.com',
      'openai.com',
      'oaistatic.com',
      'oaiusercontent.com',
      'oaistatsig.com',
      'sora.com',
      'chat.com',
    ],
  },
  {
    name: 'Gemini / AI Studio 全套',
    domains: [
      'gemini.google.com',
      'aistudio.google.com',
      'generativelanguage.googleapis.com',
      'alkalimakersuite-pa.clients6.googleapis.com',
      'notebooklm.google.com',
      'deepmind.google',
      'labs.google',
    ],
  },
  {
    name: 'Cursor 全套',
    domains: ['cursor.sh', 'cursor.com', 'cursor-cdn.com', 'cursorapi.com'],
  },
  {
    name: 'Amazon 卖家全套',
    domains: [
      'amazon.com',
      'amazon.co.uk',
      'amazon.de',
      'amazon.co.jp',
      'amazon.ca',
      'media-amazon.com',
    ],
  },
  {
    name: 'TikTok Shop 全套',
    domains: [
      'tiktok.com',
      'tiktokv.com',
      'tiktokv.us',
      'tiktokcdn.com',
      'tiktokcdn-us.com',
      'ttwstatic.com',
      'byteoversea.com',
    ],
  },
  { name: 'Shopify 全套', domains: ['shopify.com', 'myshopify.com', 'shopifycdn.com', 'shop.app'] },
  { name: 'X / Twitter 全套', domains: ['x.com', 'twitter.com', 'twimg.com', 't.co'] },
  { name: 'Stripe 全套', domains: ['stripe.com', 'stripecdn.com', 'stripe.network'] },
  { name: 'PayPal 全套', domains: ['paypal.com', 'paypalobjects.com', 'paypal.me'] },
]

let cfg = { port: 18199, token: '', pacEnabled: false }
let currentDomain = ''
let currentRootDomain = ''
let currentBundle = null
let latestStatus = null

const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'com.au', 'net.au', 'co.jp', 'ne.jp',
  'com.sg', 'com.hk', 'com.tw', 'com.cn', 'net.cn', 'com.br', 'com.mx', 'co.kr',
])

function extractRootDomain(host) {
  const clean = String(host || '').trim().toLowerCase()
  if (!clean || parseIpv4Uint(clean) !== null || clean.includes(':')) return clean
  const parts = clean.split('.').filter(Boolean)
  if (parts.length <= 2) return clean
  const lastTwo = parts.slice(-2).join('.')
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.')
  }
  return lastTwo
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
  const h = String(host || '').trim().replace(/^\[|\]$/g, '').toLowerCase()
  const r = String(ruleDomain || '').trim().replace(/^\*\./, '').replace(/^\.+/, '').toLowerCase()
  if (!h || !r) return false
  if (r.includes('/')) {
    const [netStr, prefixStr] = r.split('/')
    const netInt = parseIpv4Uint(netStr)
    const hostInt = parseIpv4Uint(h)
    const prefix = Number(prefixStr)
    if (netInt !== null && hostInt !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0
      return ((hostInt & mask) >>> 0) === ((netInt & mask) >>> 0)
    }
  }
  return h === r || h.endsWith(`.${r}`)
}

function findBundleForDomain(host) {
  if (!host) return null
  return DOMAIN_BUNDLES.find((b) => b.domains.some((d) => domainMatches(host, d))) || null
}

function showMsg(text, isErr = false) {
  const el = $('msg')
  el.textContent = text
  el.className = isErr ? 'msg err' : 'msg'
}

function notifyBackground(type) {
  try {
    chrome.runtime.sendMessage({ type }, () => {
      void chrome.runtime.lastError
    })
  } catch {
    // Ignore when service worker inactive
  }
}

async function loadStorage() {
  const res = await chrome.storage.local.get(['studioPort', 'studioToken', 'pacEnabled'])
  cfg.port = Number(res.studioPort) || 18199
  cfg.token = res.studioToken || ''
  cfg.pacEnabled = Boolean(res.pacEnabled)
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
  if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`)
  return data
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
    b.textContent = 'PAC 自动同步中'
    b.className = 'badge on'
    toggle.textContent = '停用 PAC 分流'
  } else {
    b.textContent = 'PAC 未启用'
    b.className = 'badge'
    toggle.textContent = '启用 PAC 自动分流'
  }
}

async function refreshAll() {
  updatePacBadge()
  if (!cfg.token) {
    $('pair-box').classList.remove('hidden')
    $('main-box').classList.add('hidden')
    $('status-sub').textContent = '请先粘贴配对码'
    return
  }

  try {
    const [tabs, status] = await Promise.all([
      chrome.tabs.query({ active: true, currentWindow: true }),
      apiFetch('/api/v1/status'),
    ])
    latestStatus = status
    await chrome.storage.local.set({ lastStatus: status })
    $('pair-box').classList.add('hidden')
    $('main-box').classList.remove('hidden')
    $('status-sub').textContent = `已连接 Studio v${status.version} · ${status.lines.length} 条专线`

    const activeUrl = tabs?.[0]?.url || ''
    try {
      currentDomain = new URL(activeUrl).hostname.toLowerCase()
    } catch {
      currentDomain = ''
    }
    currentRootDomain = extractRootDomain(currentDomain)
    $('cur-domain').textContent = currentDomain || '非网页标签'

    const rootBtn = $('bind-root-btn')
    const subBtn = $('bind-btn')
    if (currentRootDomain && currentRootDomain !== currentDomain) {
      rootBtn.textContent = `整站走固定 IP (*.${currentRootDomain})`
      subBtn.classList.remove('hidden')
    } else {
      rootBtn.textContent = '当前网站走此固定 IP'
      subBtn.classList.add('hidden')
    }

    currentBundle = findBundleForDomain(currentDomain)
    const bundleBtn = $('bundle-btn')
    if (currentBundle) {
      bundleBtn.textContent = `一键绑定「${currentBundle.name}」(${currentBundle.domains.length} 个关联域名)`
      bundleBtn.classList.remove('hidden')
    } else {
      bundleBtn.classList.add('hidden')
    }

    const select = $('line-select')
    select.innerHTML = ''
    for (const line of status.lines) {
      const probe = status.probes?.[line.id]
      const opt = document.createElement('option')
      opt.value = line.id
      opt.textContent = `${line.name} (:${line.localPort})${!line.enabled ? ' [已禁用]' : ''}${probe?.exitIp ? ` · ${probe.exitIp} (${probe.grade})` : ''}`
      select.appendChild(opt)
    }

    const lockAlert = $('lock-alert')
    const verdictCard = $('verdict-card')
    lockAlert.classList.add('hidden')
    verdictCard.className = 'card verdict-neutral'

    if (currentDomain) {
      const obs = await apiFetch(`/api/v1/observe?domain=${encodeURIComponent(currentDomain)}`)
      const matched = obs.matchedRule
      if (obs.bypassedBy) {
        verdictCard.className = 'card verdict-warn'
        if (obs.overriddenPacRule) {
          $('cur-match').textContent = `⚠️ 直连覆盖：已被省流规则 (${obs.bypassedBy}) 置顶改为直连`
          lockAlert.textContent = `⚠️ 当前域名虽在分流名单中，但命中了省流排除规则「${obs.bypassedBy}」，已优先直连（未走固定 IP）！如需走固定出口，请在客户端将其移出省流排除。`
          lockAlert.classList.remove('hidden')
        } else {
          $('cur-match').textContent = `🟠 省流直连中（命中排除规则 ${obs.bypassedBy}）`
        }
      } else if (matched) {
        const line = status.lines.find((l) => l.id === matched.lineId)
        const probe = line ? status.probes?.[line.id] : null
        const snap = line ? (status.snapshots || []).find((s) => s.lineId === line.id) : null
        if (line) select.value = matched.lineId
        if (snap?.gateState === 'pausedByLock') {
          verdictCard.className = 'card verdict-err'
          $('cur-match').textContent = `🔴 已触发防漂移断网拦截：${line?.name || ''}`
          lockAlert.textContent = `🔴 专线「${line?.name || ''}」已触发防漂移物理熔断，已拦截流量！请在 AnchorIP Studio 确认更换出口后恢复。`
          lockAlert.classList.remove('hidden')
        } else if (!line || !line.enabled || !snap?.listening) {
          verdictCard.className = 'card verdict-err'
          $('cur-match').textContent = `🔴 绑定专线未启用（防漏阻断中）`
          lockAlert.textContent = `🔴 绑定的专线「${line?.name || '已删除'}」当前未启用，已按防漏策略阻断直连！请改绑可用专线或在客户端启用。`
          lockAlert.classList.remove('hidden')
        } else if (snap?.gateState === 'pausedManual') {
          verdictCard.className = 'card verdict-warn'
          $('cur-match').textContent = `🟠 专线「${line.name}」手动暂停中`
          lockAlert.textContent = `🟠 专线「${line.name}」当前处于手动暂停状态，已阻断连接。`
          lockAlert.classList.remove('hidden')
        } else if (!cfg.pacEnabled) {
          verdictCard.className = 'card verdict-warn'
          $('cur-match').textContent = `⚠️ 已绑定「${line.name}」，但尚未开启下方 PAC 分流开关！`
        } else {
          verdictCard.className = 'card verdict-ok'
          $('cur-match').textContent = `✅ 已走固定 IP：${probe?.exitIp || line.lockedIp || '在线'}${probe?.countryCode ? ' [' + probe.countryCode + ']' : ''} · ${line.name} (:${line.localPort})`
        }
      } else {
        $('cur-match').textContent = '⚪ 未绑定固定专线（沿用原网络）'
      }
      const conns = obs.connections || []
      $('cur-observe').textContent = conns.length
        ? `实测走流记录：最近 ${conns.length} 条请求已通过 ${conns[0].lineName} 转发`
        : '刷新网页后这里将实时显示命中该端口的连接数'
    }
    notifyBackground('UPDATE_BADGE')
  } catch (err) {
    $('status-sub').textContent = '连接失败'
    $('pair-box').classList.remove('hidden')
    showMsg(`无法连接 AnchorIP Studio：${err.message}`, true)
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
  const { port, token } = parsePairingInput($('pair-input').value)
  if (!token) return showMsg('请输入有效配对码（格式 18199:ast_...）', true)
  cfg.port = port
  cfg.token = token
  await chrome.storage.local.set({ studioPort: cfg.port, studioToken: cfg.token })
  showMsg('已保存配对码，正在同步…')
  notifyBackground('SYNC_NOW')
  await refreshAll()
})

async function bindTargetDomain(targetDomain) {
  if (!targetDomain) return showMsg('当前标签页无法绑定域名', true)
  const lineId = $('line-select').value
  if (!lineId) return showMsg('请先在客户端添加固定专线', true)
  try {
    const res = await apiFetch('/api/v1/pac-rules', {
      method: 'POST',
      body: JSON.stringify({ domain: targetDomain, lineId }),
    })
    await applyChromePac(res.pacScript, res.pacHash)
    showMsg(`✅ 已将 ${targetDomain} 绑定至固定 IP 并同步生效，刷新网页即可走固定出口`)
    await refreshAll()
  } catch (err) {
    showMsg(err.message, true)
  }
}

$('bind-root-btn').addEventListener('click', () => {
  void bindTargetDomain(currentRootDomain || currentDomain)
})

$('bind-btn').addEventListener('click', () => {
  void bindTargetDomain(currentDomain)
})

$('bundle-btn').addEventListener('click', async () => {
  if (!currentBundle) return
  const lineId = $('line-select').value
  if (!lineId) return showMsg('请先在客户端添加固定专线', true)
  try {
    const res = await apiFetch('/api/v1/pac-rules/batch', {
      method: 'POST',
      body: JSON.stringify({
        domains: currentBundle.domains,
        lineId,
        note: currentBundle.name,
      }),
    })
    await applyChromePac(res.pacScript, res.pacHash)
    showMsg(`已一键绑定「${currentBundle.name}」共 ${res.appliedCount} 个关联域名，登录与 API 出口一致`)
    await refreshAll()
  } catch (err) {
    showMsg(err.message, true)
  }
})

$('unbind-btn').addEventListener('click', async () => {
  if (!currentDomain) return
  try {
    const targets = new Set([currentDomain])
    if (currentRootDomain) targets.add(currentRootDomain)
    if (currentBundle && Array.isArray(latestStatus?.pacRules)) {
      for (const bd of currentBundle.domains) {
        if (latestStatus.pacRules.some((r) => domainMatches(bd, r.domain) || domainMatches(r.domain, bd))) {
          targets.add(bd)
        }
      }
    }
    const list = Array.from(targets)
    const query =
      list.length > 1
        ? `domains=${encodeURIComponent(list.join(','))}`
        : `domain=${encodeURIComponent(currentDomain)}`
    const res = await apiFetch(`/api/v1/pac-rules?${query}`, {
      method: 'DELETE',
    })
    if (cfg.pacEnabled) await applyChromePac(res.pacScript, res.pacHash)
    else notifyBackground('SYNC_NOW')
    showMsg(`已解绑 ${currentRootDomain || currentDomain}`)
    await refreshAll()
  } catch (err) {
    showMsg(err.message, true)
  }
})

$('pac-toggle').addEventListener('click', async () => {
  try {
    if (cfg.pacEnabled) {
      await clearChromePac()
      showMsg('已停用 PAC 自动分流，恢复浏览器原有代理设置')
    } else if (latestStatus?.pacScript) {
      await applyChromePac(latestStatus.pacScript, latestStatus.pacHash)
      showMsg('已同步并启用 PAC 自动分流（后续变更每分钟自动同步）')
    }
  } catch (err) {
    showMsg(err.message, true)
  }
})

$('check-btn').addEventListener('click', () => {
  const lineId = $('line-select')?.value
  const line = latestStatus?.lines?.find((l) => l.id === lineId)
  const portParam = line?.localPort ? `?port=${line.localPort}` : ''
  chrome.tabs.create({ url: `http://127.0.0.1:${cfg.port}/verify${portParam}` })
})

$('reset-pair').addEventListener('click', async () => {
  cfg.token = ''
  await chrome.storage.local.remove(['studioToken', 'lastStatus', 'lastPacHash'])
  $('pair-box').classList.remove('hidden')
  $('main-box').classList.add('hidden')
})

loadStorage().then(refreshAll)
