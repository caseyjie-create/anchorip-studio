const $ = (id) => document.getElementById(id)

function isChineseUi() {
  const raw =
    (typeof browser !== 'undefined' && browser.i18n?.getUILanguage?.()) ||
    (typeof navigator !== 'undefined' && navigator.language) ||
    'en'
  return String(raw).toLowerCase().startsWith('zh')
}

const IS_ZH = isChineseUi()

function applyStaticLocale() {
  if (!IS_ZH) return
  document.documentElement.lang = 'zh-CN'
  document.title = 'AnchorIP Studio 火狐多容器路由'
  $('sub-title').textContent = 'Firefox 多账户容器固定 IP 路由'
  $('pair-title').textContent = '连接本机 AnchorIP Studio（127.0.0.1）'
  $('pair-desc').textContent =
    '为每个 Firefox 容器标签组独立绑定本机固定住宅 IP 端口（127.0.0.1:18101+），强制 proxyDNS 防泄漏并支持 Fail-Closed 熔断，零云端遥测。'
  $('step-1').textContent = '打开免费开源桌面端 AnchorIP Studio（v1.3+）'
  $('step-2').textContent = '进入「设置 → 浏览器扩展」复制配对码（18199:ast_...）'
  $('step-3').textContent = '粘贴到下方完成本地安全配对'
  $('pair-save').textContent = '配对'
  $('retry-btn').textContent = '重试连接本机'
  $('download-btn').textContent = '下载免费桌面端 ↗'
  $('foot-note').textContent = '强制 proxyDNS · Fail-Closed :9'
  $('privacy-btn').textContent = '隐私政策'
  $('reset-btn').textContent = '重新配对'
}

function parsePair(raw) {
  let s = String(raw || '').trim()
  s = s.replace(/^https?:\/\//i, '').replace(/^(?:127\.0\.0\.1|localhost):/i, '')
  const idx = s.lastIndexOf(':')
  if (idx < 0) return { port: 18199, token: s }
  const port = Number(s.slice(0, idx).trim())
  return {
    port: Number.isInteger(port) && port > 0 && port <= 65535 ? port : 18199,
    token: s.slice(idx + 1).trim(),
  }
}

let renderSeq = 0

async function render() {
  const seq = ++renderSeq
  const saved = await browser.storage.local.get(['studioPort', 'studioToken', 'containerMap'])
  if (seq !== renderSeq) return
  let containerMap = saved.containerMap || {}
  const root = $('containers')
  const statusEl = $('status')
  const connPill = $('conn-pill')
  const stepsEl = $('onboard-steps')
  const retryBtn = $('retry-btn')

  if (saved.studioToken) {
    $('pair-input').value = ''
    $('pair-input').placeholder = IS_ZH
      ? `已配对 :${saved.studioPort || 18199}（可粘贴新配对码覆盖）`
      : `Paired :${saved.studioPort || 18199} (paste new code to update)`
  } else {
    $('pair-input').placeholder = '18199:ast_...'
  }

  if (!saved.studioToken) {
    stepsEl.classList.remove('hidden')
    retryBtn.classList.add('hidden')
    connPill.textContent = IS_ZH ? '待配对' : 'Unpaired'
    connPill.className = 'pill'
    statusEl.className = 'status'
    statusEl.textContent = IS_ZH
      ? '请粘贴 AnchorIP Studio 本地配对码（仅与本机 127.0.0.1 通信）。'
      : 'Paste your AnchorIP Studio pairing code to connect over local 127.0.0.1.'
    root.replaceChildren()
    return
  }

  const res = await browser.runtime.sendMessage({ type: 'FETCH_STUDIO_LINES' })
  if (seq !== renderSeq) return
  if (!res?.ok) {
    const isAuthErr = res?.status === 401 || res?.status === 403
    stepsEl.classList.remove('hidden')
    if (isAuthErr) retryBtn.classList.add('hidden')
    else retryBtn.classList.remove('hidden')
    connPill.textContent = isAuthErr
      ? IS_ZH
        ? '配对失效'
        : 'Auth Failed'
      : IS_ZH
        ? '桌面端离线'
        : 'Offline'
    connPill.className = 'pill'
    statusEl.className = 'status warn'
    statusEl.textContent = isAuthErr
      ? IS_ZH
        ? '配对令牌校验未通过（HTTP ' + res.status + '），请在桌面端「设置 → 浏览器扩展」复制最新配对码重新配对。'
        : 'Pairing token rejected (HTTP ' + res.status + '). Copy the latest code from Settings → Browser Extension and re-pair.'
      : IS_ZH
        ? `本机 127.0.0.1:${saved.studioPort || 18199} 暂未检测到 AnchorIP Studio（${res?.error || '未启动'}）。启动桌面端后点击「重试连接本机」。`
        : `AnchorIP Studio is not reachable on 127.0.0.1:${saved.studioPort || 18199} (${res?.error || 'offline'}). Start the desktop app and click Retry.`
    root.replaceChildren()
    return
  }

  if (res.containerMap && typeof res.containerMap === 'object') {
    containerMap = res.containerMap
  }
  const lines = res.lines || []
  const snapById = new Map((res.snapshots || []).map((s) => [s.lineId, s]))
  stepsEl.classList.add('hidden')
  retryBtn.classList.add('hidden')
  connPill.textContent = IS_ZH ? `已连接 · ${lines.length} 线` : `Live · ${lines.length} lines`
  connPill.className = 'pill ok'
  statusEl.className = 'status ok'
  statusEl.textContent = IS_ZH
    ? `已连接 AnchorIP Studio · ${lines.length} 条固定专线就绪（每个容器独立出口）`
    : `Connected to AnchorIP Studio · ${lines.length} fixed-IP channels ready`

  const identities = await browser.contextualIdentities.query({})
  if (seq !== renderSeq) return
  root.replaceChildren()

  if (!identities || identities.length === 0) {
    const emptyCard = document.createElement('div')
    emptyCard.className = 'card'
    emptyCard.textContent = IS_ZH
      ? '尚未检测到 Firefox 多账户容器。请先在 Firefox 中启用容器标签页。'
      : 'No Firefox Containers found yet. Enable Container Tabs in Firefox Settings.'
    root.appendChild(emptyCard)
    return
  }

  for (const id of identities) {
    const card = document.createElement('div')
    card.className = 'card'
    const row = document.createElement('div')
    row.className = 'row'
    const title = document.createElement('span')
    title.className = 'container-name'
    title.textContent = id.name
    const sel = document.createElement('select')
    const directOpt = document.createElement('option')
    directOpt.value = ''
    directOpt.textContent = IS_ZH ? '默认直连（不代理）' : 'Direct (no proxy)'
    sel.appendChild(directOpt)
    const currentMapping = containerMap[id.cookieStoreId]
    let matchedOption = false
    for (const l of lines) {
      const snap = snapById.get(l.id)
      const statusSuffix =
        l.enabled === false
          ? IS_ZH
            ? ' [已停用]'
            : ' [Disabled]'
          : snap?.gateState === 'pausedByLock'
            ? IS_ZH
              ? ' [已熔断 LOCK]'
              : ' [LOCKED]'
            : snap?.gateState === 'pausedManual'
              ? IS_ZH
                ? ' [已暂停]'
                : ' [Paused]'
              : snap && snap.listening === false
                ? IS_ZH
                  ? ' [未监听]'
                  : ' [Stopped]'
                : ''
      const o = document.createElement('option')
      o.value = l.id
      o.textContent = `${l.name} (:${l.localPort})${statusSuffix}`
      if (currentMapping?.lineId === l.id) {
        o.selected = true
        matchedOption = true
      }
      sel.appendChild(o)
    }
    if (currentMapping?.lineId && !matchedOption) {
      const missingOpt = document.createElement('option')
      missingOpt.value = currentMapping.lineId
      missingOpt.disabled = true
      missingOpt.selected = true
      missingOpt.textContent = IS_ZH
        ? `原专线「${currentMapping.lineName || currentMapping.lineId}」已移除/热备（防漏阻断中）`
        : `Line "${currentMapping.lineName || currentMapping.lineId}" removed/standby (Fail-Closed)`
      sel.appendChild(missingOpt)
    }
    sel.addEventListener('change', async () => {
      const next = { ...(await browser.storage.local.get('containerMap')).containerMap }
      const picked = lines.find((l) => l.id === sel.value)
      if (picked) {
        const snap = snapById.get(picked.id)
        const unready =
          picked.enabled === false ||
          picked.manualPaused ||
          picked.quotaPaused ||
          !snap ||
          snap.listening === false ||
          snap.gateState !== 'active'
        if (unready) {
          next[id.cookieStoreId] = {
            lineId: picked.id,
            localPort: 9,
            lineName: picked.name,
            failClosed: true,
          }
        } else {
          next[id.cookieStoreId] = {
            lineId: picked.id,
            localPort: picked.localPort,
            lineName: picked.name,
            failClosed: false,
          }
        }
      } else {
        delete next[id.cookieStoreId]
      }
      await browser.storage.local.set({ containerMap: next })
      await render()
    })
    row.appendChild(title)
    row.appendChild(sel)
    card.appendChild(row)

    if (currentMapping?.lineId) {
      const hint = document.createElement('div')
      hint.className = currentMapping.failClosed ? 'container-hint err' : 'container-hint'
      hint.textContent = currentMapping.failClosed
        ? IS_ZH
          ? 'Fail-Closed 阻断中（127.0.0.1:9），防止容器降级直连'
          : 'Fail-Closed active (127.0.0.1:9) — direct fallback blocked'
        : IS_ZH
          ? `SOCKS5 127.0.0.1:${currentMapping.localPort} · 强制 proxyDNS`
          : `SOCKS5 127.0.0.1:${currentMapping.localPort} · proxyDNS forced`
      card.appendChild(hint)
    }

    root.appendChild(card)
  }
}

$('pair-save').addEventListener('click', async () => {
  const { port, token } = parsePair($('pair-input').value)
  if (!token) {
    const statusEl = $('status')
    statusEl.className = 'status warn'
    statusEl.textContent = IS_ZH
      ? '请输入有效配对码（格式：18199:ast_...）'
      : 'Please enter a valid pairing code (format: 18199:ast_...)'
    return
  }
  await browser.storage.local.set({ studioPort: port, studioToken: token })
  await render()
})

$('retry-btn').addEventListener('click', () => {
  void render()
})

$('download-btn').addEventListener('click', () => {
  void browser.tabs.create({
    url: IS_ZH ? 'https://anchor-ip.cc/download/' : 'https://anchor-ip.cc/en/download/',
  })
})

$('privacy-btn').addEventListener('click', () => {
  void browser.tabs.create({
    url: IS_ZH
      ? 'https://anchor-ip.cc/extension-privacy/'
      : 'https://anchor-ip.cc/en/extension-privacy/',
  })
})

$('reset-btn').addEventListener('click', async () => {
  await browser.storage.local.remove(['studioToken'])
  await render()
})

applyStaticLocale()
void render()
