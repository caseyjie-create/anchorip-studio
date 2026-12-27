const $ = (id) => document.getElementById(id)

function parsePair(raw) {
  let s = String(raw || '').trim()
  s = s.replace(/^https?:\/\//i, '').replace(/^(?:127\.0\.0\.1|localhost):/i, '')
  const idx = s.lastIndexOf(':')
  if (idx < 0) return { port: 18199, token: s }
  const port = Number(s.slice(0, idx).trim())
  return {
    port: Number.isInteger(port) && port >= 1024 && port <= 65535 ? port : 18199,
    token: s.slice(idx + 1).trim(),
  }
}

async function render() {
  const saved = await browser.storage.local.get(['studioPort', 'studioToken', 'containerMap'])
  const containerMap = saved.containerMap || {}
  if (saved.studioToken) {
    $('pair-input').value = ''
    $('pair-input').placeholder = `已配对 :${saved.studioPort || 18199}（输入新配对码可覆盖）`
  }

  const res = await browser.runtime.sendMessage({ type: 'FETCH_STUDIO_LINES' })
  if (!res?.ok) {
    $('status').textContent = `未连接：${res?.error || '请粘贴 AnchorIP 配对码'}`
    $('containers').innerHTML = ''
    return
  }
  const lines = res.lines || []
  const snapById = new Map((res.snapshots || []).map((s) => [s.lineId, s]))
  $('status').textContent = `已连接 AnchorIP Studio · ${lines.length} 条固定专线就绪`

  const identities = await browser.contextualIdentities.query({})
  const root = $('containers')
  root.innerHTML = ''
  for (const id of identities) {
    const card = document.createElement('div')
    card.className = 'card'
    const row = document.createElement('div')
    row.className = 'row'
    const title = document.createElement('strong')
    title.textContent = id.name
    const sel = document.createElement('select')
    const directOpt = document.createElement('option')
    directOpt.value = ''
    directOpt.textContent = '默认直连'
    sel.appendChild(directOpt)
    const currentMapping = containerMap[id.cookieStoreId]
    let matchedOption = false
    for (const l of lines) {
      const snap = snapById.get(l.id)
      const statusSuffix =
        l.enabled === false
          ? ' [已停用]'
          : snap?.gateState === 'pausedByLock'
            ? ' [已熔断 LOCK]'
            : snap?.gateState === 'pausedManual'
              ? ' [已暂停]'
              : snap && snap.listening === false
                ? ' [端口未监听]'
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
      missingOpt.textContent = `⚠️ 原专线「${currentMapping.lineName || currentMapping.lineId}」已移除/热备（防漏阻断中）`
      sel.appendChild(missingOpt)
    }
    sel.addEventListener('change', async () => {
      const next = { ...(await browser.storage.local.get('containerMap')).containerMap }
      const picked = lines.find((l) => l.id === sel.value)
      if (picked) {
        const snap = snapById.get(picked.id)
        const unready =
          picked.enabled === false ||
          (snap && (snap.listening === false || snap.gateState === 'pausedByLock' || snap.gateState === 'pausedManual' || snap.gateState === 'stopped'))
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
    })
    row.appendChild(title)
    row.appendChild(sel)
    card.appendChild(row)
    root.appendChild(card)
  }
}

$('pair-save').addEventListener('click', async () => {
  const { port, token } = parsePair($('pair-input').value)
  if (!token) return
  await browser.storage.local.set({ studioPort: port, studioToken: token })
  await render()
})

void render()
