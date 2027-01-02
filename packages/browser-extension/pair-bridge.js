;(function attachAnchorPairBridge() {
  try {
    const rawHash = String(location.hash || '').replace(/^#/, '')
    const params = new URLSearchParams(rawHash)
    const ticket = (params.get('ticket') || '').trim()
    if (!ticket) return
    const port = Number(location.port) || 18199
    if (typeof history?.replaceState === 'function') {
      history.replaceState(null, '', location.pathname + location.search)
    }
    chrome.runtime.sendMessage(
      { type: 'EXCHANGE_PAIR_TICKET', port, ticket },
      (res) => {
        const ok = !chrome.runtime.lastError && Boolean(res?.ok)
        document.documentElement.dataset.anchoripPaired = ok ? 'ok' : 'err'
      },
    )
  } catch {
    document.documentElement.dataset.anchoripPaired = 'err'
  }
})()
