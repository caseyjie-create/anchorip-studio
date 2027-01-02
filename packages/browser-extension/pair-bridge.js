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
        if (chrome.runtime.lastError || !res) {
          document.documentElement.dataset.anchoripPaired = 'err'
          return
        }
        document.documentElement.dataset.anchoripPairMode = res.mode || ''
        if (res.ok) {
          document.documentElement.dataset.anchoripPaired =
            res.mode === 'chrome_hijacked' ? 'warn' : 'ok'
        } else {
          document.documentElement.dataset.anchoripPaired =
            res.stage === 'sync_failed' ? 'sync_err' : 'err'
        }
      },
    )
  } catch {
    document.documentElement.dataset.anchoripPaired = 'err'
  }
})()
