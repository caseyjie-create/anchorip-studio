;(function attachFirefoxPairBridge() {
  try {
    const rawHash = String(location.hash || '').replace(/^#/, '')
    const params = new URLSearchParams(rawHash)
    const ticket = (params.get('ticket') || '').trim()
    if (!ticket) return
    const port = Number(location.port) || 18199
    if (typeof history?.replaceState === 'function') {
      history.replaceState(null, '', location.pathname + location.search)
    }
    browser.runtime
      .sendMessage({ type: 'EXCHANGE_PAIR_TICKET', port, ticket })
      .then((res) => {
        document.documentElement.dataset.anchoripPaired = res?.ok ? 'ok' : 'err'
      })
      .catch(() => {
        document.documentElement.dataset.anchoripPaired = 'err'
      })
  } catch {
    document.documentElement.dataset.anchoripPaired = 'err'
  }
})()
