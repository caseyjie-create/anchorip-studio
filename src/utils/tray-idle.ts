import { invoke } from '@tauri-apps/api/core'
import { getPendingActionCount } from '../api'

const interactions = [
  'pointerdown', 'touchstart', 'keydown', 'click', 'contextmenu', 'wheel', 'scroll',
  'beforeinput', 'input', 'change', 'compositionstart', 'paste', 'cut', 'drop', 'submit',
]

function idle() {
  return document.documentElement.dataset.appBusy === 'false' && getPendingActionCount() === 0 &&
    !document.querySelector('[data-keep-awake], [aria-busy="true"]')
}

function initialDashboard() {
  return !!document.querySelector('.app-shell[data-tray-initial="true"]') &&
    !!document.body && (document.activeElement === document.body || document.activeElement === document.documentElement) &&
    document.getSelection()?.isCollapsed === true &&
    !document.querySelector('input, textarea, select, form, [contenteditable], [role="textbox"], dialog, .modal, [role="dialog"], [role="alertdialog"], [aria-modal], [popover]')
}

function valid(ticket: number) {
  return Number.isSafeInteger(ticket) && ticket > 0 && ticket % 2 === 1
}

// The native window, not the visibility of a browser tab, authorizes suspension.
export function installTrayIdle() {
  // Use the same capture options for registration and removal across DOM runtimes.
  const capture = { capture: true }
  const passiveCapture = { ...capture, passive: true }
  let timer: number | undefined
  let latest = 0
  let active = 0
  let interacted = false
  function protect() {
    // Sticky for this WebView's lifetime, even after navigating back to the dashboard.
    interacted = true
    for (const name of interactions) window.removeEventListener(name, protect, passiveCapture)
  }
  for (const name of interactions) window.addEventListener(name, protect, passiveCapture)

  function cancel() {
    active = 0
    delete document.documentElement.dataset.inTray
    window.clearTimeout(timer)
    timer = undefined
  }
  function onRestore(event: Event) {
    const ticket = (event as CustomEvent<number>).detail
    if (ticket != null) {
      if (!valid(ticket) || ticket < latest || (ticket === latest && !active)) {
        event.stopImmediatePropagation()
        return
      }
      latest = ticket
    }
    cancel()
  }
  function onHide(event: Event) {
    const ticket = (event as CustomEvent<number>).detail
    if (!valid(ticket) || ticket <= latest) {
      event.stopImmediatePropagation()
      return
    }
    cancel()
    latest = active = ticket
    document.documentElement.dataset.inTray = 'true'
    // Never promote a loading or busy screen to discardable after hiding.
    let candidate = !interacted && idle() && initialDashboard()
    function check() {
      if (active !== ticket) return
      if (!idle()) {
        candidate = false
        timer = window.setTimeout(check, 3000)
        return
      }
      const discardable = candidate && !interacted && initialDashboard()
      void invoke('suspend_hidden_window', { ticket, discardable }).catch(() => {
        // A runtime without suspension support can still keep a hidden window.
      })
    }
    timer = window.setTimeout(check, 1500)
  }
  // Filter delayed native notifications before React's polling listeners.
  window.addEventListener('anchorip:tray', onHide, capture)
  window.addEventListener('anchorip:restored', onRestore, capture)
  return () => {
    cancel()
    protect()
    window.removeEventListener('anchorip:tray', onHide, capture)
    window.removeEventListener('anchorip:restored', onRestore, capture)
  }
}
