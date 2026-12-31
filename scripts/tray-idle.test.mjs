import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import ts from 'typescript'

const program = ts.transpileModule(
  readFileSync(new URL('../src/utils/tray-idle.ts', import.meta.url), 'utf8'),
  { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } },
).outputText

function setup() {
  const timers = new Map()
  const ipc = []
  const flags = { appBusy: 'false', recording: false, pending: 0, dashboard: true, overlay: '', collapsed: true }
  const browser = Object.assign(new EventTarget(), {
    setTimeout(cb) { timers.set(cb, cb); return cb },
    clearTimeout(cb) { timers.delete(cb) },
  })
  const body = {}
  const doc = {
    body,
    activeElement: body,
    documentElement: { dataset: flags },
    getSelection: () => ({ isCollapsed: flags.collapsed }),
    querySelector(selector) {
      if (selector.includes('[data-tray-initial')) return flags.dashboard ? {} : null
      if (selector.includes('[data-keep-awake]') && flags.recording) return {}
      return flags.overlay && selector.includes(flags.overlay) ? {} : null
    },
  }
  const exports = {}
  new Function('exports', 'require', 'window', 'document', program)(exports, () => ({
    getPendingActionCount: () => flags.pending,
    invoke: async (cmd, params) => { ipc.push([cmd, params]) },
  }), browser, doc)
  const dispose = exports.installTrayIdle()
  return {
    ipc, flags, timers, dispose, browser, doc,
    emit(name, detail) { browser.dispatchEvent(Object.assign(new Event('anchorip:' + name), { detail })) },
    tick() {
      for (const [id, cb] of [...timers]) {
        timers.delete(id)
        cb()
      }
    },
  }
}

test('tray suspension waits for foreground actions, recording and in-flight IPC', () => {
  const h = setup()
  h.emit('tray', 3)
  h.flags.appBusy = 'true'
  h.tick()
  h.flags.appBusy = 'false'
  h.flags.recording = true
  h.tick()
  h.flags.recording = false
  h.flags.pending = 1
  h.tick()
  assert.deepEqual(h.ipc, [])
  h.flags.pending = 0
  h.tick()
  h.tick()
  assert.deepEqual(h.ipc, [['suspend_hidden_window', { ticket: 3, discardable: false }]])
  assert.equal(h.timers.size, 0)
})

test('restore cancels delayed suspension and replacement sessions use the latest ticket', () => {
  const h = setup()
  h.emit('tray', 1)
  h.emit('restored')
  h.tick()
  h.emit('tray', 3)
  h.emit('tray', 5)
  h.tick()
  h.emit('tray', 7)
  h.dispose()
  h.emit('tray', 9)
  assert.equal(h.flags.inTray, undefined)
  assert.equal(h.timers.size, 0)
  h.tick()
  h.flags.inTray = 'true'
  h.emit('restored', 9)
  assert.equal(h.flags.inTray, 'true')
  assert.deepEqual(h.ipc, [['suspend_hidden_window', { ticket: 5, discardable: true }]])
})

test('only a ready, untouched dashboard can be discarded on consecutive hides', () => {
  const h = setup()
  for (const ticket of [1, 3]) {
    h.emit('tray', ticket)
    h.tick()
    h.emit('restored')
    assert.deepEqual(h.ipc.at(-1), ['suspend_hidden_window', { ticket, discardable: true }])
  }
  h.flags.dashboard = false
  h.emit('tray', 5)
  h.flags.dashboard = true
  h.tick()
  assert.equal(h.ipc.at(-1)[1].discardable, false)
  h.emit('restored')
  h.emit('tray', 7)
  h.flags.dashboard = false
  h.tick()
  assert.equal(h.ipc.at(-1)[1].discardable, false)
})

test('input, navigation, IME, buttons and scrolling permanently protect this page even after restore', () => {
  for (const name of ['keydown', 'pointerdown', 'click', 'input', 'change', 'compositionstart', 'paste', 'drop', 'scroll', 'wheel']) {
    const h = setup()
    h.emit('tray', 1)
    h.browser.dispatchEvent(new Event(name))
    h.tick()
    h.emit('restored')
    h.emit('tray', 3)
    h.tick()
    assert.deepEqual(h.ipc.map(([, args]) => args), [
      { ticket: 1, discardable: false }, { ticket: 3, discardable: false },
    ], name)
  }
})

test('dialogs, forms, page selection, focused controls and missing readiness always retain the WebView', () => {
  for (const field of ['input', 'select', 'textarea', 'form', '[contenteditable]', '.modal', '[role="dialog"]', 'focus', 'selection', 'loading']) {
    const h = setup()
    if (field === 'loading') delete h.flags.appBusy
    h.emit('tray', 1)
    if (field === 'focus') h.doc.activeElement = {}
    else if (field === 'selection') h.flags.collapsed = false
    else if (field === 'loading') h.flags.appBusy = 'false'
    else h.flags.overlay = field
    h.tick()
    assert.deepEqual(h.ipc, [['suspend_hidden_window', { ticket: 1, discardable: false }]], field)
  }
})

test('stale timers and tickets cannot interrupt a newer hide or suspend after restoration', () => {
  const h = setup()
  h.emit('tray', 3)
  const expired = [...h.timers.values()][0]
  h.emit('restored')
  h.emit('tray', 5)
  expired()
  h.emit('tray', 3)
  h.emit('tray', 6)
  h.tick()
  h.emit('restored')
  h.emit('tray', 5)
  h.tick()
  assert.deepEqual(h.ipc, [['suspend_hidden_window', { ticket: 5, discardable: true }]])
})

test('only live tray events reach the App polling listeners, even if restore arrives first', () => {
  const h = setup()
  const events = []
  h.browser.addEventListener('anchorip:tray', e => events.push(['hide', e.detail]))
  h.browser.addEventListener('anchorip:restored', e => events.push(['show', e.detail]))
  h.emit('restored', 3)
  h.emit('tray', 3)
  assert.equal(h.flags.inTray, undefined)
  h.emit('tray', 5)
  h.emit('restored', 3)
  assert.equal(h.flags.inTray, 'true')
  h.emit('restored', 5)
  h.emit('restored', 5)
  h.emit('tray', 5)
  h.tick()
  assert.equal(h.flags.inTray, undefined)
  assert.deepEqual(events, [['show', 3], ['hide', 5], ['show', 5]])
  assert.deepEqual(h.ipc, [])
})
