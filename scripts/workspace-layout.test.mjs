import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import ts from 'typescript'

const source = readFileSync(new URL('../src/utils/action-menu.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
})

function setup(width, height) {
  const window = Object.assign(new EventTarget(), { innerWidth: width, innerHeight: height })
  const exports = {}
  class Element extends EventTarget {
    closest(selector) { return selector === '.action-menu' ? this : null }
  }
  new Function('exports', 'window', 'Element', outputText)(exports, window, Element)
  return { ...exports, window, Element }
}

test('menu placement uses the larger side and keeps both edges inside the window', () => {
  for (const [width, height] of [[860, 600], [1024, 720], [1160, 760], [260, 440]]) {
    const { actionMenuStyle } = setup(width, height)
    for (const top of [12, 140, 250, height / 2, height - 40]) {
      for (const right of [40, width - 3]) {
        const bottom = top + 27
        const style = actionMenuStyle({ getBoundingClientRect: () => ({ top, bottom, right }) })
        assert.ok(style.left >= 12 && style.left + style.width <= width - 12)
        assert.ok(style.maxHeight >= (height - 27 - 24) / 2 - 4)
        if (style.top !== undefined) {
          assert.ok(style.top >= bottom + 4 && style.top + style.maxHeight <= height - 12)
        } else {
          assert.ok(style.bottom >= height - top + 4 && style.bottom + style.maxHeight <= height - 12)
        }
        assert.equal(style.overscrollBehavior, 'contain')
      }
    }
  }
})

test('menu scrolling stays local while outside scrolling, resizing, Escape and outside clicks dismiss it', () => {
  const { listenForMenuDismiss, window, Element } = setup(860, 600)
  let calls = 0
  const dispose = listenForMenuDismiss(() => calls++)
  function scroll(target) {
    const event = new Event('scroll')
    Object.defineProperty(event, 'target', { value: target })
    window.dispatchEvent(event)
  }
  scroll(new Element())
  window.dispatchEvent(Object.assign(new Event('keydown'), { key: 'ArrowDown' }))
  assert.equal(calls, 0)
  scroll(window)
  window.dispatchEvent(new Event('resize'))
  window.dispatchEvent(Object.assign(new Event('keydown'), { key: 'Escape' }))
  window.dispatchEvent(new Event('click'))
  assert.equal(calls, 4)
  dispose()
  scroll(window)
  window.dispatchEvent(new Event('click'))
  assert.equal(calls, 4)
})
