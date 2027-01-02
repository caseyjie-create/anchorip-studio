// Run with node scripts/check-ui-layout.mjs. Set CHROME_BIN to use another Chromium executable.
import { execFile } from 'node:child_process'
import { existsSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { build } from 'vite'

const chrome = process.env.CHROME_BIN || [
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/chromium', '/usr/bin/google-chrome',
].find(existsSync)
if (!chrome) throw Error('Set CHROME_BIN to the local Chromium executable')

// This function runs in an isolated browser. Use actual CSS boxes, including sticky columns.
async function checkLayouts() {
  const frame = document.querySelector('iframe')
  const doc = frame.contentDocument
  const one = selector => doc.querySelector(selector)
  const all = selector => Array.from(doc.querySelectorAll(selector))
  const box = el => el.getBoundingClientRect()
  const wait = ms => new Promise(resolve => setTimeout(resolve, ms))
  const button = label => all('button').find(el => el.textContent.trim() === label)
  const lang = new URLSearchParams(location.search).get('lang')
  const sizes = [[860, 600], [900, 680], [961, 700], [1024, 720], [1160, 760], [1280, 800], [1440, 900], [1920, 1080]]
  for (let i = 0; i < 50 && !one('.nav-item'); i++) await wait(50)
  if (all('.nav-item').length !== 9) throw Error('Expected the nine desktop views')
  let count = 0
  for (const [w, h] of sizes) {
    frame.width = w
    frame.height = h
    for (const [tab, nav] of all('.nav-item').entries()) {
      const check = (ok, detail) => {
        if (!ok) throw Error(w + 'x' + h + ' / ' + nav.innerText + ' / ' + detail)
      }
      nav.click()
      await wait(125)
      check(box(one('.gh-breadcrumb strong')).right <= box(one('.topbar-actions')).left, 'title covered')
      check(box(one('.topbar-actions')).right <= w, 'actions clipped')
      const content = one('.content-scroll')
      check(content.scrollWidth <= content.clientWidth + 1, 'page overflows')
      if (tab === 0) {
        const svg = box(one('.radar-svg'))
        const labels = all('.radar-svg text')
        check(labels.some(el => el.textContent.includes(lang === 'en' ? 'New York' : '纽约')), 'missing exit')
        for (const el of labels) {
          const r = box(el)
          check(r.left >= svg.left && r.right <= svg.right && r.top >= svg.top && r.bottom <= svg.bottom, 'map label clipped')
        }
        const pill = one('.route-pill.active')
        check(pill.title === 'W'.repeat(60) && pill.textContent.includes(':18101'), 'line name or port missing')
        check(box(pill.querySelector('.mono')).right <= box(pill).right, 'port clipped')
        check(box(pill).right <= box(one('.radar-overlay-top > button')).left, 'verification button covered')
        for (const event of all('.gh-tl-item')) check(event.scrollWidth <= event.clientWidth + 1, 'timeline overflow')
      } else if (tab === 1) {
        const table = one('.monitor-connections')
        for (const filter of all('select')) check(box(filter).right <= box(content).right, 'filter clipped')
        check(box(table.querySelector('th:nth-child(3)')).width >= 150, 'destination collapsed')
        const action = table.querySelector('tbody td:last-child button')
        check(box(action).right <= box(table).right && box(action).left >= box(table).left, 'action clipped')
      } else if (tab === 2) {
        const line = one('option[value="demo_us"]')
        check(line && line.textContent.startsWith(':18101'), 'port hidden by long line name')
        if (lang === 'en') {
          const cfgBtn = button('Configure')
          if (cfgBtn) {
            cfgBtn.click()
            await wait(75)
            const qr = button('Mobile QR')
            check(qr && box(qr).right <= box(qr.parentElement).right + 1, 'Mobile QR clipped')
          }
        }
      } else if (tab === 3) {
        for (const el of all('select')) check(box(el).right <= box(content).right + 1, 'AI hub selector clipped')
      } else if (tab === 4) {
        if (w === 860) {
          const more = button(lang === 'en' ? 'More' : '更多')
          content.scrollTop += box(more).top - 255
          await wait(350)
          more.click()
          await wait(100)
          const menu = one('.action-menu')
          check(menu, 'menu closed unexpectedly')
          check(box(menu).top >= 0 && box(menu).bottom <= h, 'menu clipped')
          menu.scrollTop = menu.scrollHeight
          await wait(100)
          const last = all('.action-menu-item').at(-1)
          check(last && box(last).bottom <= box(menu).bottom + 1, 'last action unreachable')
        }
      } else if (tab === 6) {
        const suite = all('select').find(el => el.querySelector('option[value="core"]'))
        check(suite && box(suite).right <= box(suite.parentElement).right + 1, 'site selector clipped')
      } else if (tab === 8) {
        if (w <= 1024) check(frame.contentWindow.getComputedStyle(one('.settings-nav')).position === 'static', 'sticky settings overlap')
        const hosts = all('.settings-endpoint input[placeholder="127.0.0.1"]')
        check(hosts.length === 2, 'missing endpoint')
        for (const host of hosts) {
          const row = host.parentElement
          check(box(host).width >= 120 && row.scrollWidth <= row.clientWidth + 1, 'endpoint clipped')
        }
      }
      count++
    }
  }
  return count
}

const { output } = await build({
  logLevel: 'error', build: { write: false },
  plugins: [{
    name: 'ui-layout-preview',
    enforce: 'pre',
    transform(code, id) {
      if (id.endsWith('/src/api.ts')) {
        return code + `
          previewState.config.lines[0].name = 'W'.repeat(60)
          previewState.probes.demo_us.city = 'New York'
          for (const event of previewState.events) event.lineName = 'W'.repeat(60)
        `
      }
    },
  }],
})
const assets = new Map(output.map(file => ['/' + file.fileName, file.code ?? file.source]))
// Delay the top-level load until the iframe finishes. Real scroll events dismiss open menus.
let pendingLoad
const server = createServer((req, res) => {
  const { pathname } = new URL(req.url, 'http://127.0.0.1')
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
  if (pathname === '/wait') {
    pendingLoad = res
    return
  }
  if (pathname === '/done') {
    pendingLoad?.end()
    pendingLoad = undefined
    return res.end()
  }
  if (pathname === '/check') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8')
    return res.end(`<!doctype html><img hidden src="/wait"><iframe></iframe><script>
      const frame = document.querySelector('iframe')
      frame.onload = () => (${checkLayouts})().then(n => document.body.textContent = 'PASS ' + n)
        .catch(e => document.body.textContent = 'FAIL ' + e.message)
        .finally(() => fetch('/done'))
      frame.src = '/index.html' + location.search
    </script>`)
  }
  if (!assets.has(pathname)) return res.writeHead(404).end()
  const type = pathname.endsWith('.js') ? 'text/javascript' : pathname.endsWith('.css') ? 'text/css' : 'text/html'
  res.setHeader('Content-Type', type + '; charset=utf-8')
  res.end(assets.get(pathname))
})

const profile = await mkdtemp(join(tmpdir(), 'anchorip-ui-'))
try {
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  for (const lang of ['zh', 'en']) for (const theme of ['light', 'dark']) {
    const { stdout } = await promisify(execFile)(chrome, [
      '--headless', '--disable-extensions', '--no-first-run', '--disable-background-networking',
      '--disable-component-update', '--disable-sync', '--user-data-dir=' + profile,
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--dump-dom', '--timeout=30000',
      `http://127.0.0.1:${server.address().port}/check?lang=${lang}&theme=${theme}`,
    ], { windowsHide: true, timeout: 60000 })
    const result = stdout.match(/<body>(PASS [0-9]+|FAIL [^<]*)<\/body>/)?.[1]
    console.log(lang, theme, result || 'no result')
    if (result !== 'PASS 72') process.exitCode = 1
  }
} finally {
  server.close()
  await rm(profile, { recursive: true, force: true, maxRetries: 5 })
}
