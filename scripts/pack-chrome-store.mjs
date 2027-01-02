import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { writePosixZip } from './lib/zip-writer.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '..')
const extDir = join(root, 'packages', 'browser-extension')
const defaultOutDir = join(root, 'dist', 'chrome-web-store')

const rootPkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const manifest = JSON.parse(readFileSync(join(extDir, 'manifest.json'), 'utf8'))
const version = manifest.version

if (!/^\d+\.\d+\.\d+$/.test(version)) {
  throw new Error(`Invalid manifest version: ${version}`)
}
if (version !== rootPkg.version) {
  throw new Error(
    `Chrome/Edge manifest version (${version}) does not match root package.json (${rootPkg.version})`,
  )
}

function parseOutArg(argv) {
  const idx = argv.indexOf('--out')
  if (idx >= 0 && idx + 1 < argv.length) {
    return resolve(process.cwd(), argv[idx + 1])
  }
  return null
}

// Strict runtime whitelist — excludes README.md, tests, and OS clutter.
const runtimeFiles = [
  'manifest.json',
  'background.js',
  'pair-bridge.js',
  'pac-builder.js',
  'preset-bundles.js',
  'popup.html',
  'popup.css',
  'popup.js',
  'icons/icon16.png',
  'icons/icon32.png',
  'icons/icon48.png',
  'icons/icon128.png',
  '_locales/en/messages.json',
  '_locales/zh_CN/messages.json',
  '_locales/zh_TW/messages.json',
]

// 1. Validate all required runtime files exist (and every manifest script is packaged)
const manifestScripts = [
  ...(manifest.background?.service_worker ? [manifest.background.service_worker] : []),
  ...(manifest.background?.scripts || []),
  ...(manifest.content_scripts || []).flatMap((cs) => cs.js || []),
]
for (const script of manifestScripts) {
  if (!runtimeFiles.includes(script)) {
    throw new Error(`Manifest script missing from runtimeFiles whitelist: ${script}`)
  }
}
for (const rel of runtimeFiles) {
  const full = join(extDir, rel)
  if (!existsSync(full)) {
    throw new Error(`Missing required extension file: ${rel}`)
  }
}

// 2. Validate Chrome Web Store locale description length (<= 132 chars)
for (const locale of ['en', 'zh_CN', 'zh_TW']) {
  const msgPath = join(extDir, '_locales', locale, 'messages.json')
  const msgs = JSON.parse(readFileSync(msgPath, 'utf8'))
  const desc = msgs.extDesc?.message || ''
  if (!desc || desc.length > 132) {
    throw new Error(`Locale ${locale} extDesc must be 1..132 chars (got ${desc.length})`)
  }
}

// 3. Static Chrome Web Store policy guard (zero remote PAC execution, zero eval/inline handlers)
for (const jsFile of ['background.js', 'pair-bridge.js', 'pac-builder.js', 'preset-bundles.js', 'popup.js']) {
  const src = readFileSync(join(extDir, jsFile), 'utf8')
  const forbidden = [
    /\beval\s*\(/,
    /\bnew\s+Function\s*\(/,
    /status\.pacScript/,
    /res\.pacScript/,
    /latestStatus\??\.pacScript/,
  ]
  for (const re of forbidden) {
    if (re.test(src)) {
      throw new Error(`Store policy guard failed in ${jsFile}: matched ${re}`)
    }
  }
}

const popupHtml = readFileSync(join(extDir, 'popup.html'), 'utf8')
if (/\sstyle=|\son[a-z]+=/i.test(popupHtml)) {
  throw new Error('Store policy guard failed: inline style or event handler in popup.html')
}

// 4. Create clean POSIX-slash ZIP via pure Node.js (zero Python dependency)
const customOut = parseOutArg(process.argv.slice(2))
const zipPath = customOut || join(defaultOutDir, `AnchorIP-Studio-Chrome-Web-Store_v${version}.zip`)
mkdirSync(dirname(zipPath), { recursive: true })

const stored = writePosixZip({
  baseDir: extDir,
  entries: runtimeFiles,
  outPath: zipPath,
})
console.log(`Verified ${stored.length} POSIX-slash entries in ${zipPath}:`)
for (const name of stored) {
  console.log(`  - ${name}`)
}

const bytes = statSync(zipPath).size
console.log(`Built Chrome Web Store package: ${zipPath} (${(bytes / 1024).toFixed(1)} KiB)`)
