import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { writePosixZip } from './lib/zip-writer.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '..')
const extDir = join(root, 'packages', 'firefox-extension')
const defaultOutDir = join(root, 'dist', 'firefox-amo')

const rootPkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const manifest = JSON.parse(readFileSync(join(extDir, 'manifest.json'), 'utf8'))
const version = manifest.version

if (!/^\d+\.\d+\.\d+$/.test(version)) {
  throw new Error(`Invalid manifest version: ${version}`)
}
if (version !== rootPkg.version) {
  throw new Error(
    `Firefox manifest version (${version}) does not match root package.json (${rootPkg.version})`,
  )
}

function parseOutArg(argv) {
  const idx = argv.indexOf('--out')
  if (idx >= 0 && idx + 1 < argv.length) {
    return resolve(process.cwd(), argv[idx + 1])
  }
  return null
}

const dcp = manifest?.browser_specific_settings?.gecko?.data_collection_permissions
if (!dcp || !Array.isArray(dcp.required) || !dcp.required.includes('none')) {
  throw new Error(
    'Firefox AMO requires browser_specific_settings.gecko.data_collection_permissions.required = ["none"]',
  )
}

const runtimeFiles = [
  'manifest.json',
  'background.js',
  'pair-bridge.js',
  'popup.html',
  'popup.css',
  'popup.js',
  'icons/icon16.png',
  'icons/icon32.png',
  'icons/icon48.png',
  'icons/icon96.png',
  'icons/icon128.png',
  '_locales/en/messages.json',
  '_locales/zh_CN/messages.json',
  '_locales/zh_TW/messages.json',
]

const manifestScripts = [
  ...(manifest.background?.scripts || []),
  ...(manifest.content_scripts || []).flatMap((cs) => cs.js || []),
]
for (const script of manifestScripts) {
  if (!runtimeFiles.includes(script)) {
    throw new Error(`Manifest script missing from runtimeFiles whitelist: ${script}`)
  }
}
for (const rel of runtimeFiles) {
  if (!existsSync(join(extDir, rel))) {
    throw new Error(`Missing required Firefox extension file: ${rel}`)
  }
}

// Static Mozilla addons-linter safety checks
for (const jsFile of ['background.js', 'pair-bridge.js', 'popup.js']) {
  const src = readFileSync(join(extDir, jsFile), 'utf8')
  const forbidden = [/\beval\s*\(/, /\bnew\s+Function\s*\(/, /\.innerHTML\s*=/, /\.outerHTML\s*=/]
  for (const re of forbidden) {
    if (re.test(src)) {
      throw new Error(`AMO linter guard failed in ${jsFile}: matched ${re}`)
    }
  }
}

const popupHtml = readFileSync(join(extDir, 'popup.html'), 'utf8')
if (/\sstyle=|\son[a-z]+=|<style/i.test(popupHtml)) {
  throw new Error('AMO linter guard failed: inline style or handler in popup.html')
}

const customOut = parseOutArg(process.argv.slice(2))
const zipPath = customOut || join(defaultOutDir, `AnchorIP-Studio-Firefox-AMO_v${version}.zip`)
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
console.log(`Built Firefox AMO package: ${zipPath} (${(bytes / 1024).toFixed(1)} KiB)`)
