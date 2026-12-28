import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '..')
const extDir = join(root, 'packages', 'browser-extension')
const outDir = join(root, 'dist', 'chrome-web-store')

const manifestPath = join(extDir, 'manifest.json')
const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
const version = manifest.version

if (!/^\d+\.\d+\.\d+$/.test(version)) {
  throw new Error(`Invalid manifest version: ${version}`)
}

// Strict runtime whitelist — excludes README.md, tests, and OS clutter.
const runtimeFiles = [
  'manifest.json',
  'background.js',
  'pac-builder.js',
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

// 1. Validate all required runtime files exist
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
for (const jsFile of ['background.js', 'pac-builder.js', 'popup.js']) {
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

// 4. Create clean POSIX-slash ZIP via Python zipfile (deterministic & Chrome Web Store compliant)
mkdirSync(outDir, { recursive: true })
const zipName = `AnchorIP-Studio-Chrome-Web-Store_v${version}.zip`
const zipPath = join(outDir, zipName)

const pyScript = `
import os, sys, zipfile
ext_dir = sys.argv[1]
zip_path = sys.argv[2]
files = sys.argv[3:]
with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for rel in files:
        full = os.path.join(ext_dir, rel.replace('/', os.sep))
        info = zipfile.ZipInfo(rel)
        info.date_time = (2026, 12, 28, 0, 0, 0)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        with open(full, 'rb') as f:
            zf.writestr(info, f.read())
with zipfile.ZipFile(zip_path, 'r') as zf:
    names = zf.namelist()
    print(f'Verified {len(names)} entries in {zip_path}:')
    for n in names:
        print('  -', n)
`

execFileSync('python', ['-c', pyScript, extDir, zipPath, ...runtimeFiles], {
  stdio: 'inherit',
})

const bytes = statSync(zipPath).size
console.log(`Built Chrome Web Store package: ${zipPath} (${(bytes / 1024).toFixed(1)} KiB)`)
