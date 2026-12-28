import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = resolve(here, '..')
const extDir = join(root, 'packages', 'firefox-extension')
const outDir = join(root, 'dist', 'firefox-amo')

const manifest = JSON.parse(readFileSync(join(extDir, 'manifest.json'), 'utf8'))
const version = manifest.version

if (!/^\d+\.\d+\.\d+$/.test(version)) {
  throw new Error(`Invalid manifest version: ${version}`)
}

const dcp = manifest?.browser_specific_settings?.gecko?.data_collection_permissions
if (!dcp || !Array.isArray(dcp.required) || !dcp.required.includes('none')) {
  throw new Error('Firefox AMO requires browser_specific_settings.gecko.data_collection_permissions.required = ["none"]')
}

const runtimeFiles = [
  'manifest.json',
  'background.js',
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

for (const rel of runtimeFiles) {
  if (!existsSync(join(extDir, rel))) {
    throw new Error(`Missing required Firefox extension file: ${rel}`)
  }
}

// Static Mozilla addons-linter safety checks
for (const jsFile of ['background.js', 'popup.js']) {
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

mkdirSync(outDir, { recursive: true })
const zipName = `AnchorIP-Studio-Firefox-AMO_v${version}.zip`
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
console.log(`Built Firefox AMO package: ${zipPath} (${(bytes / 1024).toFixed(1)} KiB)`)
