import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const DEFAULT_ROOT = path.resolve(__dirname, '..')
const FORBIDDEN_TERMS = ['机场', '订阅节点', '翻墙', '科学上网']
const REPO_URL = 'https://github.com/caseyjie-create/anchorip-studio'

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

export function extractVersionSection(changelogText, version) {
  const cleanVer = String(version || '').trim().replace(/^v/i, '')
  if (!/^\d+\.\d+\.\d+$/.test(cleanVer)) {
    throw new Error(`Invalid semver version: "${version}"`)
  }
  const lines = String(changelogText || '').split(/\r?\n/)
  const headerRe = new RegExp(`^##\\s+\\[v?${escapeRegExp(cleanVer)}\\]`)
  const startIdx = lines.findIndex((line) => headerRe.test(line.trim()))
  if (startIdx < 0) {
    throw new Error(`CHANGELOG.md is missing section "## [${cleanVer}]"`)
  }
  let endIdx = lines.length
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    if (/^##\s+/.test(lines[i].trim())) {
      endIdx = i
      break
    }
  }
  let bodyLines = lines.slice(startIdx + 1, endIdx)
  while (bodyLines.length > 0 && bodyLines[0].trim() === '') bodyLines.shift()
  while (bodyLines.length > 0 && (bodyLines.at(-1).trim() === '' || bodyLines.at(-1).trim() === '---')) {
    bodyLines.pop()
  }
  const body = bodyLines.join('\n').trim()
  if (!body) {
    throw new Error(`CHANGELOG.md section "## [${cleanVer}]" is empty`)
  }
  for (const term of FORBIDDEN_TERMS) {
    if (body.includes(term)) {
      throw new Error(`CHANGELOG.md section "${cleanVer}" contains forbidden compliance term: ${term}`)
    }
  }
  return {
    version: cleanVer,
    header: lines[startIdx].trim(),
    body,
  }
}

export function findPreviousVersion(changelogText, version) {
  const cleanVer = String(version || '').trim().replace(/^v/i, '')
  const lines = String(changelogText || '').split(/\r?\n/)
  let seenCurrent = false
  for (const line of lines) {
    const m = /^##\s+\[v?(\d+\.\d+\.\d+)\]/.exec(line.trim())
    if (!m) continue
    if (!seenCurrent) {
      if (m[1] === cleanVer) seenCurrent = true
      continue
    }
    return m[1]
  }
  return null
}

export function collectSha256Entries(artifactsDir) {
  if (!artifactsDir || !fs.existsSync(artifactsDir)) return []
  const files = fs
    .readdirSync(artifactsDir)
    .filter((f) => f.endsWith('.sha256'))
    .sort()
  const entries = []
  for (const file of files) {
    const raw = fs.readFileSync(path.join(artifactsDir, file), 'utf8').trim()
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(raw)
    if (match) {
      entries.push({ file: match[2].trim(), sha256: match[1].toLowerCase() })
    }
  }
  return entries
}

export function buildReleaseNotesMarkdown({
  changelogText,
  version,
  artifactsDir = null,
}) {
  const { version: cleanVer, body } = extractVersionSection(changelogText, version)
  const prevVer = findPreviousVersion(changelogText, cleanVer)
  const shaEntries = collectSha256Entries(artifactsDir)

  const parts = [
    `# AnchorIP Studio v${cleanVer}`,
    '',
    body,
    '',
    '---',
    '',
    '## Quick Install / 快速安装',
    '',
    `- **Windows x64 (NSIS, WebView2 bootstrapper included)** · [AnchorIP-Studio_${cleanVer}_x64-setup.exe](${REPO_URL}/releases/download/v${cleanVer}/AnchorIP-Studio_${cleanVer}_x64-setup.exe)`,
    `- **macOS (Homebrew — Apple Silicon & Intel)**: \`brew install --cask caseyjie-create/tap/anchorip-studio\``,
    `- **macOS Apple Silicon (M1–M4)**: [AnchorIP-Studio_${cleanVer}_aarch64.dmg](${REPO_URL}/releases/download/v${cleanVer}/AnchorIP-Studio_${cleanVer}_aarch64.dmg)`,
    `- **macOS Intel (x64)**: [AnchorIP-Studio_${cleanVer}_x64.dmg](${REPO_URL}/releases/download/v${cleanVer}/AnchorIP-Studio_${cleanVer}_x64.dmg)`,
    `- **Browser Extensions**: [Chrome Web Store (1-Click)](https://chromewebstore.google.com/detail/kdpogkpgcchbcicaajdnbofbdhndmjph) · [Microsoft Edge Add-ons Store (1-Click)](https://microsoftedge.microsoft.com/addons/detail/lhnegbihpbapcfdmopedepihpfmchapl) · [Mozilla Firefox Add-ons / AMO (1-Click)](https://addons.mozilla.org/firefox/addon/anchorip-container-router/) · [Chrome Offline ZIP](${REPO_URL}/releases/download/v${cleanVer}/AnchorIP-Chrome-Extension_v${cleanVer}.zip) · [Firefox Offline ZIP](${REPO_URL}/releases/download/v${cleanVer}/AnchorIP-Firefox-Extension_v${cleanVer}.zip)`,
    '- **Docs & Online IP Check**: [anchor-ip.cc](https://anchor-ip.cc) · [Download Mirrors](https://anchor-ip.cc/download/) · [IP Check](https://anchor-ip.cc/check/)',
  ]

  if (shaEntries.length > 0) {
    parts.push('', '## SHA-256 Checksums / 校验摘要', '', '| File | SHA-256 |', '| --- | --- |')
    for (const item of shaEntries) {
      parts.push(`| \`${item.file}\` | \`${item.sha256}\` |`)
    }
  }

  if (prevVer) {
    parts.push(
      '',
      `**Full Changelog**: ${REPO_URL}/compare/v${prevVer}...v${cleanVer}`,
    )
  }

  return `${parts.join('\n')}\n`
}

function getArgValue(argv, flag) {
  const idx = argv.indexOf(flag)
  return idx >= 0 && idx + 1 < argv.length ? argv[idx + 1] : null
}

function main() {
  const argv = process.argv.slice(2)
  const root = DEFAULT_ROOT
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'))
  const changelogPath = path.join(root, 'CHANGELOG.md')
  const changelogText = fs.readFileSync(changelogPath, 'utf8')

  if (argv.includes('--verify')) {
    const { version, body } = extractVersionSection(changelogText, pkg.version)
    const hasZh = /[\u4e00-\u9fa5]{8,}/.test(body)
    const hasEn = /[A-Za-z]{4,}\s+[A-Za-z]{4,}/.test(body)
    if (!hasZh || !hasEn) {
      throw new Error(`CHANGELOG.md section "## [${version}]" must contain both Chinese and English notes`)
    }
    console.log(`Verified bilingual CHANGELOG.md section for v${version} (${body.length} chars)`)
    return
  }

  const version = getArgValue(argv, '--version') || pkg.version
  const artifactsDir = getArgValue(argv, '--artifacts-dir')
  const outPath = getArgValue(argv, '--out')
  const md = buildReleaseNotesMarkdown({
    changelogText,
    version,
    artifactsDir: artifactsDir ? path.resolve(process.cwd(), artifactsDir) : null,
  })
  if (outPath) {
    const fullOut = path.resolve(process.cwd(), outPath)
    fs.mkdirSync(path.dirname(fullOut), { recursive: true })
    fs.writeFileSync(fullOut, md, 'utf8')
    console.log(`Wrote release notes for v${version} to ${fullOut} (${md.length} chars)`)
  } else {
    process.stdout.write(md)
  }
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isDirectRun) {
  main()
}
