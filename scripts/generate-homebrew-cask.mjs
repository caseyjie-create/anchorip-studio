#!/usr/bin/env node
/**
 * Generates a Homebrew Cask formula (`Casks/anchorip-studio.rb`) for AnchorIP Studio
 * supporting both Apple Silicon (`aarch64`) and Intel (`x64`) macOS DMGs.
 *
 * Includes a `postflight` quarantine cleanup for ad-hoc signed releases so users installing
 * via `brew install --cask caseyjie-create/tap/anchorip-studio` can launch smoothly with
 * zero "damaged app" Gatekeeper wall. Pass `--notarized` once Apple Developer notarization
 * is enabled to omit the quarantine postflight & caveat automatically.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

const SHA256_RE = /^[0-9a-f]{64}$/i
const VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/

export function parseSha256File(rawText) {
  const token = String(rawText || '')
    .trim()
    .split(/\s+/)[0]
    ?.toLowerCase()
  if (!token || !SHA256_RE.test(token)) {
    throw new Error(`Invalid SHA-256 checksum content: ${JSON.stringify(rawText)}`)
  }
  return token
}

export function renderHomebrewCask({
  version,
  armSha256,
  intelSha256,
  notarized = false,
}) {
  const cleanVer = String(version || '')
    .trim()
    .replace(/^v/i, '')
  if (!VERSION_RE.test(cleanVer)) {
    throw new Error(`Invalid semver version: ${version}`)
  }
  const cleanArm = String(armSha256 || '').trim().toLowerCase()
  const cleanIntel = String(intelSha256 || '').trim().toLowerCase()
  if (!SHA256_RE.test(cleanArm)) {
    throw new Error(`Invalid Apple Silicon SHA-256: ${armSha256}`)
  }
  if (!SHA256_RE.test(cleanIntel)) {
    throw new Error(`Invalid Intel SHA-256: ${intelSha256}`)
  }

  const postflightBlock = notarized
    ? ''
    : `
  postflight do
    # Strip browser/download quarantine flag on ad-hoc signed builds so macOS Sequoia /
    # Apple Silicon opens smoothly without the Gatekeeper "damaged app" dialog.
    system_command "/usr/bin/xattr",
                   args: ["-cr", "#{appdir}/AnchorIP Studio.app"],
                   sudo: false,
                   must_succeed: false
  end
`

  const caveatsBlock = notarized
    ? ''
    : `
  caveats <<~EOS
    AnchorIP Studio has been installed to /Applications/AnchorIP Studio.app.
    If macOS still blocks the first launch, run once:
      xattr -cr "/Applications/AnchorIP Studio.app"
  EOS
`

  return `cask "anchorip-studio" do
  arch arm: "aarch64", intel: "x64"

  version "${cleanVer}"
  sha256 arm:   "${cleanArm}",
         intel: "${cleanIntel}"

  url "https://github.com/caseyjie-create/anchorip-studio/releases/download/v\#{version}/AnchorIP-Studio_\#{version}_\#{arch}.dmg",
      verified: "github.com/caseyjie-create/anchorip-studio/"
  name "AnchorIP Studio"
  desc "Fixed residential IP gateway, drift kill-switch, and isolated workspace launcher"
  homepage "https://anchor-ip.cc/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :monterey"

  app "AnchorIP Studio.app"
${postflightBlock}
  zap trash: [
    "~/Library/Application Support/AnchorIPStudio",
    "~/Library/Caches/cc.anchorip.studio",
    "~/Library/Preferences/cc.anchorip.studio.plist",
    "~/Library/Saved Application State/cc.anchorip.studio.savedState",
  ]
${caveatsBlock}end
`
}

function parseCliArgs(argv) {
  const args = {}
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--notarized') {
      args.notarized = true
    } else if (a.startsWith('--') && i + 1 < argv.length) {
      args[a.slice(2)] = argv[i + 1]
      i += 1
    }
  }
  return args
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` || process.argv[1]?.endsWith('generate-homebrew-cask.mjs')) {
  const args = parseCliArgs(process.argv.slice(2))
  const version = args.version
  const armSha256 = args['arm-sha256-file']
    ? parseSha256File(readFileSync(args['arm-sha256-file'], 'utf8'))
    : args['arm-sha256']
  const intelSha256 = args['intel-sha256-file']
    ? parseSha256File(readFileSync(args['intel-sha256-file'], 'utf8'))
    : args['intel-sha256']

  const ruby = renderHomebrewCask({
    version,
    armSha256,
    intelSha256,
    notarized: Boolean(args.notarized),
  })

  if (args.out) {
    mkdirSync(dirname(args.out), { recursive: true })
    writeFileSync(args.out, ruby, 'utf8')
    console.log(`Generated Homebrew Cask -> ${args.out} (v${String(version).replace(/^v/i, '')})`)
  } else {
    process.stdout.write(ruby)
  }
}
