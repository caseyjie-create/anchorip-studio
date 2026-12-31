import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import {
  buildReleaseNotesMarkdown,
  extractVersionSection,
  findPreviousVersion,
} from './extract-release-notes.mjs'

const SAMPLE_CHANGELOG = `# Changelog

## [1.3.3] - 2026-12-29

### 中文更新说明
- 修复网关空闲连接泄漏与配额恢复复核问题。

### English Release Notes
- Fixed idle tunnel leaks and quota rollover re-verification.

---

## [1.3.2] - 2026-12-28

- Embedded WebView2 bootstrapper.
`

test('extractVersionSection extracts exact bilingual block and rejects forbidden terms', () => {
  const sec = extractVersionSection(SAMPLE_CHANGELOG, 'v1.3.3')
  assert.equal(sec.version, '1.3.3')
  assert.match(sec.body, /修复网关空闲连接泄漏/)
  assert.match(sec.body, /Fixed idle tunnel leaks/)
  assert.equal(sec.body.includes('WebView2'), false)
  assert.equal(findPreviousVersion(SAMPLE_CHANGELOG, '1.3.3'), '1.3.2')

  assert.throws(() => extractVersionSection(SAMPLE_CHANGELOG, '9.9.9'), /missing section/)
  assert.throws(
    () =>
      extractVersionSection(
        '## [2.0.0]\n- 不要使用机场节点\n',
        '2.0.0',
      ),
    /forbidden compliance term/,
  )
})

test('buildReleaseNotesMarkdown appends quick install, SHA-256 table, and compare URL', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'anchor-rn-test-'))
  const digest = 'a'.repeat(64)
  fs.writeFileSync(
    path.join(tmp, 'AnchorIP-Studio_1.3.3_x64-setup.exe.sha256'),
    `${digest}  AnchorIP-Studio_1.3.3_x64-setup.exe\n`,
  )
  const md = buildReleaseNotesMarkdown({
    changelogText: SAMPLE_CHANGELOG,
    version: '1.3.3',
    artifactsDir: tmp,
  })
  assert.match(md, /# AnchorIP Studio v1\.3\.3/)
  assert.match(md, /brew install --cask caseyjie-create\/tap\/anchorip-studio/)
  assert.ok(md.includes('/releases/download/v1.3.3/AnchorIP-Studio_1.3.3_x64-setup.exe'))
  assert.ok(!md.includes('dl.anchor-ip.cc/releases/'))
  assert.match(md, new RegExp(`\\| \`AnchorIP-Studio_1\\.3\\.3_x64-setup\\.exe\` \\| \`${digest}\` \\|`))
  assert.match(md, /compare\/v1\.3\.2\.\.\.v1\.3\.3/)
  fs.rmSync(tmp, { recursive: true, force: true })
})
