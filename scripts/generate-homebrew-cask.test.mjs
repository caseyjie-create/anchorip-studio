import test from 'node:test'
import assert from 'node:assert/strict'
import { parseSha256File, renderHomebrewCask } from './generate-homebrew-cask.mjs'

const ARM_SHA = 'fee079a1fe454c32d442578dbaceb3ba55e6f20f1c6e2d4ffc48abdf8ef7b405'
const INTEL_SHA = 'd815d420f4996f2317abccc408134b821647cfce8ddfdfd4194a10784b2dc737'

test('parseSha256File extracts 64-hex hash from standard sha256sum output', () => {
  assert.equal(
    parseSha256File(`${ARM_SHA}  AnchorIP-Studio_1.3.1_aarch64.dmg\n`),
    ARM_SHA,
  )
  assert.throws(() => parseSha256File('not-a-hash  file.dmg'))
})

test('renderHomebrewCask emits multi-arch cask with quarantine postflight for ad-hoc builds', () => {
  const rb = renderHomebrewCask({
    version: 'v1.3.1',
    armSha256: ARM_SHA,
    intelSha256: INTEL_SHA,
  })
  assert.match(rb, /cask "anchorip-studio" do/)
  assert.match(rb, /arch arm: "aarch64", intel: "x64"/)
  assert.match(rb, /version "1\.3\.1"/)
  assert.match(rb, new RegExp(`arm:\\s+"${ARM_SHA}"`))
  assert.match(rb, new RegExp(`intel:\\s+"${INTEL_SHA}"`))
  assert.match(rb, /app "AnchorIP Studio\.app"/)
  assert.match(rb, /postflight do/)
  assert.match(rb, /\/usr\/bin\/xattr/)
  assert.match(rb, /must_succeed: false/)
  assert.match(rb, /~\/Library\/Application Support\/AnchorIPStudio/)
})

test('renderHomebrewCask omits quarantine postflight when notarized=true', () => {
  const rb = renderHomebrewCask({
    version: '1.3.2',
    armSha256: ARM_SHA,
    intelSha256: INTEL_SHA,
    notarized: true,
  })
  assert.doesNotMatch(rb, /postflight do/)
  assert.doesNotMatch(rb, /xattr -cr/)
})

test('renderHomebrewCask rejects malformed version or checksum', () => {
  assert.throws(() =>
    renderHomebrewCask({ version: 'latest', armSha256: ARM_SHA, intelSha256: INTEL_SHA }),
  )
  assert.throws(() =>
    renderHomebrewCask({ version: '1.3.1', armSha256: 'abc', intelSha256: INTEL_SHA }),
  )
})
