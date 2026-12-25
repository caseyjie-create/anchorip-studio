/**
 * Zero-dependency ISO/IEC 18004 QR Code Matrix Generator (Byte Mode, ECC Level L, Versions 1..6).
 * Generates 100% offline local SVG paths so LAN credentials never leave the user's device.
 */

interface QrVersionSpec {
  version: number
  size: number
  totalCodewords: number
  ecCodewordsPerBlock: number
  blocks: number
  align: number[]
}

const VERSION_SPECS: QrVersionSpec[] = [
  { version: 1, size: 21, totalCodewords: 26, ecCodewordsPerBlock: 7, blocks: 1, align: [] },
  { version: 2, size: 25, totalCodewords: 44, ecCodewordsPerBlock: 10, blocks: 1, align: [6, 18] },
  { version: 3, size: 29, totalCodewords: 70, ecCodewordsPerBlock: 15, blocks: 1, align: [6, 22] },
  { version: 4, size: 33, totalCodewords: 100, ecCodewordsPerBlock: 20, blocks: 1, align: [6, 26] },
  { version: 5, size: 37, totalCodewords: 134, ecCodewordsPerBlock: 26, blocks: 1, align: [6, 30] },
  { version: 6, size: 41, totalCodewords: 172, ecCodewordsPerBlock: 18, blocks: 2, align: [6, 34] },
]

// Precomputed GF(256) exp/log tables with primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512)
const GF_LOG = new Uint8Array(256)
;(() => {
  let x = 1
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x
    GF_LOG[x] = i
    x <<= 1
    if (x & 0x100) x ^= 0x11d
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255]
  }
})()

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0
  return GF_EXP[GF_LOG[a] + GF_LOG[b]]
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1])
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1)
    const root = GF_EXP[i]
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j]
      next[j + 1] ^= gfMul(poly[j], root)
    }
    poly = next
  }
  return poly
}

function rsComputeRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen)
  const rem = new Uint8Array(ecLen)
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ rem[0]
    rem.copyWithin(0, 1)
    rem[ecLen - 1] = 0
    for (let j = 0; j < ecLen; j += 1) {
      rem[j] ^= gfMul(gen[j + 1], factor)
    }
  }
  return rem
}

export function encodeQrMatrix(text: string): boolean[][] | null {
  const utf8 = new TextEncoder().encode(text)
  const spec = VERSION_SPECS.find(
    (s) => utf8.length + 2 <= s.totalCodewords - s.ecCodewordsPerBlock * s.blocks,
  )
  if (!spec) return null

  const dataCapacity = spec.totalCodewords - spec.ecCodewordsPerBlock * spec.blocks
  const bits: number[] = []
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >> i) & 1)
    }
  }

  // Byte mode (0100) + 8-bit character count
  pushBits(0b0100, 4)
  pushBits(utf8.length, 8)
  for (const b of utf8) pushBits(b, 8)

  const maxBits = dataCapacity * 8
  const term = Math.min(4, maxBits - bits.length)
  pushBits(0, term)
  while (bits.length % 8 !== 0) bits.push(0)

  const dataBytes = new Uint8Array(dataCapacity)
  let byteIdx = 0
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0
    for (let b = 0; b < 8; b += 1) v = (v << 1) | bits[i + b]
    dataBytes[byteIdx] = v
    byteIdx += 1
  }
  let padToggle = true
  while (byteIdx < dataCapacity) {
    dataBytes[byteIdx] = padToggle ? 0xec : 0x11
    padToggle = !padToggle
    byteIdx += 1
  }

  // Split into RS blocks & interleave
  const blockDataLen = dataCapacity / spec.blocks
  const dataBlocks: Uint8Array[] = []
  const ecBlocks: Uint8Array[] = []
  for (let b = 0; b < spec.blocks; b += 1) {
    const slice = dataBytes.subarray(b * blockDataLen, (b + 1) * blockDataLen)
    dataBlocks.push(slice)
    ecBlocks.push(rsComputeRemainder(slice, spec.ecCodewordsPerBlock))
  }

  const finalCodewords: number[] = []
  for (let i = 0; i < blockDataLen; i += 1) {
    for (let b = 0; b < spec.blocks; b += 1) finalCodewords.push(dataBlocks[b][i])
  }
  for (let i = 0; i < spec.ecCodewordsPerBlock; i += 1) {
    for (let b = 0; b < spec.blocks; b += 1) finalCodewords.push(ecBlocks[b][i])
  }

  const { size } = spec
  const modules: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false))
  const isFunc: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false))

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      modules[r][c] = dark
      isFunc[r][c] = true
    }
  }

  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6
        const onRing = dr === 0 || dr === 6 || dc === 0 || dc === 6
        const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4
        setFunc(top + dr, left + dc, inOuter && (onRing || inCore))
      }
    }
  }

  drawFinder(0, 0)
  drawFinder(0, size - 7)
  drawFinder(size - 7, 0)

  for (let i = 8; i < size - 8; i += 1) {
    setFunc(6, i, i % 2 === 0)
    setFunc(i, 6, i % 2 === 0)
  }

  for (const ar of spec.align) {
    for (const ac of spec.align) {
      if ((ar === 6 && ac === 6) || (ar === 6 && ac === size - 7) || (ar === size - 7 && ac === 6)) {
        continue
      }
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc))
          setFunc(ar + dr, ac + dc, dist !== 1)
        }
      }
    }
  }

  // Dark module & reserve format regions
  setFunc(size - 8, 8, true)
  for (let i = 0; i < 9; i += 1) {
    if (!isFunc[8][i]) setFunc(8, i, false)
    if (!isFunc[i][8]) setFunc(i, 8, false)
  }
  for (let i = 0; i < 8; i += 1) {
    setFunc(8, size - 1 - i, false)
    if (i < 7) setFunc(size - 1 - i, 8, false)
  }

  // Place data + EC bits in 2-column zigzag + apply Mask 0 ((r + c) % 2 === 0)
  let bitCursor = 0
  const totalBits = finalCodewords.length * 8
  let upward = true
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step
      for (let dc = 0; dc < 2; dc += 1) {
        const c = right - dc
        if (isFunc[r][c]) continue
        let dark = false
        if (bitCursor < totalBits) {
          const cw = finalCodewords[bitCursor >> 3]
          dark = ((cw >> (7 - (bitCursor & 7))) & 1) === 1
          bitCursor += 1
        }
        if ((r + c) % 2 === 0) dark = !dark
        modules[r][c] = dark
      }
    }
    upward = !upward
  }

  // Write BCH(15,5) format bits for ECC Level L (01) + Mask 0 (000) -> 0x77c4
  const FORMAT_L_MASK0 = 0x77c4
  const tlCoords: [number, number][] = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ]
  for (let i = 0; i < 15; i += 1) {
    const bit = ((FORMAT_L_MASK0 >> (14 - i)) & 1) === 1
    const [r, c] = tlCoords[i]
    modules[r][c] = bit
    if (i < 7) {
      modules[size - 1 - i][8] = bit
    } else {
      modules[8][size - 15 + i] = bit
    }
  }

  return modules
}
