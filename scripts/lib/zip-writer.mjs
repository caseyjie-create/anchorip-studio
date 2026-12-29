import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { deflateRawSync } from 'node:zlib'

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let i = 0; i < 256; i += 1) {
    let c = i
    for (let j = 0; j < 8; j += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    }
    table[i] = c >>> 0
  }
  return table
})()

function crc32(buf) {
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
  }
  return (c ^ 0xffffffff) >>> 0
}

// Deterministic DOS timestamp: 2026-12-29 00:00:00
const DOS_TIME = 0
const DOS_DATE = ((2026 - 1980) << 9) | (12 << 5) | 29

/**
 * Writes a deterministic PKZIP archive with strict POSIX forward-slash (`/`) entry names
 * using only Node.js built-ins (zero Python dependency).
 *
 * @param {object} opts
 * @param {string} opts.baseDir
 * @param {string[]} opts.entries POSIX relative paths
 * @param {string} opts.outPath
 * @returns {string[]} Verified entry names stored in the archive
 */
export function writePosixZip({ baseDir, entries, outPath }) {
  const localParts = []
  const centralParts = []
  const storedNames = []
  let offset = 0

  for (const rawRel of entries) {
    const posixName = String(rawRel).replace(/\\/g, '/')
    if (!posixName || posixName.startsWith('/') || posixName.includes('..')) {
      throw new Error(`Unsafe ZIP entry name: ${rawRel}`)
    }
    const nameBuf = Buffer.from(posixName, 'utf8')
    const data = readFileSync(join(baseDir, ...posixName.split('/')))
    const compressed = deflateRawSync(data, { level: 9 })
    const useStore = compressed.length >= data.length
    const payload = useStore ? data : compressed
    const method = useStore ? 0 : 8
    const checksum = crc32(data)

    // Local File Header (30 bytes + filename)
    const lfh = Buffer.alloc(30 + nameBuf.length)
    lfh.writeUInt32LE(0x04034b50, 0) // signature
    lfh.writeUInt16LE(20, 4) // version needed: 2.0
    lfh.writeUInt16LE(0x0800, 6) // UTF-8 filename flag
    lfh.writeUInt16LE(method, 8)
    lfh.writeUInt16LE(DOS_TIME, 10)
    lfh.writeUInt16LE(DOS_DATE, 12)
    lfh.writeUInt32LE(checksum, 14)
    lfh.writeUInt32LE(payload.length, 18)
    lfh.writeUInt32LE(data.length, 22)
    lfh.writeUInt16LE(nameBuf.length, 26)
    lfh.writeUInt16LE(0, 28) // extra len
    nameBuf.copy(lfh, 30)

    localParts.push(lfh, payload)

    // Central Directory File Header (46 bytes + filename)
    const cdh = Buffer.alloc(46 + nameBuf.length)
    cdh.writeUInt32LE(0x02014b50, 0) // signature
    cdh.writeUInt16LE((3 << 8) | 20, 4) // made by Unix (3), spec 2.0
    cdh.writeUInt16LE(20, 6) // version needed: 2.0
    cdh.writeUInt16LE(0x0800, 8) // UTF-8 filename flag
    cdh.writeUInt16LE(method, 10)
    cdh.writeUInt16LE(DOS_TIME, 12)
    cdh.writeUInt16LE(DOS_DATE, 14)
    cdh.writeUInt32LE(checksum, 16)
    cdh.writeUInt32LE(payload.length, 20)
    cdh.writeUInt32LE(data.length, 24)
    cdh.writeUInt16LE(nameBuf.length, 28)
    cdh.writeUInt16LE(0, 30) // extra len
    cdh.writeUInt16LE(0, 32) // comment len
    cdh.writeUInt16LE(0, 34) // disk number
    cdh.writeUInt16LE(0, 36) // internal attrs
    cdh.writeUInt32LE((0o100644 << 16) >>> 0, 38) // regular file 0644
    cdh.writeUInt32LE(offset, 42)
    nameBuf.copy(cdh, 46)

    centralParts.push(cdh)
    offset += lfh.length + payload.length
    storedNames.push(posixName)
  }

  const centralSize = centralParts.reduce((sum, b) => sum + b.length, 0)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(0, 4)
  eocd.writeUInt16LE(0, 6)
  eocd.writeUInt16LE(storedNames.length, 8)
  eocd.writeUInt16LE(storedNames.length, 10)
  eocd.writeUInt32LE(centralSize, 12)
  eocd.writeUInt32LE(offset, 16)
  eocd.writeUInt16LE(0, 20)

  const archive = Buffer.concat([...localParts, ...centralParts, eocd])
  writeFileSync(outPath, archive)

  // Verify central directory contains zero backslashes
  for (const name of listZipEntryNames(archive)) {
    if (name.includes('\\')) {
      throw new Error(`ZIP central directory contains backslash path: ${name}`)
    }
  }
  return storedNames
}

export function listZipEntryNames(archiveBuf) {
  const names = []
  let eocdOffset = -1
  for (let i = archiveBuf.length - 22; i >= Math.max(0, archiveBuf.length - 65557); i -= 1) {
    if (archiveBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i
      break
    }
  }
  if (eocdOffset < 0) {
    throw new Error('Invalid ZIP: EOCD record not found')
  }
  const total = archiveBuf.readUInt16LE(eocdOffset + 10)
  let pos = archiveBuf.readUInt32LE(eocdOffset + 16)
  for (let i = 0; i < total; i += 1) {
    if (archiveBuf.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error(`Invalid ZIP central directory signature at ${pos}`)
    }
    const nameLen = archiveBuf.readUInt16LE(pos + 28)
    const extraLen = archiveBuf.readUInt16LE(pos + 30)
    const commentLen = archiveBuf.readUInt16LE(pos + 32)
    names.push(archiveBuf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8'))
    pos += 46 + nameLen + extraLen + commentLen
  }
  return names
}
