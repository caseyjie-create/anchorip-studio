#!/usr/bin/env node
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import readline from 'node:readline'
import { createStudioMcpHandler } from '../lib/server.mjs'

function loadPairingFallback() {
  const envPort = process.env.ANCHORIP_STUDIO_PORT || ''
  const envToken = (process.env.ANCHORIP_STUDIO_TOKEN || '').trim()
  let port = envPort
  let token = envToken
  if (!token) {
    const filePath = path.join(os.homedir(), '.anchorip-cli.json')
    if (fs.existsSync(filePath)) {
      try {
        const saved = JSON.parse(fs.readFileSync(filePath, 'utf8'))
        if (!port && saved.port) port = String(saved.port)
        if (saved.token) token = String(saved.token).trim()
      } catch {
        // Ignore malformed pairing file
      }
    }
  }
  return { baseUrl: `http://127.0.0.1:${port || '18199'}`, token }
}

const initial = loadPairingFallback()
const handle = createStudioMcpHandler({
  baseUrl: initial.baseUrl,
  token: initial.token,
  getConnectionConfig: loadPairingFallback,
})

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity })
let queue = Promise.resolve()
rl.on('line', (line) => {
  const trimmed = line.trim()
  if (!trimmed) return
  queue = queue.then(async () => {
    try {
      const req = JSON.parse(trimmed)
      const resp = await handle(req)
      if (resp) process.stdout.write(JSON.stringify(resp) + '\n')
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: String(err) } }) + '\n',
      )
    }
  })
})
