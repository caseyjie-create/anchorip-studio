import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export function defaultPairingPath() {
  return path.join(os.homedir(), '.anchorip-cli.json')
}

export function parseAnchorYaml(text) {
  const out = {
    line: null,
    lineId: null,
    localPort: null,
    verifyExit: true,
    strictMode: true,
  }
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const idx = line.indexOf(':')
    if (idx < 0) continue
    const key = line.slice(0, idx).trim()
    let val = line.slice(idx + 1).trim()
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1)
    }
    if (key === 'line') out.line = val || null
    else if (key === 'line_id' || key === 'lineId') out.lineId = val || null
    else if (key === 'local_port' || key === 'localPort') {
      const n = Number(val)
      if (Number.isInteger(n) && n > 0) out.localPort = n
    } else if (key === 'verify_exit' || key === 'verifyExit') out.verifyExit = val !== 'false'
    else if (key === 'strict_mode' || key === 'strictMode') out.strictMode = val !== 'false'
  }
  return out
}

export function findProjectConfig(startDir = process.cwd()) {
  let cur = path.resolve(startDir)
  while (true) {
    const candidate = path.join(cur, '.anchor-ip.yaml')
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      const raw = fs.readFileSync(candidate, 'utf8')
      return {
        filePath: candidate,
        ...parseAnchorYaml(raw),
      }
    }
    const parent = path.dirname(cur)
    if (parent === cur) return null
    cur = parent
  }
}

export function resolvePairingConfig({ env = process.env, configFilePath = defaultPairingPath() } = {}) {
  let port = Number(env.ANCHORIP_STUDIO_PORT) || 0
  let token = (env.ANCHORIP_STUDIO_TOKEN || '').trim()

  if (!token && fs.existsSync(configFilePath)) {
    try {
      const saved = JSON.parse(fs.readFileSync(configFilePath, 'utf8'))
      if (!port && saved.port) port = Number(saved.port) || 0
      if (saved.token) token = String(saved.token).trim()
    } catch {
      // Ignore malformed pairing file
    }
  }
  return {
    port: port || 18199,
    token,
  }
}

export function savePairingConfig({ port, token, configFilePath = defaultPairingPath() }) {
  const cleanPort = Number(port) || 18199
  const cleanToken = String(token || '').trim()
  if (!cleanToken) throw new Error('无效配对令牌')
  fs.writeFileSync(
    configFilePath,
    JSON.stringify({ port: cleanPort, token: cleanToken, updatedAt: new Date().toISOString() }, null, 2),
    { mode: 0o600 },
  )
  return { port: cleanPort, configFilePath }
}

export async function fetchStudioStatus({ port, token, fetchImpl = fetch }) {
  if (!token) {
    throw new Error(
      '尚未配对 AnchorIP Studio 本地 API。请先在客户端复制配对码并运行：anchor pair 18199:ast_...',
    )
  }
  const res = await fetchImpl(`http://127.0.0.1:${port}/api/v1/status`, {
    headers: { Authorization: `Bearer ${token}` },
  })
  if (!res.ok) {
    throw new Error(`AnchorIP Studio 本地 API 返回 HTTP ${res.status}（请核对配对令牌）`)
  }
  return await res.json()
}

export function buildProxyEnvPatch(line) {
  const httpProxy = `http://127.0.0.1:${line.localPort}`
  const socksProxy = `socks5h://127.0.0.1:${line.localPort}`
  return {
    HTTP_PROXY: httpProxy,
    HTTPS_PROXY: httpProxy,
    ALL_PROXY: socksProxy,
    http_proxy: httpProxy,
    https_proxy: httpProxy,
    all_proxy: socksProxy,
    NO_PROXY: '127.0.0.1,localhost',
    ANCHOR_IP_LINE: line.name,
    ANCHOR_IP_PORT: String(line.localPort),
  }
}

/**
 * Fail-Closed Pre-Flight Verification: resolves target line, rejects disabled or Kill-Switch paused lines,
 * and returns the exact proxy environment variables to inject into the wrapped developer command.
 */
export async function verifyLineForRun({
  port,
  token,
  targetLineId = null,
  targetLocalPort = null,
  targetLineName = null,
  fetchImpl = fetch,
  retryDelayMs = 750,
  maxVerifyingRetries = 4,
}) {
  let status = await fetchStudioStatus({ port, token, fetchImpl })
  const lines = status.lines || []
  if (lines.length === 0) {
    const err = new Error('AnchorIP Studio 当前未配置任何固定专线')
    err.exitCode = 2
    throw err
  }

  let matched = null
  if (targetLineId) {
    matched = lines.find((l) => l.id === targetLineId) || null
  }
  if (!matched && targetLocalPort) {
    matched = lines.find((l) => Number(l.localPort) === Number(targetLocalPort)) || null
  }
  if (!matched && targetLineName) {
    const q = String(targetLineName).trim().toLowerCase()
    matched =
      lines.find((l) => l.name.toLowerCase() === q) ||
      lines.find((l) => String(l.localPort) === q) ||
      lines.find((l) => l.name.toLowerCase().includes(q)) ||
      null
  }
  if (!matched && !targetLineId && !targetLocalPort && !targetLineName) {
    matched = lines.find((l) => l.enabled) || lines[0]
  }

  if (!matched) {
    const err = new Error(
      `未在 AnchorIP Studio 中找到目标专线 (${targetLineName || targetLineId || `:${targetLocalPort}`})`,
    )
    err.exitCode = 2
    throw err
  }

  if (!matched.enabled) {
    const err = new Error(`固定专线「${matched.name}」(:${matched.localPort}) 未启用，已阻止运行`)
    err.exitCode = 2
    throw err
  }

  let snap = (status.snapshots || []).find((s) => s.lineId === matched.id) || null
  let attempts = 0
  while (snap?.gateState === 'verifying' && attempts < maxVerifyingRetries) {
    attempts += 1
    await new Promise((resolve) => setTimeout(resolve, retryDelayMs))
    status = await fetchStudioStatus({ port, token, fetchImpl })
    snap = (status.snapshots || []).find((s) => s.lineId === matched.id) || null
  }

  if (snap && snap.gateState === 'verifying') {
    const err = new Error(
      `[零真空复核中] 专线「${matched.name}」(:${matched.localPort}) 正在执行固定出口一致性复核（${snap.pauseReason || '核验通过前暂不放行'}），请稍候 1~2 秒重试`,
    )
    err.exitCode = 2
    throw err
  }

  if (snap && snap.gateState !== 'active') {
    const err = new Error(
      `[Fail-Closed 阻断] 专线「${matched.name}」(:${matched.localPort}) 当前处于 ${snap.gateState} 状态：${snap.pauseReason || '已触发防漂移熔断'}，已拒绝执行命令以防暴露真实 IP`,
    )
    err.exitCode = 2
    throw err
  }

  const probe = status.probes?.[matched.id] || null
  return {
    line: matched,
    snapshot: snap,
    probe,
    envPatch: buildProxyEnvPatch(matched),
  }
}

function quoteWindowsCmdToken(arg) {
  const s = String(arg ?? '')
  if (s.length > 0 && !/[\s"&|<>^()%!]/.test(s)) {
    return s
  }
  // Escape embedded double quotes and trailing backslashes for Windows CommandLineToArgvW + cmd.exe
  const escaped = s
    .replace(/(\\*)"/g, '$1$1\\"')
    .replace(/(\\+)$/, '$1$1')
  return `"${escaped}"`
}

/**
 * Builds a platform-safe `child_process.spawn` invocation that supports Windows `.cmd` shims
 * (like `claude`, `codex`, `pnpm`) while preserving spaces & special characters inside arguments
 * and avoiding Node's `DEP0190` (`shell: true` with args array) pitfall.
 */
export function buildSpawnSpec(argv, platform = process.platform, env = process.env) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new Error('缺少要执行的命令')
  }
  if (platform !== 'win32') {
    return {
      command: argv[0],
      args: argv.slice(1),
      options: { shell: false },
    }
  }
  // Direct `.exe` binaries on Windows do not need cmd.exe wrapping at all
  if (/\.exe$/i.test(argv[0])) {
    return {
      command: argv[0],
      args: argv.slice(1),
      options: { shell: false },
    }
  }
  const comspec = env.ComSpec || env.COMSPEC || 'cmd.exe'
  const cmdLine = `"${argv.map(quoteWindowsCmdToken).join(' ')}"`
  return {
    command: comspec,
    args: ['/d', '/s', '/c', cmdLine],
    options: { shell: false, windowsVerbatimArguments: true },
  }
}
