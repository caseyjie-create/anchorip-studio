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
    nodeUseEnvProxy: true,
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
    } else {
      const commentIdx = val.search(/\s+#/)
      if (commentIdx >= 0) {
        val = val.slice(0, commentIdx).trim()
      }
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1)
      }
    }
    if (key === 'line') out.line = val || null
    else if (key === 'line_id' || key === 'lineId') {
      if (!val.trim()) throw Object.assign(new Error('项目专线 line_id 不能为空'), { exitCode: 2 })
      out.lineId = val
    } else if (key === 'local_port' || key === 'localPort') {
      const n = Number(val)
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        throw Object.assign(new Error('项目专线 local_port 无效'), { exitCode: 2 })
      }
      out.localPort = n
    } else if (key === 'verify_exit' || key === 'verifyExit') out.verifyExit = val !== 'false'
    else if (key === 'strict_mode' || key === 'strictMode') out.strictMode = val !== 'false'
    else if (key === 'node_use_env_proxy' || key === 'nodeUseEnvProxy') {
      out.nodeUseEnvProxy = val !== 'false'
    }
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

export function parsePairingInput(rawInput) {
  const cleaned = String(rawInput || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/^(?:127\.0\.0\.1|localhost):/i, '')
    .trim()
  if (!cleaned) {
    return { port: 18199, token: '' }
  }
  const sep = cleaned.lastIndexOf(':')
  if (sep < 0) {
    return { port: 18199, token: cleaned }
  }
  const portCandidate = Number(cleaned.slice(0, sep).trim())
  const token = cleaned.slice(sep + 1).trim()
  const port =
    Number.isInteger(portCandidate) && portCandidate > 0 && portCandidate <= 65535
      ? portCandidate
      : 18199
  return { port, token }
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

export async function fetchStudioStatus({ port, token, fetchImpl = fetch, timeoutMs = 5000 }) {
  if (!token) {
    throw new Error(
      '尚未配对 AnchorIP Studio 本地 API。请先在客户端复制配对码并运行：anchor pair 18199:ast_...',
    )
  }
  const init = {
    headers: { Authorization: `Bearer ${token}` },
  }
  if (fetchImpl === fetch && typeof AbortSignal?.timeout === 'function' && timeoutMs > 0) {
    init.signal = AbortSignal.timeout(timeoutMs)
  }
  const res = await fetchImpl(`http://127.0.0.1:${port}/api/v1/status`, init)
  if (!res.ok) {
    throw new Error(`AnchorIP Studio 本地 API 返回 HTTP ${res.status}（请核对配对令牌）`)
  }
  return await res.json()
}

export async function fetchDeepDoctor({ port, token, fetchImpl = fetch, timeoutMs = 5000 }) {
  if (!token) throw new Error('尚未配对 AnchorIP Studio 本地 API')
  const init = { headers: { Authorization: `Bearer ${token}` } }
  if (fetchImpl === fetch && typeof AbortSignal?.timeout === 'function' && timeoutMs > 0) {
    init.signal = AbortSignal.timeout(timeoutMs)
  }
  const res = await fetchImpl(`http://127.0.0.1:${port}/api/v1/doctor/deep`, init)
  if (!res.ok) {
    throw new Error(`Deep Doctor API HTTP ${res.status}`)
  }
  return await res.json()
}

export function redactProxyEnvUrl(raw) {
  return String(raw || '').replace(/(:\/\/)([^/@\s]+)@/g, '$1***@')
}

export function inspectLocalEnvConflicts(env = process.env) {
  const issues = []
  const get = (k) => (typeof env[k] === 'string' && env[k].trim() ? env[k].trim() : null)
  if (get('HTTP_PROXY') && get('http_proxy') && get('HTTP_PROXY').toLowerCase() !== get('http_proxy').toLowerCase()) {
    issues.push(
      `HTTP_PROXY (${redactProxyEnvUrl(get('HTTP_PROXY'))}) conflicts with http_proxy (${redactProxyEnvUrl(get('http_proxy'))})`,
    )
  }
  if (get('HTTPS_PROXY') && get('https_proxy') && get('HTTPS_PROXY').toLowerCase() !== get('https_proxy').toLowerCase()) {
    issues.push(
      `HTTPS_PROXY (${redactProxyEnvUrl(get('HTTPS_PROXY'))}) conflicts with https_proxy (${redactProxyEnvUrl(get('https_proxy'))})`,
    )
  }
  for (const key of ['NO_PROXY', 'no_proxy']) {
    const val = get(key)
    if (val && val.split(',').some((tok) => tok.trim() === '*')) {
      issues.push(`${key}=${redactProxyEnvUrl(val)} contains wildcard * which disables proxy routing for all hosts!`)
    }
  }
  return issues
}

export function buildProxyEnvPatch(line, { nodeUseEnvProxy = true } = {}) {
  const httpProxy = `http://127.0.0.1:${line.localPort}`
  const socksProxy = `socks5h://127.0.0.1:${line.localPort}`
  const patch = {
    HTTP_PROXY: httpProxy,
    HTTPS_PROXY: httpProxy,
    ALL_PROXY: socksProxy,
    http_proxy: httpProxy,
    https_proxy: httpProxy,
    all_proxy: socksProxy,
    NO_PROXY: '127.0.0.1,localhost,::1,[::1]',
    no_proxy: '127.0.0.1,localhost,::1,[::1]',
    PI_PROXY_URL: httpProxy,
    ANCHOR_IP_LINE: line.name,
    ANCHOR_IP_PORT: String(line.localPort),
  }
  if (nodeUseEnvProxy) {
    // Enables native Node.js 22/24 `fetch()` / undici to honor HTTP_PROXY/HTTPS_PROXY
    patch.NODE_USE_ENV_PROXY = '1'
  }
  return patch
}

export function buildChildProcessEnv(
  baseEnv = process.env,
  envPatch = {},
  { nodeUseEnvProxy = true } = {},
) {
  const env = { ...baseEnv, ...envPatch }
  if (!nodeUseEnvProxy) {
    delete env.NODE_USE_ENV_PROXY
  }
  return env
}

/**
 * Fail-Closed Pre-Flight Verification: resolves target line, rejects disabled, standby, non-listening,
 * or Kill-Switch paused lines, and returns the exact proxy environment variables to inject.
 */
export async function verifyLineForRun({
  port,
  token,
  targetLineId = null,
  targetLocalPort = null,
  targetLineName = null,
  nodeUseEnvProxy = true,
  verifyExit = true,
  strictMode = true,
  fetchImpl = fetch,
  retryDelayMs = 750,
  maxVerifyingRetries = 4,
}) {
  let status = await fetchStudioStatus({ port, token, fetchImpl })
  const lines = status.lines || []
  const nonStandbyLines = lines.filter((l) => !l.standby)
  if (lines.length === 0) {
    const err = new Error('AnchorIP Studio 当前未配置任何固定专线')
    err.exitCode = 2
    throw err
  }

  let matched = null
  if (targetLineId) {
    // The exported YAML also carries the old name/port. Neither identifies a deleted line.
    matched = lines.find((l) => l.id === targetLineId) || null
  } else if (targetLocalPort != null) {
    const portNumber = Number(targetLocalPort)
    if (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535) {
      throw Object.assign(new Error('目标专线端口无效'), { exitCode: 2 })
    }
    matched =
      nonStandbyLines.find((l) => Number(l.localPort) === portNumber) ||
      lines.find((l) => Number(l.localPort) === portNumber) ||
      null
  }
  if (!targetLineId && !targetLocalPort && targetLineName != null) {
    const q = String(targetLineName).trim().toLowerCase()
    const qPort = q.replace(/^:/, '')
    if (!q) throw Object.assign(new Error('专线名称不能为空'), { exitCode: 2 })
    const unique = (predicate) => {
      const candidates = lines.filter(predicate)
      if (candidates.length > 1) {
        throw Object.assign(new Error('多条专线匹配，请指定唯一的专线 ID 或端口'), { exitCode: 2 })
      }
      return candidates[0]
    }
    matched = unique((l) => String(l.id || '').toLowerCase() === q) ||
      unique((l) => l.name.toLowerCase() === q) ||
      unique((l) => String(l.localPort) === qPort) ||
      unique((l) => l.name.toLowerCase().includes(q))
  }
  if (!matched && !targetLineId && !targetLocalPort && !targetLineName) {
    matched =
      nonStandbyLines.find((l) => l.enabled && Number(l.localPort) > 0) ||
      nonStandbyLines[0] ||
      null
  }

  if (!matched) {
    const err = new Error(
      targetLineName || targetLineId || targetLocalPort
        ? `未在 AnchorIP Studio 中找到目标专线 (${targetLineId || targetLineName || `:${targetLocalPort}`})`
        : 'AnchorIP Studio 当前无可用非备用固定专线',
    )
    err.exitCode = 2
    throw err
  }

  if (matched.standby || !matched.localPort || Number(matched.localPort) <= 0) {
    const err = new Error(
      `固定专线「${matched.name}」为备用待命线路或未分配本地端口，已阻止运行`,
    )
    err.exitCode = 2
    throw err
  }

  if (!matched.enabled) {
    const err = new Error(`固定专线「${matched.name}」(:${matched.localPort}) 未启用，已阻止运行`)
    err.exitCode = 2
    throw err
  }

  const selectedId = matched.id
  let snap = (status.snapshots || []).find((s) => s.lineId === selectedId) || null
  let attempts = 0
  while (snap?.listening && snap?.gateState === 'verifying' && attempts < maxVerifyingRetries) {
    attempts += 1
    await new Promise((resolve) => setTimeout(resolve, retryDelayMs))
    status = await fetchStudioStatus({ port, token, fetchImpl })
    matched = (status.lines || []).find((l) => l.id === selectedId)
    snap = (status.snapshots || []).find((s) => s.lineId === selectedId) || null
    if (!matched?.enabled || matched.standby || !matched.localPort) {
      const err = new Error('[Fail-Closed 阻断] 复核期间目标专线已移除或停用，请重新检查项目绑定')
      err.exitCode = 2
      throw err
    }
  }

  if (!snap || !snap.listening) {
    const err = new Error(
      `[Fail-Closed 阻断] 专线「${matched.name}」(:${matched.localPort}) 本地网关未在监听状态，已拒绝执行命令以防暴露真实 IP`,
    )
    err.exitCode = 2
    throw err
  }

  if (
    matched.manualPaused || matched.quotaPaused ||
    (snap.localPort != null && Number(snap.localPort) !== Number(matched.localPort)) ||
    (!targetLineId && targetLocalPort && Number(targetLocalPort) !== Number(matched.localPort))
  ) {
    const err = new Error('[Fail-Closed 阻断] 专线暂停或端口与网关状态不一致，请重新核验后运行')
    err.exitCode = 2
    throw err
  }

  if (snap.gateState === 'verifying') {
    const err = new Error(
      `[零真空复核中] 专线「${matched.name}」(:${matched.localPort}) 正在执行固定出口一致性复核（${snap.pauseReason || '核验通过前暂不放行'}），请稍候 1~2 秒重试`,
    )
    err.exitCode = 2
    throw err
  }

  if (snap.gateState !== 'active') {
    const err = new Error(
      `[Fail-Closed 阻断] 专线「${matched.name}」(:${matched.localPort}) 当前处于 ${snap.gateState} 状态：${snap.pauseReason || '已触发防漂移熔断'}，已拒绝执行命令以防暴露真实 IP`,
    )
    err.exitCode = 2
    throw err
  }

  const probe = status.probes?.[matched.id] || null
  if (
    verifyExit &&
    !probe &&
    strictMode &&
    matched.protectionMode &&
    matched.protectionMode !== 'alertOnly'
  ) {
    const err = new Error(
      `[Fail-Closed 阻断] 专线「${matched.name}」(:${matched.localPort}) 尚未完成首次出口体检（strict_mode=true），已拒绝执行命令`,
    )
    err.exitCode = 2
    throw err
  }
  if (verifyExit && probe) {
    if (probe.lockTriggered) {
      const err = new Error(
        `[Fail-Closed 阻断] 专线「${matched.name}」(:${matched.localPort}) 出口漂移锁定已触发，已拒绝执行命令`,
      )
      err.exitCode = 2
      throw err
    }
    if (probe.rotationDetected) {
      const err = new Error(
        `[Fail-Closed 阻断] 专线「${matched.name}」(:${matched.localPort}) 检测到疑似伪静态/轮换出口 IP，已拒绝执行命令`,
      )
      err.exitCode = 2
      throw err
    }
    if (strictMode && matched.protectionMode !== 'alertOnly' && probe.ok === false) {
      const err = new Error(
        `[Fail-Closed 阻断] 专线「${matched.name}」(:${matched.localPort}) 最近一次出口体检未通过（strict_mode=true），已拒绝执行命令`,
      )
      err.exitCode = 2
      throw err
    }
  }

  return {
    line: matched,
    snapshot: snap,
    probe,
    envPatch: buildProxyEnvPatch(matched, { nodeUseEnvProxy }),
  }
}

/**
 * Verifies that AnchorIP Studio's unified Smart Router (:18100) is listening (and that target
 * fixed lines referenced by enabled PAC rules are healthy) before running CLI agents with `--smart`.
 */
export async function verifySmartRouterForRun({
  port,
  token,
  nodeUseEnvProxy = true,
  strictMode = true,
  fetchImpl = fetch,
}) {
  const status = await fetchStudioStatus({ port, token, fetchImpl })
  const sr = status.smartRouter || null
  if (!sr || !sr.listening || !sr.listenPort || Number(sr.listenPort) <= 0) {
    const err = new Error(
      '[Fail-Closed 阻断] 智能分流总口 (:18100) 未在监听状态，请先在 AnchorIP Studio 开启智能总口后再使用 --smart',
    )
    err.exitCode = 2
    throw err
  }
  const nowMs = Date.now()
  const enabledRules = (status.pacRules || []).filter((r) => r && r.enabled && r.lineId)
  const activeTempRoutes = (status.tempRoutes || []).filter((r) => {
    if (!r || !r.lineId || !r.expiresAt) return false
    const exp = Date.parse(r.expiresAt)
    return Number.isFinite(exp) && exp > nowMs
  })
  const referencedLineIds = new Set([
    ...enabledRules.map((r) => r.lineId),
    ...activeTempRoutes.map((r) => r.lineId),
  ])
  if (referencedLineIds.size === 0) {
    const err = new Error(
      '[Fail-Closed 阻断] 智能分流总口当前没有任何已启用的固定专线分流规则或有效临时路由，已拒绝启动以防流量直连',
    )
    err.exitCode = 2
    throw err
  }
  const snaps = status.snapshots || []
  const lines = status.lines || []
  const hasHealthyTarget = Array.from(referencedLineIds).some((lid) => {
    const line = lines.find((l) => l.id === lid)
    const snap = snaps.find((s) => s.lineId === lid)
    const probe = status.probes?.[lid] || null
    const probeOk =
      !strictMode ||
      !line?.protectionMode ||
      line.protectionMode === 'alertOnly' ||
      (probe && probe.ok !== false && !probe.lockTriggered && !probe.rotationDetected)
    return (
      line &&
      line.enabled &&
      !line.standby &&
      !line.manualPaused &&
      !line.quotaPaused &&
      snap &&
      snap.listening &&
      (snap.gateState === 'active' || snap.gateState === 'verifying') &&
      probeOk
    )
  })
  if (!hasHealthyTarget) {
    const err = new Error(
      '[Fail-Closed 阻断] 智能总口关联的固定专线均未处于活跃监听状态，已拒绝启动以防流量跑偏',
    )
    err.exitCode = 2
    throw err
  }
  const srLine = { name: 'Smart Router', localPort: Number(sr.listenPort) }
  return {
    smartRouter: sr,
    line: srLine,
    envPatch: buildProxyEnvPatch(srLine, { nodeUseEnvProxy }),
  }
}

/**
 * Safely launches an isolated browser workspace via AnchorIP Studio's local API,
 * enforcing Fail-Closed line state and the backend's 24h anti-association cooldown lock.
 */
export async function launchWorkspaceViaApi({
  port,
  token,
  workspaceQuery,
  fetchImpl = fetch,
}) {
  const q = String(workspaceQuery || '').trim().toLowerCase()
  if (!q) {
    const err = new Error('请指定要启动的隔离工作空间名称或 ID')
    err.exitCode = 1
    throw err
  }
  const status = await fetchStudioStatus({ port, token, fetchImpl })
  const workspaces = Array.isArray(status.workspaces) ? status.workspaces : []
  const ws =
    workspaces.find((w) => String(w.id || '').toLowerCase() === q) ||
    workspaces.find((w) => String(w.name || '').toLowerCase() === q) ||
    workspaces.find((w) => String(w.name || '').toLowerCase().includes(q)) ||
    null
  if (!ws) {
    const err = new Error(`未找到匹配的工作空间：${workspaceQuery}`)
    err.exitCode = 2
    throw err
  }
  if (ws.kind && ws.kind !== 'browser') {
    const err = new Error(
      `工作空间「${ws.name}」类型为 ${ws.kind}（anchor browser start 仅支持启动隔离浏览器空间）`,
    )
    err.exitCode = 2
    throw err
  }
  if (!ws.lineId) {
    const err = new Error(`工作空间「${ws.name}」未绑定任何固定专线，已按 Fail-Closed 策略拒绝启动`)
    err.exitCode = 2
    throw err
  }

  const lines = Array.isArray(status.lines) ? status.lines : []
  const matched = lines.find((l) => l.id === ws.lineId) || null
  const snap = (status.snapshots || []).find((s) => s.lineId === ws.lineId) || null
  if (
    !matched ||
    !matched.enabled ||
    matched.standby ||
    !matched.localPort ||
    !snap ||
    snap.listening === false ||
    (snap.gateState !== 'active' && snap.gateState !== 'verifying')
  ) {
    const err = new Error(
      `[Fail-Closed 阻断] 工作空间「${ws.name}」绑定的固定专线不可用或处于 ${snap?.gateState || 'stopped'} 状态，已拒绝启动浏览器`,
    )
    err.exitCode = 2
    throw err
  }

  const launchInit = {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ workspaceId: ws.id }),
  }
  if (fetchImpl === fetch && typeof AbortSignal?.timeout === 'function') {
    launchInit.signal = AbortSignal.timeout(30_000)
  }
  const res = await fetchImpl(`http://127.0.0.1:${port}/api/v1/workspaces/launch`, launchInit)
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const err = new Error(data.error || `启动工作空间失败（HTTP ${res.status}）`)
    err.exitCode = 2
    throw err
  }
  return {
    workspace: ws,
    cdpEndpoint: ws.cdpEnabled && ws.cdpPort ? `http://127.0.0.1:${ws.cdpPort}` : null,
    message: data.message || `已启动工作空间 ${ws.name}`,
  }
}

function resolveWindowsExecutable(cmd, env = process.env) {
  const raw = String(cmd || '').trim()
  if (!raw) return null
  const hasSep = raw.includes('\\') || raw.includes('/') || /^[a-zA-Z]:/.test(raw)
  const pathextRaw = env.PATHEXT || env.pathext || '.COM;.EXE;.BAT;.CMD'
  const pathext = pathextRaw
    .split(';')
    .map((e) => e.trim())
    .filter(Boolean)
  const ext = path.extname(raw)
  const candidates = (dir) => {
    const base = path.join(dir, raw)
    const out = []
    if (ext) out.push(base)
    for (const pe of pathext) {
      if (!ext || ext.toLowerCase() !== pe.toLowerCase()) {
        out.push(base + pe)
        out.push(base + pe.toLowerCase())
      }
    }
    return out
  }
  if (hasSep) {
    const full = path.resolve(raw)
    if (fs.existsSync(full) && fs.statSync(full).isFile()) return full
    for (const pe of pathext) {
      const c = full + pe
      if (fs.existsSync(c) && fs.statSync(c).isFile()) return c
    }
    return full
  }
  const pathEnv = env.PATH || env.Path || env.path || ''
  for (const dir of pathEnv.split(path.delimiter).filter(Boolean)) {
    for (const c of candidates(dir)) {
      try {
        if (fs.existsSync(c) && fs.statSync(c).isFile()) return c
      } catch {
        // Skip unreadable PATH entry
      }
    }
  }
  return null
}

function escapeWindowsCmdMeta(str) {
  return String(str ?? '').replace(/[()%!^"<>&|]/g, '^$&')
}

function quoteWindowsCmdToken(arg) {
  const s = String(arg ?? '')
  // CommandLineToArgvW quoting followed by cmd.exe metacharacter `^`-escaping prevents
  // embedded `&`, `|`, `>`, `<`, `%`, `!`, `(`, `)`, `"` from breaking out of cmd.exe quotes.
  const needsQuotes = s.length === 0 || /[\s"&|<>^()%!]/.test(s)
  if (!needsQuotes) return s
  const argvEscaped = `"${s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`
  return escapeWindowsCmdMeta(argvEscaped)
}

/**
 * Builds a platform-safe `child_process.spawn` invocation.
 * On Windows, resolves executables directly via PATH+PATHEXT and spawns `.exe`/`.com`
 * with `shell: false` (zero cmd.exe interpretation and exact exit codes). Only `.cmd`/`.bat`
 * shims are wrapped with `cmd.exe /d /s /c` + metacharacter escaping.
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
  const resolved = resolveWindowsExecutable(argv[0], env)
  if (resolved && !/\.(?:cmd|bat)$/i.test(resolved)) {
    return {
      command: resolved,
      args: argv.slice(1),
      options: { shell: false },
    }
  }
  if (!resolved && /\.exe$/i.test(argv[0])) {
    return {
      command: argv[0],
      args: argv.slice(1),
      options: { shell: false },
    }
  }
  const target = resolved || argv[0]
  const comspec = env.ComSpec || env.COMSPEC || 'cmd.exe'
  const cmdLine = `"${[target, ...argv.slice(1)].map(quoteWindowsCmdToken).join(' ')}"`
  return {
    command: comspec,
    args: ['/d', '/s', '/c', cmdLine],
    options: { shell: false, windowsVerbatimArguments: true },
  }
}
