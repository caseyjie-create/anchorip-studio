#!/usr/bin/env node
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import {
  buildChildProcessEnv,
  buildSpawnSpec,
  fetchDeepDoctor,
  fetchStudioStatus,
  findProjectConfig,
  inspectLocalEnvConflicts,
  launchWorkspaceViaApi,
  parsePairingInput,
  resolvePairingConfig,
  savePairingConfig,
  verifyLineForRun,
  verifySmartRouterForRun,
} from '../lib/core.mjs'

function readCliVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
    return String(pkg.version || '1.3.6')
  } catch {
    return '1.3.6'
  }
}

function printHelp() {
  console.log(`AnchorIP Studio CLI v${readCliVersion()} (zero-dep Fail-Closed developer companion)

Usage:
  anchor pair <port:token>                Save local API pairing token (~/.anchorip-cli.json)
  anchor status                           Show Studio upstream, lines, and verified exits
  anchor doctor [--deep]                  Diagnose pairing, .anchor-ip.yaml, env conflicts, Smart Router & bypasses
  anchor check [--line <name|port>]       Fail-Closed pre-flight check for .anchor-ip.yaml or line
  anchor run [--smart | --line <name|port>] [--no-node-proxy] -- <cmd> [args...]
                                          Verify Smart Router (:18100) or fixed IP line then run command with proxy env + NODE_USE_ENV_PROXY=1
  anchor browser start <workspace>        Fail-Closed launch of an isolated workspace (prints loopback CDP URL if enabled)
  anchor -v, --version                    Print CLI version

Examples:
  anchor pair 18199:ast_xxxxxxxx
  anchor doctor
  anchor run -- claude
  anchor browser start "Claude Web"`)
}

function parseLineOption(args) {
  let lineOpt = null
  let useSmart = false
  let noNodeProxy = false
  const rest = []
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--smart') {
      useSmart = true
    } else if (args[i] === '--line' || args[i].startsWith('--line=')) {
      lineOpt = (args[i] === '--line' ? args[++i] : args[i].slice('--line='.length))?.trim()
      const port = /^:?\d+$/.test(lineOpt) ? Number(lineOpt.replace(/^:/, '')) : null
      if (!lineOpt || lineOpt.startsWith('--') || (port !== null && (port < 1 || port > 65535))) {
        throw Object.assign(new Error('--line 需要有效的专线名称或端口'), { exitCode: 2 })
      }
    } else if (args[i] === '--no-node-proxy') {
      noNodeProxy = true
    } else if (args[i] === '--') {
      rest.push(...args.slice(i + 1))
      break
    } else {
      rest.push(args[i])
    }
  }
  return { lineOpt, useSmart, noNodeProxy, rest }
}

async function main() {
  const argv = process.argv.slice(2)
  const cmd = argv[0]

  if (!cmd || cmd === '-h' || cmd === '--help') {
    printHelp()
    process.exit(0)
  }

  if (cmd === '-v' || cmd === '--version') {
    console.log(readCliVersion())
    process.exit(0)
  }

  if (cmd === 'pair') {
    const raw = (argv[1] || '').trim()
    const { port, token } = parsePairingInput(raw)
    if (!raw || !token) {
      console.error('用法：anchor pair 18199:ast_...')
      process.exit(1)
    }
    const saved = savePairingConfig({ port, token })
    console.log(`[AnchorIP] 已保存配对信息至 ${saved.configFilePath} (本地 API :${saved.port})`)
    process.exit(0)
  }

  const pairing = resolvePairingConfig()

  if (cmd === 'status') {
    const status = await fetchStudioStatus(pairing)
    console.log(`AnchorIP Studio v${status.version} · Local API :${pairing.port}`)
    const up = status.upstreamHealth
    console.log(
      `Upstream: ${up?.reachable ? `OK (${up.countryCode || '-'}, ${up.latencyMs ?? 0}ms)` : 'Offline / Direct'}`,
    )
    for (const line of (status.lines || []).filter((l) => !l.standby)) {
      const snap = (status.snapshots || []).find((s) => s.lineId === line.id)
      const probe = status.probes?.[line.id]
      console.log(
        `  - ${line.name} (:${line.localPort}) [${snap?.gateState || 'stopped'}]${probe?.exitIp ? ` -> ${probe.exitIp} (${probe.grade})` : ''}`,
      )
    }
    process.exit(0)
  }

  if (cmd === 'doctor') {
    const deep = argv.includes('--deep')
    console.log(`[AnchorIP Doctor${deep ? ' · Deep' : ''}] Node ${process.version} (${process.platform}/${process.arch})`)
    console.log(
      `  Pairing   : ${pairing.token ? `Configured (127.0.0.1:${pairing.port})` : 'MISSING — run: anchor pair 18199:ast_...'}`,
    )
    const proj = findProjectConfig(process.cwd())
    console.log(
      `  Project   : ${proj ? `${proj.filePath} (line=${proj.line || proj.lineId || proj.localPort || 'auto'}, nodeUseEnvProxy=${proj.nodeUseEnvProxy})` : 'No .anchor-ip.yaml in parent dirs'}`,
    )
    const nodeMajor = Number(String(process.versions.node || '0').split('.')[0]) || 0
    console.log(
      `  NodeFetch : ${nodeMajor >= 22 ? 'Node >=22 detected — anchor run injects NODE_USE_ENV_PROXY=1 automatically' : 'Node <22 — HTTP_PROXY/HTTPS_PROXY injected (upgrade to Node 22+ for native fetch proxy)'}`,
    )
    const localEnvIssues = inspectLocalEnvConflicts(process.env)
    if (deep || localEnvIssues.length > 0) {
      console.log(
        `  ShellEnv  : ${localEnvIssues.length === 0 ? 'OK (no conflicting HTTP_PROXY/http_proxy or NO_PROXY=*)' : `WARN — ${localEnvIssues.join('; ')}`}`,
      )
    }
    if (!pairing.token) process.exit(1)

    let status
    try {
      status = await fetchStudioStatus(pairing)
    } catch (err) {
      console.log(`  Studio API: OFFLINE (${err.message || err})`)
      process.exit(1)
    }

    const enabledActiveLines = (status.lines || []).filter((l) => !l.standby && l.enabled)
    const enabledIds = new Set(enabledActiveLines.map((l) => l.id))
    const snaps = (status.snapshots || []).filter((s) => enabledIds.has(s.lineId))
    const paused = snaps.filter((s) => !s.listening || s.gateState !== 'active')
    console.log(
      `  Studio API: OK (v${status.version}) · ${enabledActiveLines.length} active lines · ${paused.length} paused/verifying · DomainGuard=${status.domainGuardEnabled ? 'ON' : 'OFF'}`,
    )
    if (deep) {
      try {
        const deepRep = await fetchDeepDoctor(pairing)
        console.log(
          `  SmartPort : ${deepRep.smartRouterListening ? `LISTENING (127.0.0.1:${deepRep.smartRouterPort})` : 'OFF'} · WSL2 Bridge=${deepRep.wslBridgeEnabled ? `ON (${(deepRep.wslSubnets || []).join(', ') || 'auto'})` : 'OFF'}`,
        )
        console.log(
          `  BypassScan: ${deepRep.bypassLeakProcessCount === 0 ? 'CLEAN (0 bypassing processes)' : `ALERT (${deepRep.bypassLeakProcessCount} process(es) with direct public sockets)`}`,
        )
        for (const issue of deepRep.envIssues || []) {
          console.log(`  EnvIssue  : [${String(issue.severity || 'warn').toUpperCase()}] ${issue.title} — ${issue.detail}`)
        }
      } catch (err) {
        console.log(`  DeepCheck : Unavailable (${err.message || err})`)
      }
    }

    if (proj) {
      try {
        const verified = await verifyLineForRun({
          ...pairing,
          targetLineId: proj.lineId || null,
          targetLocalPort: proj.localPort || null,
          targetLineName: proj.line || null,
          nodeUseEnvProxy: proj.nodeUseEnvProxy !== false,
          verifyExit: proj.verifyExit !== false,
          strictMode: proj.strictMode !== false,
        })
        const exitInfo = verified.probe?.exitIp
          ? `${verified.probe.exitIp} (${verified.probe.grade || '-'})`
          : 'active'
        console.log(
          `  TargetLine: HEALTHY — ${verified.line.name} (127.0.0.1:${verified.line.localPort}) · ${exitInfo}`,
        )
      } catch (err) {
        console.log(`  TargetLine: UNHEALTHY — ${err.message || err}`)
        process.exit(err.exitCode || 2)
      }
    }
    process.exit(0)
  }

  if (cmd === 'browser') {
    const sub = argv[1]
    const wsQuery = argv.slice(2).filter((a) => !a.startsWith('--')).join(' ').trim()
    if (sub !== 'start' || !wsQuery) {
      console.error('用法：anchor browser start <工作空间名称或ID>')
      process.exit(1)
    }
    const launched = await launchWorkspaceViaApi({
      ...pairing,
      workspaceQuery: wsQuery,
    })
    console.log(`[AnchorIP] ✓ ${launched.message}`)
    if (launched.cdpEndpoint) {
      console.log(`[AnchorIP] CDP Endpoint (loopback only): ${launched.cdpEndpoint}`)
    }
    process.exit(0)
  }

  if (cmd === 'check' || cmd === 'run') {
    const { lineOpt, useSmart, noNodeProxy, rest } = parseLineOption(argv.slice(1))
    if (useSmart && lineOpt) {
      console.error('参数冲突：--smart 与 --line 不能同时指定')
      process.exit(2)
    }
    const proj = findProjectConfig(process.cwd())
    const effectiveSmart = useSmart || (!lineOpt && Boolean(proj?.smart))
    const useNodeProxy = !noNodeProxy && (proj ? proj.nodeUseEnvProxy !== false : true)
    const portOptCandidate = lineOpt ? lineOpt.trim().replace(/^:/, '') : ''
    const isNumericPortOpt = Boolean(portOptCandidate && /^\d+$/.test(portOptCandidate))
    const result = effectiveSmart
      ? await verifySmartRouterForRun({
          ...pairing,
          nodeUseEnvProxy: useNodeProxy,
          strictMode: proj ? proj.strictMode !== false : true,
        })
      : await verifyLineForRun({
          ...pairing,
          targetLineId: lineOpt ? null : proj?.lineId || null,
          targetLocalPort: isNumericPortOpt ? Number(portOptCandidate) : lineOpt ? null : proj?.localPort || null,
          targetLineName: lineOpt && !isNumericPortOpt ? lineOpt : lineOpt ? null : proj?.line || null,
          nodeUseEnvProxy: useNodeProxy,
          verifyExit: proj ? proj.verifyExit !== false : true,
          strictMode: proj ? proj.strictMode !== false : true,
        })

    const exitSummary = result.probe?.exitIp
      ? `${result.probe.exitIp} (${result.probe.grade})`
      : effectiveSmart
        ? 'smart-router'
        : 'active'
    console.error(
      `[AnchorIP] ✓ ${result.line.name} (127.0.0.1:${result.line.localPort}) · ${exitSummary}${!effectiveSmart && proj ? ` · from ${proj.filePath}` : ''}`,
    )

    if (cmd === 'check') {
      process.exit(0)
    }

    if (rest.length === 0) {
      console.error('用法：anchor run [--smart | --line <名称或端口>] -- <命令> [参数...]')
      process.exit(1)
    }

    const childEnv = buildChildProcessEnv(process.env, result.envPatch, {
      nodeUseEnvProxy: useNodeProxy,
    })
    const spec = buildSpawnSpec(rest, process.platform, process.env)
    const child = spawn(spec.command, spec.args, {
      ...spec.options,
      stdio: 'inherit',
      env: childEnv,
    })
    const forwardSig = (sig) => {
      try {
        if (child.pid && !child.killed) child.kill(sig)
      } catch {
        // Ignore if child already exited
      }
    }
    const onSigInt = () => forwardSig('SIGINT')
    const onSigTerm = () => forwardSig('SIGTERM')
    process.on('SIGINT', onSigInt)
    process.on('SIGTERM', onSigTerm)
    child.on('error', (err) => {
      process.off('SIGINT', onSigInt)
      process.off('SIGTERM', onSigTerm)
      console.error(`[AnchorIP] 无法启动命令 ${spec.command}: ${err.message}`)
      process.exit(127)
    })
    child.on('exit', (code, signal) => {
      process.off('SIGINT', onSigInt)
      process.off('SIGTERM', onSigTerm)
      if (signal) process.exit(1)
      process.exit(code ?? 0)
    })
    return
  }

  console.error(`未知子命令：${cmd}`)
  printHelp()
  process.exit(1)
}

main().catch((err) => {
  console.error(`[AnchorIP] ${err.message || err}`)
  process.exit(err.exitCode || 1)
})
