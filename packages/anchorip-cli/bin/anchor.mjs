#!/usr/bin/env node
import { spawn } from 'node:child_process'
import {
  buildSpawnSpec,
  fetchStudioStatus,
  findProjectConfig,
  resolvePairingConfig,
  savePairingConfig,
  verifyLineForRun,
} from '../lib/core.mjs'

function printHelp() {
  console.log(`AnchorIP Studio CLI (zero-dep Fail-Closed developer companion)

Usage:
  anchor pair <port:token>                Save local API pairing token (~/.anchorip-cli.json)
  anchor status                           Show Studio upstream, lines, and verified exits
  anchor check [--line <name|port>]       Fail-Closed pre-flight check for .anchor-ip.yaml or line
  anchor run [--line <name|port>] -- <cmd> [args...]
                                          Verify fixed IP line then run command with proxy env injected

Examples:
  anchor pair 18199:ast_xxxxxxxx
  anchor run -- claude
  anchor run --line 18101 -- codex`)
}

function parseLineOption(args) {
  let lineOpt = null
  const rest = []
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--line' && i + 1 < args.length) {
      lineOpt = args[i + 1]
      i += 1
    } else if (args[i] === '--') {
      rest.push(...args.slice(i + 1))
      break
    } else {
      rest.push(args[i])
    }
  }
  return { lineOpt, rest }
}

async function main() {
  const argv = process.argv.slice(2)
  const cmd = argv[0]

  if (!cmd || cmd === '-h' || cmd === '--help') {
    printHelp()
    process.exit(0)
  }

  if (cmd === 'pair') {
    const raw = (argv[1] || '').trim()
    if (!raw) {
      console.error('用法：anchor pair 18199:ast_...')
      process.exit(1)
    }
    const [portStr, token] = raw.includes(':') ? raw.split(':') : ['18199', raw]
    const saved = savePairingConfig({ port: Number(portStr) || 18199, token })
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
    for (const line of status.lines || []) {
      const snap = (status.snapshots || []).find((s) => s.lineId === line.id)
      const probe = status.probes?.[line.id]
      console.log(
        `  - ${line.name} (:${line.localPort}) [${snap?.gateState || 'stopped'}]${probe?.exitIp ? ` -> ${probe.exitIp} (${probe.grade})` : ''}`,
      )
    }
    process.exit(0)
  }

  if (cmd === 'check' || cmd === 'run') {
    const { lineOpt, rest } = parseLineOption(argv.slice(1))
    const proj = findProjectConfig(process.cwd())
    const result = await verifyLineForRun({
      ...pairing,
      targetLineId: lineOpt ? null : proj?.lineId || null,
      targetLocalPort: lineOpt && /^\d+$/.test(lineOpt) ? Number(lineOpt) : lineOpt ? null : proj?.localPort || null,
      targetLineName: lineOpt && !/^\d+$/.test(lineOpt) ? lineOpt : lineOpt ? null : proj?.line || null,
    })

    const exitSummary = result.probe?.exitIp
      ? `${result.probe.exitIp} (${result.probe.grade})`
      : 'active'
    console.error(
      `[AnchorIP] ✓ ${result.line.name} (127.0.0.1:${result.line.localPort}) · ${exitSummary}${proj ? ` · from ${proj.filePath}` : ''}`,
    )

    if (cmd === 'check') {
      process.exit(0)
    }

    if (rest.length === 0) {
      console.error('用法：anchor run [--line <名称或端口>] -- <命令> [参数...]')
      process.exit(1)
    }

    const spec = buildSpawnSpec(rest, process.platform, process.env)
    const child = spawn(spec.command, spec.args, {
      ...spec.options,
      stdio: 'inherit',
      env: { ...process.env, ...result.envPatch },
    })
    child.on('exit', (code, signal) => {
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
