import { FolderOpen, Radar, Sparkles, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import {
  inspectAiClientExecutable,
  listRunningProcessCandidates,
  pickAiClientExecutable,
} from '../api'
import type {
  AiClientCategory,
  AiLaunchStrategy,
  CustomAiClientConfig,
  InstalledAiApp,
  RunningProcessCandidate,
} from '../types'

const STRATEGY_OPTIONS: {
  id: AiLaunchStrategy
  zh: string
  en: string
  hintZh: string
  hintEn: string
}[] = [
  {
    id: 'electronChromium',
    zh: 'Electron / Chromium 核（注入代理参数 + 环境变量）',
    en: 'Electron / Chromium (flags + proxy env)',
    hintZh: '适用于 Codex Desktop、Cursor、Antigravity、Windsurf、Trae、Cherry Studio 等',
    hintEn: 'Best for Codex Desktop, Cursor, Antigravity, Windsurf, Trae, Cherry Studio',
  },
  {
    id: 'nativeEnvOnly',
    zh: '原生桌面端（仅注入环境变量，不传浏览器参数）',
    en: 'Native App (proxy env only, safe mode)',
    hintZh: '适用于 Zed、Warp 等非 Chromium 原生程序，防止参数不兼容闪退',
    hintEn: 'Safe for Zed, Warp, and native apps that reject Chromium flags',
  },
  {
    id: 'tauriWebview',
    zh: 'Tauri / WebView2 桌面端',
    en: 'Tauri / WebView2 App',
    hintZh: '自动注入 WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS 与标准代理变量',
    hintEn: 'Sets WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS + standard proxy env',
  },
  {
    id: 'jvmIde',
    zh: 'JetBrains / JVM IDE',
    en: 'JetBrains / JVM IDE',
    hintZh: '自动附加 JAVA_TOOL_OPTIONS 代理参数，兼容 IntelliJ / PyCharm / WebStorm',
    hintEn: 'Injects JAVA_TOOL_OPTIONS proxy properties for JetBrains IDEs',
  },
  {
    id: 'terminalCli',
    zh: 'CLI 智能体终端（打开独立终端窗口运行）',
    en: 'CLI Coding Agent (opens dedicated terminal)',
    hintZh: '适用于 Claude Code、Codex CLI、OpenCode、Pi、Gemini CLI 等命令行工具',
    hintEn: 'Launches CLI agents in a new fixed-IP terminal window',
  },
]

export function parseCliArgs(raw: string): string[] {
  const args: string[] = []
  let current = ''
  let quote: '"' | "'" | null = null
  let hasToken = false
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]
    if (quote) {
      if (ch === '\\' && quote === '"' && raw[i + 1] === '"') {
        current += '"'
        i += 1
        continue
      }
      if (ch === quote) {
        quote = null
        continue
      }
      current += ch
      hasToken = true
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      hasToken = true
      continue
    }
    if (/\s/.test(ch)) {
      if (hasToken || current.length > 0) {
        args.push(current)
        current = ''
        hasToken = false
      }
      continue
    }
    current += ch
    hasToken = true
  }
  if (hasToken || current.length > 0) {
    args.push(current)
  }
  return args
}

export function formatCliArgs(args: string[]): string {
  return args
    .map((arg) => {
      if (arg.length === 0) return '""'
      if (/[\s"']/.test(arg)) {
        return `"${arg.replace(/"/g, '\\"')}"`
      }
      return arg
    })
    .join(' ')
}

function parseList(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\r\n,;，；]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  )
}

export function CustomAiClientModal({
  open,
  mode,
  initialApp,
  customClients = [],
  bi,
  onClose,
  onSaveCustom,
  onSetBuiltinPath,
}: {
  open: boolean
  mode: 'custom' | 'locate'
  initialApp?: InstalledAiApp | null
  customClients?: CustomAiClientConfig[]
  bi: (zh: string, en: string) => string
  onClose: () => void
  onSaveCustom: (client: CustomAiClientConfig) => Promise<void>
  onSetBuiltinPath: (appId: string, path: string | null) => Promise<void>
}) {
  const [name, setName] = useState('')
  const [nameEdited, setNameEdited] = useState(false)
  const [category, setCategory] = useState<AiClientCategory>('desktopApp')
  const [executablePath, setExecutablePath] = useState('')
  const [processNamesText, setProcessNamesText] = useState('')
  const [procEdited, setProcEdited] = useState(false)
  const [strategy, setStrategy] = useState<AiLaunchStrategy>('nativeEnvOnly')
  const [extraArgsText, setExtraArgsText] = useState('')
  const [workingDir, setWorkingDir] = useState('')
  const [domainsText, setDomainsText] = useState('')
  const [singleInstanceCheck, setSingleInstanceCheck] = useState(true)
  const [detecting, setDetecting] = useState(false)
  const [saving, setSaving] = useState(false)
  const [errMsg, setErrMsg] = useState<string | null>(null)
  const [procCandidates, setProcCandidates] = useState<RunningProcessCandidate[]>([])
  const [procMenuOpen, setProcMenuOpen] = useState(false)

  const existingCustom = initialApp?.isCustom
    ? customClients.find((c) => c.id === initialApp.appId)
    : undefined

  useEffect(() => {
    if (!open) return
    setErrMsg(null)
    setProcMenuOpen(false)
    if (mode === 'locate' && initialApp) {
      setName(initialApp.name)
      setNameEdited(true)
      setExecutablePath(initialApp.executable || '')
      setProcessNamesText((initialApp.processNames ?? []).join(', '))
      setProcEdited(true)
      setStrategy(initialApp.launchStrategy ?? 'nativeEnvOnly')
    } else if (initialApp?.isCustom) {
      const matched = customClients.find((c) => c.id === initialApp.appId)
      setName(initialApp.name)
      setNameEdited(true)
      setCategory(initialApp.category ?? 'desktopApp')
      setExecutablePath(initialApp.executable || '')
      setProcessNamesText((initialApp.processNames ?? []).join(', '))
      setProcEdited(true)
      setStrategy(initialApp.launchStrategy ?? 'nativeEnvOnly')
      setExtraArgsText(formatCliArgs(initialApp.extraArgs ?? []))
      setWorkingDir(initialApp.workingDir ?? '')
      setDomainsText((initialApp.associatedDomains ?? []).join('\n'))
      setSingleInstanceCheck(
        matched?.singleInstanceCheck ??
          initialApp.singleInstanceCheck ??
          initialApp.launchStrategy !== 'terminalCli',
      )
    } else {
      setName('')
      setNameEdited(false)
      setCategory('desktopApp')
      setExecutablePath('')
      setProcessNamesText('')
      setProcEdited(false)
      setStrategy('nativeEnvOnly')
      setExtraArgsText('')
      setWorkingDir('')
      setDomainsText('')
      setSingleInstanceCheck(true)
    }
  }, [open, mode, initialApp, customClients])

  if (!open) return null

  const applyInspection = (info: {
    resolvedExecutable: string
    displayName: string
    processNames: string[]
    detectedStrategy: AiLaunchStrategy
  }) => {
    setExecutablePath(info.resolvedExecutable)
    if (mode === 'custom') {
      if (!nameEdited || !name.trim()) setName(info.displayName)
      if (!procEdited || !processNamesText.trim()) setProcessNamesText(info.processNames.join(', '))
      setStrategy(info.detectedStrategy)
      if (info.detectedStrategy === 'terminalCli') {
        setCategory('cliAgent')
        setSingleInstanceCheck(false)
      }
    }
  }

  const handleBrowse = async () => {
    setDetecting(true)
    setErrMsg(null)
    try {
      const picked = await pickAiClientExecutable()
      if (picked) {
        applyInspection(picked)
      }
    } catch (err) {
      setErrMsg(String(err))
    } finally {
      setDetecting(false)
    }
  }

  const handleInspect = async () => {
    if (!executablePath.trim()) {
      setErrMsg(bi('请先填写路径或点击「浏览选择」', 'Enter a path or click Browse first'))
      return
    }
    setDetecting(true)
    setErrMsg(null)
    try {
      const info = await inspectAiClientExecutable(executablePath.trim())
      if (!info.exists) {
        setErrMsg(bi('未在该路径找到可执行文件', 'Executable not found at this path'))
      } else {
        applyInspection(info)
      }
    } catch (err) {
      setErrMsg(String(err))
    } finally {
      setDetecting(false)
    }
  }

  const handleLoadProcs = async () => {
    setProcMenuOpen((v) => !v)
    if (procCandidates.length > 0) return
    try {
      const rows = await listRunningProcessCandidates()
      setProcCandidates(rows)
    } catch (err) {
      setErrMsg(String(err))
    }
  }

  const handleSubmit = async () => {
    setErrMsg(null)
    if (mode === 'locate' && initialApp) {
      setSaving(true)
      try {
        await onSetBuiltinPath(initialApp.appId, executablePath.trim() || null)
        onClose()
      } catch (err) {
        setErrMsg(String(err))
      } finally {
        setSaving(false)
      }
      return
    }

    if (!name.trim()) {
      setErrMsg(bi('请填写客户端名称', 'Please enter a client name'))
      return
    }
    if (!executablePath.trim()) {
      setErrMsg(bi('请选择或填写可执行文件 / CLI 命令路径', 'Please pick or enter an executable/CLI path'))
      return
    }

    setSaving(true)
    try {
      await onSaveCustom({
        id: initialApp?.isCustom ? initialApp.appId : '',
        name: name.trim(),
        category,
        executablePath: executablePath.trim(),
        processNames: parseList(processNamesText),
        launchStrategy: strategy,
        workingDir: workingDir.trim() || null,
        extraArgs: parseCliArgs(extraArgsText),
        associatedDomains: parseList(domainsText.toLowerCase()),
        singleInstanceCheck: strategy === 'terminalCli' ? false : singleInstanceCheck,
        ideProxyKind: existingCustom?.ideProxyKind ?? initialApp?.ideProxyKind ?? { kind: 'none' },
        enabled: true,
      })
      onClose()
    } catch (err) {
      setErrMsg(String(err))
    } finally {
      setSaving(false)
    }
  }

  const selectedStrategyMeta = STRATEGY_OPTIONS.find((s) => s.id === strategy)

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div className="modal" style={{ maxWidth: 580, width: '94vw' }}>
        <div className="modal-header">
          <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8, fontSize: 15 }}>
            <Sparkles size={15} color="var(--gh-accent)" />
            {mode === 'locate'
              ? bi(`指定「${initialApp?.name ?? ''}」本地路径`, `Locate "${initialApp?.name ?? ''}"`)
              : initialApp?.isCustom
                ? bi(`编辑自定义客户端：${initialApp.name}`, `Edit Custom Client: ${initialApp.name}`)
                : bi('添加自定义客户端 / CLI 工具', 'Add Custom Client / CLI Agent')}
          </h3>
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose} aria-label="Close">
            <X size={14} />
          </button>
        </div>

        <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
          {errMsg && (
            <div className="gh-callout gh-callout-warn" style={{ fontSize: 12 }}>
              {errMsg}
            </div>
          )}

          {mode === 'custom' && (
            <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1.4fr) minmax(0, 1fr)', gap: 10 }}>
              <div className="field" style={{ minWidth: 0 }}>
                <label>{bi('显示名称', 'Display Name')}</label>
                <input
                  className="input"
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value)
                    setNameEdited(true)
                  }}
                  placeholder={bi('如：Codex Desktop / MyAgent', 'e.g. Codex Desktop / MyAgent')}
                />
              </div>
              <div className="field" style={{ minWidth: 0 }}>
                <label>{bi('分类', 'Category')}</label>
                <select
                  className="select"
                  value={category}
                  onChange={(e) => setCategory(e.target.value as AiClientCategory)}
                >
                  <option value="desktopApp">{bi('AI 桌面客户端', 'AI Desktop App')}</option>
                  <option value="ide">{bi('AI 编程 IDE', 'AI IDE')}</option>
                  <option value="financeApp">{bi('金融 / 行情端', 'Finance Terminal')}</option>
                  <option value="cliAgent">{bi('CLI 智能体', 'CLI Agent')}</option>
                </select>
              </div>
            </div>
          )}

          <div className="field" style={{ minWidth: 0 }}>
            <label>{bi('可执行文件 / .app / CLI 命令路径', 'Executable / .app / CLI Command')}</label>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <input
                className="input mono"
                style={{ flex: '1 1 240px', minWidth: 0, fontSize: 12 }}
                value={executablePath}
                onChange={(e) => setExecutablePath(e.target.value)}
                placeholder={bi('C:\\...\\app.exe 或 /Applications/App.app 或 opencode', 'Path to .exe / .app or CLI command')}
              />
              <button
                type="button"
                className="btn btn-sm"
                disabled={detecting}
                onClick={() => void handleBrowse()}
              >
                <FolderOpen size={12} />
                {bi('浏览选择…', 'Browse…')}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={detecting}
                onClick={() => void handleInspect()}
              >
                {bi('识别内核', 'Inspect')}
              </button>
            </div>
          </div>

          {mode === 'custom' && (
            <>
              <div className="field" style={{ minWidth: 0 }}>
                <label>{bi('启动策略（避免给非 Chromium 程序乱传参数导致闪退）', 'Launch Strategy (prevents non-Chromium crashes)')}</label>
                <select
                  className="select"
                  value={strategy}
                  onChange={(e) => setStrategy(e.target.value as AiLaunchStrategy)}
                >
                  {STRATEGY_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {bi(opt.zh, opt.en)}
                    </option>
                  ))}
                </select>
                {selectedStrategyMeta && (
                  <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
                    {bi(selectedStrategyMeta.hintZh, selectedStrategyMeta.hintEn)}
                  </div>
                )}
              </div>

              <div className="field" style={{ minWidth: 0 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <label style={{ margin: 0 }}>
                    {bi('雷达识别进程名（逗号分隔）', 'Process Names for Radar (comma-separated)')}
                  </label>
                  <button type="button" className="btn btn-sm btn-ghost" onClick={() => void handleLoadProcs()}>
                    <Radar size={12} />
                    {bi('从运行中进程挑选', 'Pick Running Process')}
                  </button>
                </div>
                <input
                  className="input mono"
                  style={{ fontSize: 12 }}
                  value={processNamesText}
                  onChange={(e) => {
                    setProcessNamesText(e.target.value)
                    setProcEdited(true)
                  }}
                  placeholder="Codex.exe, codex-helper.exe"
                />
                {procMenuOpen && (
                  <div
                    style={{
                      marginTop: 6,
                      maxHeight: 130,
                      overflowY: 'auto',
                      border: '1px solid var(--gh-border)',
                      borderRadius: 8,
                      background: 'var(--gh-subtle)',
                      padding: 4,
                      display: 'flex',
                      flexWrap: 'wrap',
                      gap: 4,
                    }}
                  >
                    {procCandidates.length === 0 ? (
                      <span className="muted" style={{ fontSize: 11.5, padding: 4 }}>
                        {bi('未读取到候选进程', 'No process candidates')}
                      </span>
                    ) : (
                      procCandidates.slice(0, 60).map((p) => (
                        <button
                          key={`${p.pid}-${p.processName}`}
                          type="button"
                          className="btn btn-sm"
                          style={{ fontSize: 11, height: 24, padding: '0 8px' }}
                          onClick={() => {
                            const existing = parseList(processNamesText)
                            if (!existing.includes(p.processName)) {
                              setProcessNamesText([...existing, p.processName].join(', '))
                              setProcEdited(true)
                            }
                            if (!nameEdited || !name.trim()) setName(p.processName.replace(/\.exe$/i, ''))
                            setProcMenuOpen(false)
                          }}
                        >
                          {p.processName}
                        </button>
                      ))
                    )}
                  </div>
                )}
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr)', gap: 10 }}>
                <div className="field" style={{ minWidth: 0 }}>
                  <label>{bi('附加启动参数（可选）', 'Extra Launch Args (optional)')}</label>
                  <input
                    className="input mono"
                    style={{ fontSize: 12 }}
                    value={extraArgsText}
                    onChange={(e) => setExtraArgsText(e.target.value)}
                    placeholder={strategy === 'terminalCli' ? '--standalone' : '--disable-gpu'}
                  />
                </div>
                <div className="field" style={{ minWidth: 0 }}>
                  <label>{bi('工作目录（CLI 可选）', 'Working Dir (CLI optional)')}</label>
                  <input
                    className="input mono"
                    style={{ fontSize: 12 }}
                    value={workingDir}
                    onChange={(e) => setWorkingDir(e.target.value)}
                    placeholder="D:\Projects\my-app"
                  />
                </div>
              </div>

              <div className="field" style={{ minWidth: 0 }}>
                <label>
                  {bi(
                    '伴生域名（可选，每行或逗号分隔；智能总口模式启动时自动补齐分流）',
                    'Companion Domains (optional; auto-seeded when launching via Smart Router)',
                  )}
                </label>
                <textarea
                  className="input mono"
                  rows={2}
                  style={{ fontSize: 12, resize: 'vertical' }}
                  value={domainsText}
                  onChange={(e) => setDomainsText(e.target.value)}
                  placeholder="api.example.com, app.example.com"
                />
              </div>

              {strategy !== 'terminalCli' && (
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={singleInstanceCheck}
                    onChange={(e) => setSingleInstanceCheck(e.target.checked)}
                  />
                  <span>
                    {bi(
                      '启动前检测是否已在运行未受控实例（防止单实例锁吞掉代理参数）',
                      'Check for unproxied running instance before launching',
                    )}
                  </span>
                </label>
              )}
            </>
          )}
        </div>

        <div className="modal-footer" style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
          <div>
            {mode === 'locate' && initialApp?.isPathOverridden && (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                disabled={saving}
                onClick={async () => {
                  setSaving(true)
                  try {
                    await onSetBuiltinPath(initialApp.appId, null)
                    onClose()
                  } finally {
                    setSaving(false)
                  }
                }}
              >
                {bi('清除手动路径（恢复自动探测）', 'Reset to Auto-Detect')}
              </button>
            )}
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="btn btn-sm" onClick={onClose}>
              {bi('取消', 'Cancel')}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={saving}
              onClick={() => void handleSubmit()}
            >
              {saving
                ? bi('保存中…', 'Saving…')
                : mode === 'locate'
                  ? bi('保存路径', 'Save Path')
                  : bi('保存客户端', 'Save Client')}
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
