import {
  AlertTriangle,
  CheckCircle2,
  Cookie,
  Copy,
  Download,
  RefreshCw,
  Upload,
  X,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { exportWorkspaceCookies, importWorkspaceCookies } from '../api'
import { maskFreeTextIpsAndPorts } from '../data/geo-places'
import type { CookieExportResult, WorkspaceConfig } from '../types'

export function CookieBridgeModal({
  workspace,
  masked = false,
  bi,
  onClose,
  onCopyText,
  onNotify,
}: {
  workspace: WorkspaceConfig | null
  masked?: boolean
  bi: (zh: string, en: string) => string
  onClose: () => void
  onCopyText: (text: string, label: string) => void
  onNotify?: (kind: 'ok' | 'error', text: string) => void
}) {
  const [tab, setTab] = useState<'export' | 'import'>('export')
  const [format, setFormat] = useState<'playwright' | 'json' | 'netscape'>('playwright')
  const [busy, setBusy] = useState(false)
  const [exportResult, setExportResult] = useState<CookieExportResult | null>(null)
  const [importText, setImportText] = useState('')
  const [error, setError] = useState<string | null>(null)
  const activeWsIdRef = useRef<string | null>(workspace?.id ?? null)
  const reqSeqRef = useRef(0)

  useEffect(() => {
    activeWsIdRef.current = workspace?.id ?? null
    reqSeqRef.current += 1
    setExportResult(null)
    setImportText('')
    setError(null)
    setBusy(false)
    setTab('export')
  }, [workspace?.id])

  if (!workspace) return null

  const isGecko =
    workspace.browser === 'firefox' ||
    workspace.browser === 'camoufox' ||
    (workspace.browser === 'custom' && /firefox|camoufox/i.test(workspace.customBrowserPath ?? ''))

  const handleExport = async () => {
    const wsId = workspace.id
    const seq = ++reqSeqRef.current
    setBusy(true)
    setError(null)
    try {
      const res = await exportWorkspaceCookies(wsId, format)
      if (activeWsIdRef.current !== wsId || reqSeqRef.current !== seq) return
      setExportResult(res)
    } catch (e) {
      if (activeWsIdRef.current !== wsId || reqSeqRef.current !== seq) return
      setError(String(e))
    } finally {
      if (activeWsIdRef.current === wsId && reqSeqRef.current === seq) {
        setBusy(false)
      }
    }
  }

  const handleDownload = () => {
    if (!exportResult) return
    const ext =
      exportResult.format === 'netscape'
        ? 'cookies.txt'
        : exportResult.format === 'playwright'
          ? 'storageState.json'
          : 'cookies.json'
    const blob = new Blob([exportResult.content], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${workspace.name.replace(/[\\/:*?"<>|]/g, '_')}-${ext}`
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleImport = async () => {
    if (!importText.trim()) return
    const wsId = workspace.id
    const seq = ++reqSeqRef.current
    setBusy(true)
    setError(null)
    try {
      const res = await importWorkspaceCookies(wsId, importText)
      if (activeWsIdRef.current !== wsId || reqSeqRef.current !== seq) return
      onNotify?.(
        'ok',
        bi(
          `已导入 ${res.importedCount} 条 Cookie${res.skippedCount > 0 ? `（跳过 ${res.skippedCount} 条不兼容项）` : ''}`,
          `Imported ${res.importedCount} cookie(s)${res.skippedCount > 0 ? ` (${res.skippedCount} incompatible skipped)` : ''}`,
        ),
      )
      setImportText('')
      setTab('export')
    } catch (e) {
      if (activeWsIdRef.current !== wsId || reqSeqRef.current !== seq) return
      setError(String(e))
    } finally {
      if (activeWsIdRef.current === wsId && reqSeqRef.current === seq) {
        setBusy(false)
      }
    }
  }

  return (
    <div className="modal-backdrop" onClick={() => !busy && onClose()}>
      <div
        className="modal"
        style={{ width: 'min(660px, 94vw)', maxHeight: '88vh', overflowY: 'auto' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
          <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Cookie size={16} color="var(--gh-accent)" />
            {bi(`离线 Cookie 桥接与保活体检 · ${workspace.name}`, `Offline Cookie Bridge · ${workspace.name}`)}
          </h3>
          <button type="button" className="btn btn-sm" disabled={busy} onClick={onClose}>
            <X size={13} />
          </button>
        </div>

        <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
          {bi(
            '通过本机回环 Chromium CDP 直接读写 Cookie，完整兼容 Chrome 127+ App-Bound Encryption（绝不强撬磁盘 SQLite），支持 Playwright storageState.json / EditThisCookie JSON / Netscape cookies.txt 互转。',
            'Reads/writes cookies via loopback Chromium CDP (Chrome 127+ App-Bound Encryption safe). Supports Playwright storageState.json, EditThisCookie JSON, and Netscape cookies.txt.',
          )}
        </div>

        {isGecko ? (
          <div className="gh-callout gh-callout-warn" style={{ fontSize: 12 }}>
            <AlertTriangle size={14} />
            <span>
              {bi(
                '当前工作空间使用 Firefox / Camoufox（Gecko 内核），不支持 Chromium CDP Cookie 桥接；请改用「纯净环境快照」或「加密环境包」实现跨机免登迁移。',
                'Gecko browsers (Firefox / Camoufox) do not expose Chromium CDP Cookie bridge. Use Clean Snapshots or Encrypted Workspace Bundles instead.',
              )}
            </span>
          </div>
        ) : (
          <>
            <div className="segmented" role="tablist">
              <button type="button" aria-pressed={tab === 'export'} onClick={() => setTab('export')}>
                <Download size={12} />
                {bi('导出 & 过期体检', 'Export & Expiry Health')}
              </button>
              <button type="button" aria-pressed={tab === 'import'} onClick={() => setTab('import')}>
                <Upload size={12} />
                {bi('导入 Cookie', 'Import Cookies')}
              </button>
            </div>

            {error && (
              <div className="gh-callout gh-callout-danger" style={{ fontSize: 12 }}>
                {maskFreeTextIpsAndPorts(error, masked)}
              </div>
            )}

            {tab === 'export' ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <select
                    className="select"
                    style={{ width: 'auto', minWidth: 230 }}
                    value={format}
                    onChange={(e) => {
                      setFormat(e.target.value as 'playwright' | 'json' | 'netscape')
                      setExportResult(null)
                    }}
                  >
                    <option value="playwright">Playwright storageState.json</option>
                    <option value="json">EditThisCookie / Cookie-Editor JSON</option>
                    <option value="netscape">Netscape cookies.txt (curl / yt-dlp)</option>
                  </select>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busy}
                    onClick={() => void handleExport()}
                  >
                    <RefreshCw size={12} className={busy ? 'spin' : ''} />
                    {busy
                      ? bi('正在通过回环 CDP 读取…', 'Reading via loopback CDP…')
                      : bi('离线提取并体检', 'Extract & Inspect')}
                  </button>
                  {exportResult && (
                    <>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          onCopyText(
                            exportResult.content,
                            bi(`已复制 ${exportResult.cookieCount} 条 Cookie`, `Copied ${exportResult.cookieCount} cookies`),
                          )
                        }
                      >
                        <Copy size={12} />
                        {bi('复制内容', 'Copy')}
                      </button>
                      <button type="button" className="btn btn-sm" onClick={handleDownload}>
                        <Download size={12} />
                        {bi('下载文件', 'Download')}
                      </button>
                    </>
                  )}
                </div>

                {exportResult && (
                  <>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span className="pill pill-ok">
                        <CheckCircle2 size={11} />
                        {bi(`共读取 ${exportResult.cookieCount} 条 Cookie`, `${exportResult.cookieCount} cookies extracted`)}
                      </span>
                      {exportResult.health.slice(0, 8).map((h) => (
                        <span
                          key={h.domain}
                          className={`pill ${
                            h.status === 'expired'
                              ? 'pill-error'
                              : h.status === 'expiring_soon'
                                ? 'pill-warn'
                                : 'pill-ok'
                          } mono`}
                          title={
                            h.earliestExpiry
                              ? `${bi('最早到期', 'Earliest expiry')}: ${new Date(h.earliestExpiry).toLocaleString()}`
                              : bi('会话级 Cookie', 'Session cookies')
                          }
                        >
                          {h.domain} ({h.totalCookies})
                          {h.status === 'expiring_soon'
                            ? bi(' · 即将过期', ' · Expiring soon')
                            : h.status === 'expired'
                              ? bi(' · 已过期', ' · Expired')
                              : ''}
                        </span>
                      ))}
                    </div>

                    <textarea
                      className="textarea mono"
                      readOnly
                      style={{ minHeight: 190, fontSize: 11.5 }}
                      value={
                        masked
                          ? bi(
                              '隐私打码模式已开启：已隐藏 Cookie 原文以防录屏/截屏泄露登录态（复制与下载功能不受影响）',
                              'Privacy Mask enabled: raw cookie payload hidden to prevent screen-share leaks (Copy & Download still work).',
                            )
                          : exportResult.content
                      }
                    />
                  </>
                )}
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="muted" style={{ fontSize: 12 }}>
                  {bi(
                    '自动识别 Playwright storageState.json、EditThisCookie JSON 数组或 Netscape cookies.txt 格式。',
                    'Auto-detects Playwright storageState.json, EditThisCookie JSON arrays, or Netscape cookies.txt.',
                  )}
                </div>
                <input
                  type="file"
                  accept=".json,.txt"
                  onChange={(e) => {
                    const f = e.target.files?.[0]
                    if (f) {
                      void f.text().then(setImportText).catch((err) => setError(String(err)))
                    }
                  }}
                />
                <textarea
                  className="textarea mono"
                  style={{ minHeight: 180, fontSize: 11.5 }}
                  value={importText}
                  onChange={(e) => setImportText(e.target.value)}
                  placeholder='{"cookies":[{"name":"...","value":"...","domain":".example.com"}]}'
                />
                <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busy || !importText.trim()}
                    onClick={() => void handleImport()}
                  >
                    <Upload size={12} />
                    {busy ? bi('正在写入…', 'Importing…') : bi('导入至该工作空间', 'Import into Workspace')}
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  )
}
