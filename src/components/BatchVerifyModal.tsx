import { listen } from '@tauri-apps/api/event'
import { CheckCircle2, Download, ShieldAlert, Sparkles, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { batchVerifyProxies, isTauri } from '../api'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from '../data/geo-places'
import { canInitializeBaseline } from '../utils/line-verification'
import type {
  BatchVerifyCandidateResult,
  BatchVerifySummary,
  ChainMode,
  PreverifiedBatchImportItem,
} from '../types'

interface BatchVerifyProgressPayload {
  completed: number
  total: number
  latest: BatchVerifyCandidateResult
}

function isBadCandidate(r: BatchVerifyCandidateResult): boolean {
  return (
    !r.report.ok ||
    r.report.score < 75 ||
    Boolean(r.report.rotationDetected) ||
    Boolean(r.report.isDatacenter) ||
    r.duplicateInBatch
  )
}

function maskExitIpForRefundProof(
  ip: string | null | undefined,
  bi: (zh: string, en: string) => string,
): string {
  if (!ip || !ip.trim()) return bi('未连通', 'UNREACHABLE')
  const clean = ip.trim()
  if (clean.includes(':')) {
    const parts = clean.split(':').filter((p) => p.length > 0)
    if (parts.length >= 2) return `${parts[0]}:${parts[1]}:*:*`
    return `${parts[0] || '*'}:*:*:*`
  }
  const parts = clean.split('.')
  if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`
  return '*.*.*.*'
}

export function BatchVerifyModal({
  open,
  defaultChainMode,
  privacyMasked = false,
  bi,
  onClose,
  onImportSelected,
}: {
  open: boolean
  defaultChainMode: ChainMode
  privacyMasked?: boolean
  bi: (zh: string, en: string) => string
  onClose: () => void
  onImportSelected: (
    rawText: string,
    chainMode: ChainMode,
    options?: { standby?: boolean; preverified?: PreverifiedBatchImportItem[] },
  ) => Promise<void>
}) {
  const [rawText, setRawText] = useState('')
  const [chainMode, setChainMode] = useState<ChainMode>(defaultChainMode)
  const [running, setRunning] = useState(false)
  const [progress, setProgress] = useState<{ completed: number; total: number } | null>(null)
  const [summary, setSummary] = useState<BatchVerifySummary | null>(null)
  const [selectedIndices, setSelectedIndices] = useState<Set<number>>(new Set())
  const [importAsStandby, setImportAsStandby] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [importing, setImporting] = useState(false)

  const runIdRef = useRef(0)
  const prevOpenRef = useRef(false)

  useEffect(() => {
    if (open && !prevOpenRef.current) {
      setChainMode(defaultChainMode)
      setError(null)
    } else if (!open && prevOpenRef.current) {
      runIdRef.current += 1
      setRunning(false)
      setSummary(null)
    }
    prevOpenRef.current = open
  }, [open, defaultChainMode])

  useEffect(() => {
    if (!open || !isTauri()) return
    const activeRunSnapshot = runIdRef.current
    let disposed = false
    let unlisten: (() => void) | undefined
    void listen<BatchVerifyProgressPayload>('anchorip://batch-verify-progress', (ev) => {
      if (!disposed && runIdRef.current >= activeRunSnapshot) {
        setProgress({ completed: ev.payload.completed, total: ev.payload.total })
      }
    }).then((fn) => {
      if (disposed) {
        fn()
      } else {
        unlisten = fn
      }
    })
    return () => {
      disposed = true
      unlisten?.()
    }
  }, [open])

  if (!open) return null

  const handleSafeClose = () => {
    if (running || importing) return
    onClose()
  }

  const handleRunVerify = async () => {
    const runId = ++runIdRef.current
    setError(null)
    setSummary(null)
    setProgress(null)
    setRunning(true)
    try {
      const res = await batchVerifyProxies(rawText, chainMode)
      if (runIdRef.current !== runId) return
      const rec = new Set<number>()
      for (const item of res.results) {
        if (item.recommendedImport && canInitializeBaseline(item.report)) rec.add(item.index)
      }
      setSummary({ ...res, recommendedCount: rec.size })
      setSelectedIndices(rec)
    } catch (e) {
      if (runIdRef.current !== runId) return
      setError(String(e instanceof Error ? e.message : e))
    } finally {
      if (runIdRef.current === runId) {
        setRunning(false)
      }
    }
  }

  const toggleIndex = (idx: number) => {
    setSelectedIndices((prev) => {
      const next = new Set(prev)
      if (next.has(idx)) next.delete(idx)
      else next.add(idx)
      return next
    })
  }

  const handleImportChecked = async () => {
    if (!summary) return
    const chosen = summary.results.filter((r) => selectedIndices.has(r.index))
    if (chosen.length === 0) return
    setImporting(true)
    setError(null)
    try {
      const combined = chosen.map((c) => c.rawProxy).join('\n')
      const preverified: PreverifiedBatchImportItem[] = chosen.map((c) => ({
        rawProxy: c.rawProxy,
        report: c.report,
      }))
      await onImportSelected(combined, chainMode, {
        standby: importAsStandby,
        preverified,
      })
      onClose()
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e))
    } finally {
      setImporting(false)
    }
  }

  const exportBatchRefundPng = () => {
    if (!summary) return
    const bad = summary.results.filter(isBadCandidate)
    if (bad.length === 0) return

    const width = 940
    const rowH = 38
    const height = 150 + bad.length * rowH + 40
    const canvas = document.createElement('canvas')
    canvas.width = width
    canvas.height = height
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    ctx.fillStyle = '#0f172a'
    ctx.fillRect(0, 0, width, height)
    ctx.fillStyle = '#f8fafc'
    ctx.font = 'bold 20px system-ui, -apple-system, sans-serif'
    ctx.fillText(
      bi(
        'AnchorIP Studio · 批量静态住宅 IP 验货售后举证单（脱敏）',
        'AnchorIP Studio · Batch Static Residential IP Refund Proof (Redacted)',
      ),
      28,
      42,
    )
    ctx.fillStyle = '#94a3b8'
    ctx.font = '13px monospace'
    ctx.fillText(
      bi(
        `生成时间: ${new Date().toISOString()} · 共测: ${summary.total} · 异常举证: ${bad.length} · 零账密凭据`,
        `Generated: ${new Date().toISOString()} · Total Tested: ${summary.total} · Flagged Issues: ${bad.length} · Zero Credentials`,
      ),
      28,
      68,
    )

    ctx.strokeStyle = '#334155'
    ctx.beginPath()
    ctx.moveTo(28, 86)
    ctx.lineTo(width - 28, 86)
    ctx.stroke()

    ctx.fillStyle = '#cbd5e1'
    ctx.font = 'bold 12px monospace'
    ctx.fillText('#', 32, 112)
    ctx.fillText(bi('代理地址 (已脱敏)', 'Proxy Endpoint (Redacted)'), 64, 112)
    ctx.fillText(bi('实测出口 IP (打码)', 'Exit IP (Masked)'), 330, 112)
    ctx.fillText(bi('评分 / 等级', 'Score / Grade'), 485, 112)
    ctx.fillText(bi('异常原因汇总', 'Issue Summary'), 610, 112)

    bad.forEach((item, i) => {
      const y = 144 + i * rowH
      ctx.fillStyle = i % 2 === 0 ? '#1e293b' : '#162033'
      ctx.fillRect(28, y - 22, width - 56, rowH - 6)

      const maskedExit = maskExitIpForRefundProof(item.report.exitIp, bi)
      const reasons: string[] = []
      if (!item.report.ok) reasons.push(bi('连接失败', 'Conn Failed'))
      if (item.duplicateInBatch) reasons.push(bi('批次重复IP', 'Batch Duplicate'))
      if (item.report.isDatacenter) reasons.push(bi('机房IP', 'Hosting/DC'))
      if (item.report.rotationDetected) reasons.push(bi('动态轮换', 'Rotating'))
      if (item.report.isProxy || item.report.isVpn) {
        reasons.push(bi('代理/VPN标记', 'Proxy/VPN Flag'))
      }
      if (item.report.score < 75 && reasons.length === 0) {
        reasons.push(`${bi('低纯净度', 'Low Purity')}(${item.report.score})`)
      }

      ctx.fillStyle = '#e2e8f0'
      ctx.font = '12px monospace'
      ctx.fillText(String(i + 1), 32, y)
      ctx.fillText(item.redactedEndpoint.slice(0, 32), 64, y)
      ctx.fillText(maskedExit.slice(0, 20), 330, y)
      ctx.fillStyle = item.report.ok ? '#fbbf24' : '#f87171'
      ctx.fillText(
        item.report.ok ? `${item.report.score} (${item.report.grade})` : bi('失败', 'FAIL'),
        485,
        y,
      )
      ctx.fillStyle = '#fca5a5'
      ctx.fillText(reasons.join(' / ').slice(0, 38), 610, y)
    })

    const url = canvas.toDataURL('image/png')
    const a = document.createElement('a')
    a.href = url
    a.download = `anchorip-batch-refund-proof-${Date.now()}.png`
    a.click()
  }

  return (
    <div className="modal-backdrop" onClick={handleSafeClose}>
      <div
        className="modal"
        style={{ maxWidth: 860, width: '92vw', maxHeight: '86vh', overflowY: 'auto' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="row-between">
          <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Sparkles size={16} color="var(--gh-accent)" />
            {bi('批量购前验货对比台（最多 50 条 · 零污染端口池）', 'Batch Pre-Purchase Verification Workbench (Up to 50)')}
          </h3>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            disabled={running || importing}
            onClick={handleSafeClose}
          >
            <X size={14} />
          </button>
        </div>

        <p className="muted" style={{ margin: 0, fontSize: 12 }}>
          {bi(
            '每行粘贴一条候选静态住宅代理，并发 4 路通过独立临时端口验货（绝不占用 :18101+），自动检测双源纯净度、批次内重复与现有池 /24 碰撞，支持一键仅导入 A/A+ 好 IP 或合并导出不合格退货举证图。',
            'Paste candidate static residential proxies (one per line). Probed via ephemeral loopback ports (4-way concurrency, zero impact on :18101+) with /24 collision detection and one-click clean import.',
          )}
        </p>

        <div className="field-row">
          <div className="field" style={{ flex: 1 }}>
            <label>{bi('验货连接方式', 'Verification Chain Mode')}</label>
            <select
              className="select"
              value={chainMode}
              disabled={running || importing}
              onChange={(e) => {
                setChainMode(e.target.value as ChainMode)
                setSummary(null)
              }}
            >
              <option value="upstreamChain">{bi('常规两跳（经本机上游）', '2-Hop via Local Upstream')}</option>
              <option value="direct">{bi('海外直连模式', 'Direct Mode')}</option>
            </select>
          </div>
          <div className="field" style={{ justifyContent: 'flex-end' }}>
            <button
              type="button"
              className="btn btn-primary"
              disabled={running || importing || !rawText.trim()}
              onClick={() => void handleRunVerify()}
              style={{ marginTop: 20 }}
            >
              <Sparkles size={13} />
              {running
                ? progress
                  ? bi(`验货中 (${progress.completed}/${progress.total})…`, `Verifying (${progress.completed}/${progress.total})…`)
                  : bi('批量验货中…', 'Verifying…')
                : bi('开始批量验货', 'Start Batch Verification')}
            </button>
          </div>
        </div>

        <textarea
          className="input mono"
          rows={5}
          value={rawText}
          disabled={running || importing}
          onChange={(e) => {
            setRawText(e.target.value)
            setSummary(null)
          }}
          placeholder={bi(
            '每行一条，支持 socks5://user:pass@ip:port#备注 或 ip:port:user:pass\n例如：\nsocks5://u1:p1@203.0.113.10:12321#US-01\n203.0.113.11:12321:u2:p2',
            'One proxy per line (socks5://user:pass@ip:port or ip:port:user:pass)',
          )}
        />

        {error && (
          <div className="gh-callout gh-callout-danger" style={{ fontSize: 12 }}>
            <ShieldAlert size={14} /> {maskFreeTextIpsAndPorts(error, privacyMasked)}
          </div>
        )}

        {summary && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div className="row-between" style={{ flexWrap: 'wrap', gap: 8 }}>
              <div className="row-actions" style={{ gap: 6 }}>
                <span className="pill">{bi(`共测 ${summary.total} 条`, `Tested ${summary.total}`)}</span>
                <span className="pill pill-ok">
                  <CheckCircle2 size={11} />
                  {bi(`推荐导入 ${summary.recommendedCount} 条`, `Recommended ${summary.recommendedCount}`)}
                </span>
                {summary.collisionCount > 0 && (
                  <span className="pill pill-warn">
                    {bi(`重复/同段碰撞 ${summary.collisionCount} 条`, `Collisions ${summary.collisionCount}`)}
                  </span>
                )}
                {summary.failedCount > 0 && (
                  <span className="pill pill-error">
                    {bi(`不可用 ${summary.failedCount} 条`, `Failed ${summary.failedCount}`)}
                  </span>
                )}
              </div>
              <div className="row-actions" style={{ gap: 8, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={exportBatchRefundPng}
                  disabled={!summary.results.some(isBadCandidate)}
                >
                  <Download size={12} />
                  {bi('导出不合格售后举证图 (PNG)', 'Export Refund Proof (PNG)')}
                </button>
                <label
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 5,
                    fontSize: 12,
                    cursor: 'pointer',
                    userSelect: 'none',
                  }}
                >
                  <input
                    type="checkbox"
                    checked={importAsStandby}
                    disabled={importing}
                    onChange={(e) => setImportAsStandby(e.target.checked)}
                  />
                  <span>{bi('导入至热备池（不占端口）', 'Import to Standby Pool')}</span>
                </label>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={selectedIndices.size === 0 || importing || running}
                  onClick={() => void handleImportChecked()}
                >
                  {importing
                    ? bi('导入中…', 'Importing…')
                    : bi(`一键导入已选 (${selectedIndices.size})`, `Import Selected (${selectedIndices.size})`)}
                </button>
              </div>
            </div>

            <div style={{ maxHeight: 320, overflowY: 'auto', border: '1px solid var(--gh-border)', borderRadius: 8 }}>
              <table className="gh-table" style={{ width: '100%', fontSize: 12 }}>
                <thead>
                  <tr>
                    <th style={{ width: 32 }}></th>
                    <th>{bi('代理 / 备注', 'Candidate')}</th>
                    <th>{bi('实测出口 & 地区', 'Exit IP & Geo')}</th>
                    <th>{bi('纯净度 / 延迟', 'Purity / Latency')}</th>
                    <th>{bi('碰撞与风控结论', 'Collisions & Verdict')}</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.results.map((item) => (
                    <tr key={item.index}>
                      <td>
                        <input
                          type="checkbox"
                          checked={selectedIndices.has(item.index)}
                          onChange={() => toggleIndex(item.index)}
                        />
                      </td>
                      <td className="mono">
                        <div style={{ fontWeight: 600 }}>{item.label}</div>
                        <div className="muted" style={{ fontSize: 11 }}>
                          {maskFreeTextIpsAndPorts(item.redactedEndpoint, privacyMasked)}
                        </div>
                      </td>
                      <td className="mono">
                        <div>
                          {item.report.exitIp
                            ? maskIpDisplay(item.report.exitIp, privacyMasked)
                            : '—'}
                        </div>
                        <div className="muted" style={{ fontSize: 11 }}>
                          {item.report.countryCode ?? '--'}{' '}
                          {item.subnet24
                            ? `· ${
                                privacyMasked
                                  ? item.subnet24.replace(/^(\d+\.\d+)\.\d+\.0\/24$/, '$1.•••.0/24')
                                  : item.subnet24
                              }`
                            : ''}
                        </div>
                      </td>
                      <td>
                        <span
                          className={`pill ${
                            !item.report.ok
                              ? 'pill-error'
                              : item.report.score >= 85
                                ? 'pill-ok'
                                : item.report.score >= 70
                                  ? 'pill-warn'
                                  : 'pill-error'
                          }`}
                        >
                          {item.report.ok ? `${item.report.grade} (${item.report.score})` : bi('失败', 'Fail')}
                        </span>
                        {item.report.latencyMs != null && (
                          <span className="muted mono" style={{ marginLeft: 6, fontSize: 11 }}>
                            {item.report.latencyMs}ms
                          </span>
                        )}
                      </td>
                      <td>
                        <div className="row-actions" style={{ gap: 4, flexWrap: 'wrap' }}>
                          {item.recommendedImport && canInitializeBaseline(item.report) && (
                            <span className="pill pill-ok">{bi('推荐导入', 'Clean')}</span>
                          )}
                          {item.report.ok && !item.report.dualSourceMatch && !item.report.rotationDetected && (
                            <span className="pill pill-warn">{bi('单源响应，待复测', 'Single source. Retest.')}</span>
                          )}
                          {item.duplicateInBatch && (
                            <span className="pill pill-error">{bi('批次重复 IP', 'Dup in Batch')}</span>
                          )}
                          {item.collidesWithPoolIp && (
                            <span className="pill pill-error">{bi('与现有池同 IP', 'Pool IP Clash')}</span>
                          )}
                          {item.collidesWithPoolSubnet && !item.collidesWithPoolIp && (
                            <span className="pill pill-warn">{bi('同 /24 C 段', 'Same /24')}</span>
                          )}
                          {item.report.rotationDetected && (
                            <span className="pill pill-error">{bi('动态轮换', 'Rotating')}</span>
                          )}
                          {item.report.isDatacenter && (
                            <span className="pill pill-warn">{bi('机房段', 'Datacenter')}</span>
                          )}
                          {!item.report.ok && (
                            <span className="muted" style={{ fontSize: 11 }}>
                              {maskFreeTextIpsAndPorts(item.report.error ?? item.report.verdict, privacyMasked).slice(0, 48)}
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
