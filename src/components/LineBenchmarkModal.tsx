import { Activity, CheckCircle2, Gauge, Play, X, AlertTriangle } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { benchmarkLineQuality } from '../api'
import { maskFreeTextIpsAndPorts } from '../data/geo-places'
import type { FixedLineConfig, LineBenchmarkReport } from '../types'

const ROLE_COLORS: Record<string, string> = {
  upstream: '#3b82f6',
  jump: '#8b5cf6',
  exit: '#10b981',
  target_tls_ttfb: '#f59e0b',
}

export function LineBenchmarkModal({
  line,
  masked = false,
  bi,
  onClose,
  onNotify,
}: {
  line: FixedLineConfig
  masked?: boolean
  bi: (zh: string, en: string) => string
  onClose: () => void
  onNotify: (kind: 'ok' | 'error', msg: string) => void
}) {
  const [targetHost, setTargetHost] = useState('api.anthropic.com')
  const [quickMode, setQuickMode] = useState(false)
  const [running, setRunning] = useState(false)
  const [report, setReport] = useState<LineBenchmarkReport | null>(null)
  const mountedRef = useRef(true)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const handleRun = async () => {
    setRunning(true)
    try {
      const rep = await benchmarkLineQuality({
        lineId: line.id,
        targetHost: targetHost.trim() || 'api.anthropic.com',
        streamFrames: quickMode ? 4 : 10,
        streamIntervalMs: quickMode ? 1500 : 3000,
      })
      if (mountedRef.current) setReport(rep)
    } catch (err) {
      if (mountedRef.current) {
        onNotify('error', maskFreeTextIpsAndPorts(String(err), masked))
      }
    } finally {
      if (mountedRef.current) setRunning(false)
    }
  }

  const formatBottleneckAdvice = (rep: LineBenchmarkReport) => {
    const zh = maskFreeTextIpsAndPorts(rep.bottleneckAdvice, masked)
    switch (rep.bottleneckRole) {
      case 'upstream':
        return bi(
          zh,
          'Primary bottleneck is your local upstream proxy; check upstream latency or switch to direct/jump chain.',
        )
      case 'jump':
        return bi(
          zh,
          'Primary bottleneck is the jump VPS hop; choose a lower-latency jump region.',
        )
      case 'exit':
        return bi(
          zh,
          'Primary bottleneck is residential exit handshake; normal for cross-continent residential IPs (>500ms consider switching region).',
        )
      case 'target_tls_ttfb':
        return bi(
          zh,
          'Proxy hops are fast; most latency came from target TLS handshake and first-byte response.',
        )
      default:
        return bi(zh, 'No proxy hop timing data captured.')
    }
  }

  const formatStreamVerdict = (rep: LineBenchmarkReport) => {
    const zh = maskFreeTextIpsAndPorts(rep.stream.verdict, masked)
    if (rep.stream.stable) {
      return bi(
        zh,
        `SSE keep-alive stream stable (${rep.stream.receivedFrames}/${rep.stream.targetFrames} frames, max gap ${rep.stream.maxGapMs}ms) — ready for Claude / ChatGPT / Cursor streaming.`,
      )
    }
    if (rep.stream.receivedFrames === 0) {
      return bi(
        zh,
        'SSE stream probe received 0 frames; residential NAT or upstream may drop long-lived streaming connections.',
      )
    }
    return bi(
      zh,
      `SSE stream dropped early or stalled (${rep.stream.receivedFrames}/${rep.stream.targetFrames} frames, max gap ${rep.stream.maxGapMs}ms).`,
    )
  }

  const roleLabel = (role: string) => {
    if (role === 'upstream') return bi('本机上游', 'Upstream')
    if (role === 'jump') return bi('固定跳板', 'Jump')
    if (role === 'exit') return bi('静态住宅出口', 'Residential Exit')
    if (role === 'target_tls_ttfb') return bi('目标站 TLS/首包', 'Target TTFB')
    return role
  }

  const waterfallTotal = Math.max(1, report?.totalWaterfallMs ?? 1)

  return (
    <div className="modal-backdrop" onClick={() => !running && onClose()}>
      <div
        className="modal"
        style={{ width: 'min(640px, 94vw)', maxHeight: '86vh', overflowY: 'auto' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
          <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Gauge size={16} color="var(--gh-accent)" />
            <span>
              {bi(
                `分段延迟解剖 & SSE 流式长连接压测 · ${line.name}`,
                `Hop Waterfall & SSE Stream Benchmark · ${line.name}`,
              )}
            </span>
          </h3>
          <button type="button" className="btn btn-sm" disabled={running} onClick={onClose}>
            <X size={13} />
          </button>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ fontSize: 12, color: 'var(--gh-fg-muted)' }}>
            {bi(
              '拆解每一跳耗时精准定位卡顿元凶，并用极低流量（<30 KB）实测 30 秒 SSE 流式保活，提前发现廉价住宅 NAT 静默断流。',
              'Breaks down per-hop latency and runs a <30 KB SSE keep-alive stream to catch silent residential NAT drops.',
            )}
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <input
              className="input mono"
              style={{ flex: 1, minWidth: 200 }}
              value={targetHost}
              onChange={(e) => setTargetHost(e.target.value)}
              placeholder="api.anthropic.com"
            />
            <label style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 12, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={quickMode}
                onChange={(e) => setQuickMode(e.target.checked)}
              />
              {bi('快速模式 (~6s)', 'Quick (~6s)')}
            </label>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={running}
              onClick={() => void handleRun()}
            >
              <Play size={12} />
              {running
                ? bi('测验中（请稍候）…', 'Benchmarking…')
                : bi('开始压测', 'Run Benchmark')}
            </button>
          </div>

          {report && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(4, 1fr)',
                  gap: 8,
                }}
              >
                <div className="card" style={{ padding: 10 }}>
                  <div style={{ fontSize: 11, color: 'var(--gh-fg-muted)' }}>P50</div>
                  <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>
                    {report.p50Ms != null ? `${report.p50Ms} ms` : '—'}
                  </div>
                </div>
                <div className="card" style={{ padding: 10 }}>
                  <div style={{ fontSize: 11, color: 'var(--gh-fg-muted)' }}>P95</div>
                  <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>
                    {report.p95Ms != null ? `${report.p95Ms} ms` : '—'}
                  </div>
                </div>
                <div className="card" style={{ padding: 10 }}>
                  <div style={{ fontSize: 11, color: 'var(--gh-fg-muted)' }}>
                    {bi('抖动 Jitter', 'Jitter')}
                  </div>
                  <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>
                    {report.jitterMs != null ? `${report.jitterMs} ms` : '—'}
                  </div>
                </div>
                <div className="card" style={{ padding: 10 }}>
                  <div style={{ fontSize: 11, color: 'var(--gh-fg-muted)' }}>
                    {bi('失败率', 'Loss')}
                  </div>
                  <div
                    className="mono"
                    style={{
                      fontSize: 16,
                      fontWeight: 700,
                      color: report.lossPct > 0 ? 'var(--gh-danger-fg)' : 'var(--gh-success-fg)',
                    }}
                  >
                    {report.lossPct}%
                  </div>
                </div>
              </div>

              {/* Hop-by-hop Waterfall Bar */}
              <div className="card" style={{ padding: 12 }}>
                <div style={{ fontSize: 12.5, fontWeight: 600, marginBottom: 8 }}>
                  {bi('逐跳延迟瀑布解剖', 'Hop-by-Hop Latency Waterfall')} ({report.totalWaterfallMs} ms)
                </div>
                <div
                  style={{
                    display: 'flex',
                    height: 14,
                    borderRadius: 999,
                    overflow: 'hidden',
                    background: 'var(--gh-subtle)',
                    marginBottom: 10,
                  }}
                >
                  {report.segments.map((seg, i) => (
                    <div
                      key={`${seg.role}-${i}`}
                      style={{
                        width: `${Math.max(4, (seg.totalMs / waterfallTotal) * 100)}%`,
                        background: ROLE_COLORS[seg.role] || '#64748b',
                      }}
                      title={`${roleLabel(seg.role)}: ${seg.totalMs}ms`}
                    />
                  ))}
                  {report.targetTtfbMs != null && (
                    <div
                      style={{
                        width: `${Math.max(4, (report.targetTtfbMs / waterfallTotal) * 100)}%`,
                        background: ROLE_COLORS.target_tls_ttfb,
                      }}
                      title={`${roleLabel('target_tls_ttfb')}: ${report.targetTtfbMs}ms`}
                    />
                  )}
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, fontSize: 11.5 }}>
                  {report.segments.map((seg, i) => (
                    <span key={`lbl-${i}`} style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                      <span
                        style={{
                          width: 8,
                          height: 8,
                          borderRadius: '50%',
                          background: ROLE_COLORS[seg.role] || '#64748b',
                        }}
                      />
                      <strong>{roleLabel(seg.role)}</strong>
                      <span className="mono">{seg.totalMs}ms</span>
                    </span>
                  ))}
                  {report.targetTtfbMs != null && (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                      <span
                        style={{
                          width: 8,
                          height: 8,
                          borderRadius: '50%',
                          background: ROLE_COLORS.target_tls_ttfb,
                        }}
                      />
                      <strong>{roleLabel('target_tls_ttfb')}</strong>
                      <span className="mono">{report.targetTtfbMs}ms</span>
                    </span>
                  )}
                </div>
                <div style={{ marginTop: 8, fontSize: 12, color: 'var(--gh-fg-muted)' }}>
                  {formatBottleneckAdvice(report)}
                </div>
              </div>

              {/* SSE Stream Stability */}
              <div
                className="card"
                style={{
                  padding: 12,
                  borderColor: report.stream.stable
                    ? 'color-mix(in srgb, var(--gh-success-fg) 45%, var(--gh-border))'
                    : 'color-mix(in srgb, var(--gh-danger-fg) 45%, var(--gh-border))',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                  {report.stream.stable ? (
                    <CheckCircle2 size={15} color="var(--gh-success-fg)" />
                  ) : (
                    <AlertTriangle size={15} color="var(--gh-danger-fg)" />
                  )}
                  <strong style={{ fontSize: 12.5 }}>
                    {bi('AI 流式长连接（SSE / Keep-Alive）稳态结果', 'AI Streaming (SSE / Keep-Alive) Stability')}
                  </strong>
                  <span className="pill mono">
                    {report.stream.receivedFrames}/{report.stream.targetFrames} ·{' '}
                    {(report.stream.durationMs / 1000).toFixed(1)}s
                  </span>
                </div>
                <div style={{ fontSize: 12 }}>{formatStreamVerdict(report)}</div>
                {report.stream.error && (
                  <div style={{ fontSize: 11.5, color: 'var(--gh-danger-fg)', marginTop: 4 }}>
                    <Activity size={11} style={{ verticalAlign: -1, marginRight: 4 }} />
                    {maskFreeTextIpsAndPorts(report.stream.error, masked)}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
