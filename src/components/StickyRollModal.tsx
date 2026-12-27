import { AlertTriangle, CheckCircle2, Dices, Square, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { cancelStickyRoll, rollStickySession } from '../api'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from '../data/geo-places'
import type { FixedLineConfig, StickyAttemptRecord, StickyRollResult } from '../types'

export function StickyRollModal({
  line,
  masked = false,
  bi,
  onClose,
  onCompleted,
  onNotify,
}: {
  line: FixedLineConfig | null
  masked?: boolean
  bi: (zh: string, en: string) => string
  onClose: () => void
  onCompleted?: () => Promise<void>
  onNotify?: (kind: 'ok' | 'error', text: string) => void
}) {
  const [running, setRunning] = useState(false)
  const [cancelling, setCancelling] = useState(false)
  const [result, setResult] = useState<StickyRollResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const runningRef = useRef(false)

  useEffect(() => {
    return () => {
      if (runningRef.current && line?.id) {
        void cancelStickyRoll(line.id)
      }
    }
  }, [line?.id])

  if (!line) return null

  const formatSummary = (res: StickyRollResult) => {
    const zh = maskFreeTextIpsAndPorts(res.summary, masked)
    if (res.matched) {
      const ipDisp = res.appliedExitIp ? maskIpDisplay(res.appliedExitIp, masked) : 'clean exit'
      const acceptedAttempt = res.attempts.find((a) => a.accepted)
      return bi(
        zh,
        `Matched on attempt #${res.attempts.length}: ${ipDisp} (${res.appliedGrade ?? 'A'}, score ${acceptedAttempt?.score ?? '-'}), atomically locked`,
      )
    }
    if (res.cancelled || res.summary.includes('手动停止')) {
      return bi(zh, 'Stopped manually; original line configuration unchanged')
    }
    return bi(
      zh,
      `Tested ${res.attempts.length} session(s) without meeting target >= ${line.stickySession?.targetMinGrade || 'A'}; original line unchanged`,
    )
  }

  const formatAttemptReason = (a: StickyAttemptRecord) => {
    const zh = maskFreeTextIpsAndPorts(a.reason, masked)
    if (a.accepted || a.reason.includes('已命中纯净出口')) {
      return bi(zh, 'Matched clean exit & locked')
    }
    if (a.reason.includes('仍分配到原出口 IP') || a.reason.includes('未产出新出口 IP')) {
      return bi(zh, 'Session token ignored by upstream (exit IP unchanged)')
    }
    if (a.reason.includes('低于目标')) {
      return bi(zh, `Purity ${a.grade} (${a.score}) below target ${line.stickySession?.targetMinGrade || 'A'}`)
    }
    if (a.reason.includes('完全同 IP') || a.reason.includes('相同出口 IP')) {
      return bi(zh, 'Duplicate exit IP already active in pool')
    }
    if (a.reason.includes('/24')) {
      return bi(zh, '/24 subnet collision with active pool')
    }
    if (a.reason.includes('ASN')) {
      return bi(zh, 'Flagged by global ASN radar')
    }
    if (a.reason.includes('双源不一致') || a.reason.includes('瞬时轮换')) {
      return bi(zh, 'Dual-source mismatch or rotation detected')
    }
    if (a.reason.includes('与锁定地区')) {
      return bi(zh, 'Exit country does not match locked region')
    }
    if (a.reason.includes('未解析到有效出口 IP')) {
      return bi(zh, 'No valid exit IP returned by probe')
    }
    if (a.reason.includes('临时探活端口分配失败')) {
      return bi(zh, 'Failed to allocate ephemeral probe port')
    }
    if (a.reason.includes('出口探活失败') || a.reason.includes('连通性或双源体检未通过')) {
      return bi(zh, 'Connectivity or purity probe failed')
    }
    return zh
  }

  const handleStart = async () => {
    setRunning(true)
    setCancelling(false)
    runningRef.current = true
    setError(null)
    setResult(null)
    try {
      const res = await rollStickySession(line.id)
      setResult(res)
      if (res.matched) {
        await onCompleted?.()
        onNotify?.('ok', formatSummary(res))
      }
    } catch (e) {
      setError(maskFreeTextIpsAndPorts(String(e), masked))
    } finally {
      runningRef.current = false
      setRunning(false)
      setCancelling(false)
    }
  }

  const handleCancel = async () => {
    setCancelling(true)
    await cancelStickyRoll(line.id)
  }

  return (
    <div className="modal-backdrop" onClick={() => !running && onClose()}>
      <div
        className="modal"
        style={{ width: 'min(640px, 94vw)', maxHeight: '86vh', overflowY: 'auto' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
          <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Dices size={16} color="var(--gh-accent)" />
            {bi(`动态粘性住宅 IP 自动淘金 · ${line.name}`, `Sticky Session Auto-Roll · ${line.name}`)}
          </h3>
          <button type="button" className="btn btn-sm" disabled={running} onClick={onClose}>
            <X size={13} />
          </button>
        </div>

        <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
          {bi(
            `将按模板自动生成新 session（上限 ${Math.min(8, line.stickySession?.maxRollAttempts || 6)} 次），在隔离临时端口逐个实测双源一致性、五项纯净度（目标 ≥ ${line.stickySession?.targetMinGrade || 'A'} 级）、活跃池 /24 碰撞与全网 ASN 口碑；抽中即原子落锁热切，全失败则原配置 100% 保持不变。`,
            `Tests up to ${Math.min(8, line.stickySession?.maxRollAttempts || 6)} fresh sticky sessions over an isolated port for purity >= ${line.stickySession?.targetMinGrade || 'A'}, /24 uniqueness, and ASN radar safety. Zero config change if none qualify.`,
          )}
        </div>

        <div className="row-actions" style={{ gap: 8 }}>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={running}
            onClick={() => void handleStart()}
          >
            <Dices size={12} />
            {running ? bi('正在逐个抽检纯净出口…', 'Rolling & probing…') : bi('开始自动淘金', 'Start Auto-Roll')}
          </button>
          {running && (
            <button
              type="button"
              className="btn btn-danger btn-sm"
              disabled={cancelling}
              onClick={() => void handleCancel()}
            >
              <Square size={12} />
              {cancelling ? bi('正在停止…', 'Stopping…') : bi('立即停止', 'Stop')}
            </button>
          )}
        </div>

        {error && (
          <div className="gh-callout gh-callout-danger" style={{ fontSize: 12 }}>
            {error}
          </div>
        )}

        {result && (
          <>
            <div
              className={`gh-callout ${result.matched ? 'gh-callout-info' : 'gh-callout-warn'}`}
              style={{ fontSize: 12 }}
            >
              {result.matched ? <CheckCircle2 size={14} /> : <AlertTriangle size={14} />}
              <span>{formatSummary(result)}</span>
            </div>

            {result.attempts.length > 0 && (
              <div style={{ overflowX: 'auto' }}>
                <table className="table">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>{bi('出口 IP', 'Exit IP')}</th>
                      <th>{bi('纯净度', 'Purity')}</th>
                      <th>ASN</th>
                      <th>{bi('结果', 'Verdict')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.attempts.map((a) => (
                      <tr key={a.attempt}>
                        <td className="mono">{a.attempt}</td>
                        <td className="mono">
                          {a.exitIp ? maskIpDisplay(a.exitIp, masked) : '—'}
                          {a.countryCode ? ` (${a.countryCode})` : ''}
                        </td>
                        <td>
                          <span className={`pill ${a.accepted ? 'pill-ok' : ''}`}>
                            {a.grade} ({a.score})
                          </span>
                        </td>
                        <td className="mono">{a.asn || '—'}</td>
                        <td style={{ fontSize: 11.5 }}>{formatAttemptReason(a)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  )
}
