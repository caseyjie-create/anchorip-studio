import {
  CheckCircle2,
  Copy,
  Disc,
  Plus,
  ShieldCheck,
  Square,
  Trash2,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { pollGatewayConnectionsSince } from '../api'
import { maskIpDisplay } from '../data/geo-places'
import type { ConnectionRecord, FixedLineConfig, StudioConfig } from '../types'
import {
  type RecordedDomainCategory,
  sanitizeShareableRecordedDomain,
  summarizeRecordedMap,
} from '../utils/rule-recorder'

function formatBytesShort(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

export function RuleRecorderModal({
  open,
  config,
  initialConnections,
  defaultLineId,
  masked = false,
  bi,
  onClose,
  onApplyPacRules,
  onAddBypassDomains,
  onSyncLineWhitelist,
  onCopyText,
}: {
  open: boolean
  config: StudioConfig
  initialConnections: ConnectionRecord[]
  defaultLineId?: string | null
  masked?: boolean
  bi: (zh: string, en: string) => string
  onClose: () => void
  onApplyPacRules: (domains: string[], lineId: string, note?: string) => Promise<void>
  onAddBypassDomains?: (domains: string[]) => Promise<void>
  onSyncLineWhitelist?: (lineId: string, domains: string[]) => Promise<void>
  onCopyText: (text: string, label: string) => void
}) {
  const activeLines: FixedLineConfig[] = useMemo(
    () => config.lines.filter((l) => !l.standby && l.localPort > 0),
    [config.lines],
  )
  const [recording, setRecording] = useState(true)
  const [elapsedSec, setElapsedSec] = useState(0)
  const [scopeLineId, setScopeLineId] = useState<string>('all')
  const [processFilter, setProcessFilter] = useState<string>('all')
  const [targetLineId, setTargetLineId] = useState<string>(
    () =>
      (defaultLineId && activeLines.some((l) => l.id === defaultLineId) ? defaultLineId : null) ??
      activeLines[0]?.id ??
      '',
  )
  const [alsoAddWhitelist, setAlsoAddWhitelist] = useState(false)
  const [ruleNote, setRuleNote] = useState('')
  const [saving, setSaving] = useState(false)

  interface ScopedBucketEntry {
    lineId: string
    process: string
    host: string
    hits: number
    bytes: number
  }
  const [bucketVersion, setBucketVersion] = useState(0)
  const [selected, setSelected] = useState<Record<string, boolean>>({})
  const [widenParent, setWidenParent] = useState<Record<string, boolean>>({})
  const bucketsRef = useRef<Map<string, ScopedBucketEntry>>(new Map())
  const seenConnBytesRef = useRef<Map<string, number>>(new Map())
  const ingestedConnIdsRef = useRef<Set<string>>(new Set())
  const startedAtMsRef = useRef<number>(Date.now())
  const wasOpenRef = useRef<boolean>(false)

  // Reset recorder session ONLY when modal transitions closed -> open (never on 3s state poll)
  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false
      return
    }
    if (wasOpenRef.current) {
      if (!targetLineId && activeLines[0]?.id) {
        setTargetLineId(activeLines[0].id)
      }
      return
    }
    wasOpenRef.current = true
    startedAtMsRef.current = Date.now()
    bucketsRef.current = new Map()
    seenConnBytesRef.current = new Map()
    ingestedConnIdsRef.current = new Set()
    setRecording(true)
    setElapsedSec(0)
    setScopeLineId('all')
    setBucketVersion(0)
    setSelected({})
    setWidenParent({})
    setAlsoAddWhitelist(false)
    setProcessFilter('all')
    const picked =
      (defaultLineId && activeLines.some((l) => l.id === defaultLineId) ? defaultLineId : null) ??
      activeLines[0]?.id ??
      ''
    setTargetLineId(picked)
  }, [open, defaultLineId, activeLines, targetLineId])

  // Pure ref-first ingestion outside React state updaters so <StrictMode> double-invocation
  // and React 19 deferred batching never drop domains or skip auto-selection.
  const ingestConnections = (batch: ConnectionRecord[], includePreExistingIdle = false) => {
    let changed = false
    const newlyDiscovered = new Set<string>()

    for (const c of batch) {
      if (
        !c.targetHost ||
        c.targetHost.startsWith('(') ||
        c.inboundProtocol === 'blocked' ||
        c.inboundProtocol === 'guard-blocked'
      ) {
        continue
      }
      const proc = (c.clientProcess || 'local').trim() || 'local'
      const host = c.targetHost.trim().toLowerCase().replace(/\.+$/, '')
      const curTotal = c.bytesDown + c.bytesUp
      const prevBytes = seenConnBytesRef.current.get(c.id)
      const wasIngested = ingestedConnIdsRef.current.has(c.id)
      const startedMs = new Date(c.startedAt).getTime()
      const startedBeforeSession =
        !includePreExistingIdle &&
        Number.isFinite(startedMs) &&
        startedMs < startedAtMsRef.current - 1500

      if (prevBytes === undefined && startedBeforeSession) {
        // Baseline pre-existing persistent socket; record later if new bytes flow or user clicks "Import Recent"
        seenConnBytesRef.current.set(c.id, curTotal)
        continue
      }

      const isFirstIngest = !wasIngested
      const byteDelta =
        prevBytes === undefined
          ? curTotal
          : isFirstIngest && includePreExistingIdle
            ? Math.max(curTotal, curTotal - prevBytes)
            : Math.max(0, curTotal - prevBytes)

      if (!isFirstIngest && byteDelta === 0) continue

      seenConnBytesRef.current.set(c.id, curTotal)
      ingestedConnIdsRef.current.add(c.id)

      const key = `${c.lineId}\0${proc.toLowerCase()}\0${host}`
      const existing = bucketsRef.current.get(key)
      if (existing) {
        existing.hits += isFirstIngest ? 1 : 0
        existing.bytes += byteDelta
      } else {
        let hostExistedBefore = false
        for (const entry of bucketsRef.current.values()) {
          if (entry.host === host) {
            hostExistedBefore = true
            break
          }
        }
        if (!hostExistedBefore) {
          newlyDiscovered.add(host)
        }
        bucketsRef.current.set(key, {
          lineId: c.lineId,
          process: proc,
          host,
          hits: 1,
          bytes: byteDelta,
        })
      }
      changed = true
    }

    if (changed) {
      setBucketVersion((v) => v + 1)
    }
    if (newlyDiscovered.size > 0) {
      const autoChecks = summarizeRecordedMap(
        new Map(
          Array.from(newlyDiscovered).map((h) => [
            h,
            { hits: 1, bytes: 0, processes: new Set<string>() },
          ]),
        ),
      )
      setSelected((old) => {
        const copy = { ...old }
        for (const item of autoChecks) {
          if (copy[item.domain] === undefined) {
            copy[item.domain] = item.recommended
          }
        }
        return copy
      })
    }
    return changed
  }

  // Poll live gateway buffer every 1 second while recording
  useEffect(() => {
    if (!open || !recording) return
    let cancelled = false
    const tick = async () => {
      setElapsedSec(Math.max(0, Math.floor((Date.now() - startedAtMsRef.current) / 1000)))
      try {
        const fresh = await pollGatewayConnectionsSince(startedAtMsRef.current - 1500, null)
        if (!cancelled) {
          ingestConnections(fresh, false)
        }
      } catch {
        // Ignore transient poll error
      }
    }
    void tick()
    const timer = window.setInterval(() => {
      void tick()
    }, 1000)
    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [open, recording])

  const observedProcesses = useMemo(() => {
    void bucketVersion
    const set = new Set<string>()
    for (const c of initialConnections) {
      if (c.clientProcess) set.add(c.clientProcess)
    }
    for (const entry of bucketsRef.current.values()) {
      set.add(entry.process)
    }
    return Array.from(set).sort()
  }, [initialConnections, bucketVersion])

  const scopedRawMap = useMemo(() => {
    void bucketVersion
    const map = new Map<string, { hits: number; bytes: number; processes: Set<string> }>()
    const procWant = processFilter.toLowerCase()
    for (const entry of bucketsRef.current.values()) {
      if (scopeLineId !== 'all' && entry.lineId !== scopeLineId) continue
      if (procWant !== 'all' && entry.process.toLowerCase() !== procWant) continue
      const cur = map.get(entry.host)
      if (cur) {
        cur.hits += entry.hits
        cur.bytes += entry.bytes
        cur.processes.add(entry.process)
      } else {
        map.set(entry.host, {
          hits: entry.hits,
          bytes: entry.bytes,
          processes: new Set([entry.process]),
        })
      }
    }
    return map
  }, [bucketVersion, scopeLineId, processFilter])

  const recordedItems = useMemo(() => summarizeRecordedMap(scopedRawMap), [scopedRawMap])

  const existingPacSet = useMemo(
    () => new Set(config.pacRules.filter((r) => r.enabled).map((r) => r.domain.toLowerCase())),
    [config.pacRules],
  )

  const effectiveSelectedDomains = useMemo(() => {
    const out = new Set<string>()
    for (const item of recordedItems) {
      if (!selected[item.domain]) continue
      const target =
        widenParent[item.domain] && item.safeParent ? item.safeParent : item.domain
      out.add(target)
    }
    return Array.from(out)
  }, [recordedItems, selected, widenParent])

  const thirdPartyDomains = useMemo(
    () => recordedItems.filter((i) => i.category === 'thirdParty').map((i) => i.domain),
    [recordedItems],
  )

  if (!open) return null

  const catBadge = (cat: RecordedDomainCategory) => {
    if (cat === 'core') {
      return { label: bi('核心服务', 'Core Service'), cls: 'pill pill-ok' }
    }
    if (cat === 'static') {
      return { label: bi('静态 / CDN', 'Static / CDN'), cls: 'pill pill-info' }
    }
    return { label: bi('统计 / 遥测', '3rd-Party Telemetry'), cls: 'pill pill-warn' }
  }

  const effectiveTargetLineObj =
    activeLines.find((l) => l.id === targetLineId) ?? activeLines[0]
  const effectiveTargetLine = effectiveTargetLineObj?.id ?? ''

  const handleSeedFromRecent = () => {
    ingestConnections(initialConnections, true)
  }

  const handleSaveSelected = async () => {
    if (!effectiveTargetLine || effectiveSelectedDomains.length === 0) return
    setSaving(true)
    try {
      await onApplyPacRules(
        effectiveSelectedDomains,
        effectiveTargetLine,
        ruleNote.trim() || bi('规则录制器捕获', 'Captured by Rule Recorder'),
      )
      if (alsoAddWhitelist && onSyncLineWhitelist) {
        await onSyncLineWhitelist(effectiveTargetLine, effectiveSelectedDomains)
      }
      onClose()
    } catch {
      // Keep recorder open so user doesn't lose captured domains on transient save error
    } finally {
      setSaving(false)
    }
  }

  const handleCopySanitizedJson = () => {
    const cleanList = Array.from(
      new Set(
        effectiveSelectedDomains
          .map((d) => sanitizeShareableRecordedDomain(d))
          .filter((d): d is string => Boolean(d)),
      ),
    )
    const payload = JSON.stringify(
      {
        source: 'AnchorIP Studio Rule Recorder',
        capturedCount: cleanList.length,
        domains: cleanList,
      },
      null,
      2,
    )
    onCopyText(
      payload,
      bi(
        `已复制 ${cleanList.length} 条脱敏域名清单（已自动剥离个人租户随机子域）`,
        `Copied ${cleanList.length} sanitized domain rule(s)`,
      ),
    )
  }

  return (
    <div
      className="gh-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={bi('实时域名规则录制器', 'Live Domain Rule Recorder')}
      onClick={saving ? undefined : onClose}
    >
      <div
        className="gh-modal"
        style={{ width: 'min(700px, 95vw)', maxHeight: '88vh' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="gh-modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Disc
              size={15}
              color={recording ? 'var(--gh-danger-fg)' : 'var(--gh-fg-muted)'}
            />
            <strong style={{ fontSize: 14 }}>
              {bi('规则录制器 · 自动识别网站伴生域名与 CDN', 'Live Rule Recorder · Auto-Classify Domains')}
            </strong>
            <span className={`pill mono ${recording ? 'pill-error' : ''}`}>
              {recording ? bi(`● 录制中 ${elapsedSec}s`, `● REC ${elapsedSec}s`) : bi('已暂停', 'Paused')}
            </span>
          </div>
          <button
            type="button"
            className="star-close-btn"
            disabled={saving}
            onClick={onClose}
          >
            <X size={14} />
          </button>
        </div>

        <div className="gh-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
          <div className="gh-callout gh-callout-info" style={{ fontSize: 12 }}>
            {bi(
              '使用方法：保持此窗口开启，在「独立隔离窗口」或绑定了专线端口的软件中正常点击/登录一次目标网站，录制器会按每秒实时抓取经过网关的全部伴生域名，并自动分为「核心服务 / 静态 CDN / 第三方统计」三类。',
              'Keep this recorder open while browsing or logging into your target site inside an Isolated Browser or bound app. Every companion domain hitting the gateway is captured live and auto-classified.',
            )}
          </div>

          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              flexWrap: 'wrap',
            }}
          >
            <div className="row-actions" style={{ gap: 7, flexWrap: 'wrap' }}>
              <select
                className="select"
                style={{ width: 'auto', minHeight: 28, padding: '2px 8px', fontSize: 12 }}
                value={scopeLineId}
                onChange={(e) => setScopeLineId(e.target.value)}
              >
                <option value="all">{bi('监听范围：全部固定专线', 'Scope: All Active Lines')}</option>
                {activeLines.map((l) => (
                  <option key={l.id} value={l.id}>
                    {l.name} (:{masked ? '••••' : l.localPort})
                  </option>
                ))}
              </select>

              <select
                className="select"
                style={{ width: 'auto', minHeight: 28, padding: '2px 8px', fontSize: 12 }}
                value={processFilter}
                onChange={(e) => setProcessFilter(e.target.value)}
              >
                <option value="all">{bi('全部来源软件', 'All Processes')}</option>
                {observedProcesses.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>

            <div className="row-actions" style={{ gap: 6 }}>
              <button
                type="button"
                className={`btn btn-sm ${recording ? '' : 'btn-primary'}`}
                onClick={() => setRecording((r) => !r)}
              >
                {recording ? <Square size={11} /> : <Disc size={11} />}
                {recording ? bi('停止录制', 'Pause') : bi('继续录制', 'Resume')}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={handleSeedFromRecent}
                title={bi('把当前连接列表中已有的近期域名也一键载入分析', 'Import recent buffered connections')}
              >
                <Plus size={11} />
                {bi('载入近期已捕获连接', 'Import Recent')}
              </button>
              {recordedItems.length > 0 && (
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  onClick={() => {
                    bucketsRef.current = new Map()
                    seenConnBytesRef.current = new Map()
                    ingestedConnIdsRef.current = new Set()
                    setBucketVersion((v) => v + 1)
                    setSelected({})
                    setWidenParent({})
                  }}
                >
                  <Trash2 size={11} />
                  {bi('清空重录', 'Clear')}
                </button>
              )}
            </div>
          </div>

          {recordedItems.length === 0 ? (
            <div className="empty-state" style={{ padding: '26px 16px' }}>
              {bi(
                '正在等待流量进入 :18101+ 端口… 现在去隔离浏览器刷新一下网页，或点击右上角「载入近期已捕获连接」直接提炼现有流量！',
                'Waiting for traffic through :18101+ ports… Browse in your Isolated Browser now, or click "Import Recent" above.',
              )}
            </div>
          ) : (
            <>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                  flexWrap: 'wrap',
                  fontSize: 12,
                }}
              >
                <div className="row-actions" style={{ gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      const next: Record<string, boolean> = {}
                      for (const i of recordedItems) next[i.domain] = i.category === 'core'
                      setSelected(next)
                    }}
                  >
                    {bi('仅勾选核心服务（推荐）', 'Select Core Only')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      const next: Record<string, boolean> = {}
                      for (const i of recordedItems) next[i.domain] = i.category !== 'thirdParty'
                      setSelected(next)
                    }}
                  >
                    {bi('核心 + 静态 CDN', 'Core + CDN')}
                  </button>
                  {thirdPartyDomains.length > 0 && onAddBypassDomains && (
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      disabled={saving}
                      onClick={() => void onAddBypassDomains(thirdPartyDomains)}
                    >
                      {bi(
                        `将 ${thirdPartyDomains.length} 个统计遥测域名加入省流排除`,
                        `Bypass ${thirdPartyDomains.length} Telemetry Host(s)`,
                      )}
                    </button>
                  )}
                </div>
                <span className="mono muted">
                  {bi(
                    `已捕获 ${recordedItems.length} 个域名 · 将写入 ${effectiveSelectedDomains.length} 条规则`,
                    `${recordedItems.length} captured · ${effectiveSelectedDomains.length} selected`,
                  )}
                </span>
              </div>

              <div
                style={{
                  maxHeight: 270,
                  overflowY: 'auto',
                  border: '1px solid var(--gh-border-muted)',
                  borderRadius: 9,
                  background: 'var(--gh-subtle)',
                }}
              >
                <table className="table table-compact">
                  <thead>
                    <tr>
                      <th style={{ width: 36, paddingLeft: 12 }} />
                      <th>{bi('捕获到的域名', 'Captured Domain')}</th>
                      <th style={{ width: 112 }}>{bi('智能分类', 'Category')}</th>
                      <th style={{ width: 165 }}>{bi('主域名收敛（可选）', 'Safe Parent Rollup')}</th>
                      <th style={{ width: 110, textAlign: 'right', paddingRight: 12 }}>
                        {bi('命中 / 流量', 'Hits / Bytes')}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {recordedItems.map((item) => {
                      const badge = catBadge(item.category)
                      const isChecked = Boolean(selected[item.domain])
                      const alreadyInPac = existingPacSet.has(item.domain)
                      return (
                        <tr key={item.domain}>
                          <td style={{ paddingLeft: 12 }}>
                            <input
                              type="checkbox"
                              checked={isChecked}
                              onChange={(e) =>
                                setSelected((prev) => ({
                                  ...prev,
                                  [item.domain]: e.target.checked,
                                }))
                              }
                            />
                          </td>
                          <td
                            className="mono"
                            style={{ fontSize: 12, overflowWrap: 'anywhere', wordBreak: 'break-word' }}
                          >
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                              <strong>
                                {/^\d{1,3}(?:\.\d{1,3}){3}$/.test(item.domain) ||
                                item.domain.includes(':')
                                  ? maskIpDisplay(item.domain, masked)
                                  : item.domain}
                              </strong>
                              {alreadyInPac && (
                                <span className="gh-label" style={{ fontSize: 10.5 }}>
                                  {bi('已在 PAC', 'In PAC')}
                                </span>
                              )}
                            </div>
                            {item.processes.length > 0 && (
                              <div className="muted" style={{ fontSize: 10.5 }}>
                                {item.processes.join(', ')}
                              </div>
                            )}
                          </td>
                          <td>
                            <span className={badge.cls}>{badge.label}</span>
                          </td>
                          <td style={{ fontSize: 11.5 }}>
                            {item.safeParent ? (
                              <label
                                className="mono"
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: 5,
                                  cursor: 'pointer',
                                }}
                                title={bi(
                                  `已通过公共后缀安全校验，可收敛为主域名 *.${item.safeParent}`,
                                  `PSL-safe: roll up to *.${item.safeParent}`,
                                )}
                              >
                                <input
                                  type="checkbox"
                                  checked={Boolean(widenParent[item.domain])}
                                  onChange={(e) =>
                                    setWidenParent((prev) => ({
                                      ...prev,
                                      [item.domain]: e.target.checked,
                                    }))
                                  }
                                />
                                <span>*.{item.safeParent}</span>
                              </label>
                            ) : (
                              <span className="muted">—</span>
                            )}
                          </td>
                          <td
                            className="mono muted"
                            style={{ textAlign: 'right', paddingRight: 12, fontSize: 11 }}
                          >
                            {item.hits}x · {formatBytesShort(item.bytes)}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>

              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'minmax(180px, 1fr) minmax(160px, 1fr)',
                  gap: 10,
                }}
              >
                <div className="field">
                  <label>{bi('绑定到目标固定专线', 'Bind to Fixed Line')}</label>
                  <select
                    className="select"
                    value={effectiveTargetLine}
                    onChange={(e) => setTargetLineId(e.target.value)}
                  >
                    {activeLines.map((l) => (
                      <option key={l.id} value={l.id}>
                        {l.name} (:{masked ? '••••' : l.localPort})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label>{bi('规则备注（可选）', 'Rule Note (optional)')}</label>
                  <input
                    className="input"
                    value={ruleNote}
                    onChange={(e) => setRuleNote(e.target.value)}
                    placeholder={bi('例如：X 广告后台全套', 'e.g. X Ads Suite')}
                  />
                </div>
              </div>

              {onSyncLineWhitelist && (
                <label
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 8,
                    fontSize: 12,
                    cursor: 'pointer',
                  }}
                >
                  <input
                    type="checkbox"
                    checked={alsoAddWhitelist}
                    onChange={(e) => setAlsoAddWhitelist(e.target.checked)}
                  />
                  <span>
                    {effectiveTargetLineObj?.domainGuard?.mode === 'blacklist'
                      ? bi(
                          '同时确保以上勾选域名未被该专线的「网关域名黑名单」拦截',
                          'Also ensure selected domains are allowed through this line’s Blacklist Guard',
                        )
                      : effectiveTargetLineObj?.domainGuard?.mode === 'strictWhitelist'
                        ? bi(
                            '同时把以上勾选域名追加进该专线的「严格白名单防火墙」放行列表',
                            'Also append selected domains to this line’s active Strict Whitelist',
                          )
                        : bi(
                            '同时为该专线开启「严格白名单防火墙」并放行已绑 PAC 与本次勾选域名',
                            'Also enable Strict Whitelist on this line (allowing bound PAC + selected domains)',
                          )}
                  </span>
                </label>
              )}
            </>
          )}
        </div>

        <div className="gh-modal-footer" style={{ justifyContent: 'space-between' }}>
          <button
            type="button"
            className="btn btn-sm"
            disabled={effectiveSelectedDomains.length === 0}
            onClick={handleCopySanitizedJson}
          >
            <Copy size={12} />
            {bi('复制脱敏规则 JSON', 'Copy Sanitized JSON')}
          </button>

          <div className="row-actions" style={{ gap: 8 }}>
            <button type="button" className="btn btn-sm" disabled={saving} onClick={onClose}>
              {bi('关闭', 'Close')}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={saving || !effectiveTargetLine || effectiveSelectedDomains.length === 0}
              onClick={() => void handleSaveSelected()}
            >
              {saving ? <ShieldCheck size={12} /> : <CheckCircle2 size={12} />}
              {saving
                ? bi('写入中…', 'Saving…')
                : bi(
                    `一键写入 ${effectiveSelectedDomains.length} 条分流规则`,
                    `Save ${effectiveSelectedDomains.length} Rule(s)`,
                  )}
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
