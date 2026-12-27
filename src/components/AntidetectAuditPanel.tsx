import { AlertTriangle, CheckCircle2, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { useCallback, useMemo, useState } from 'react'
import { auditAntidetectBrowserProfiles, updateAntidetectBrowserProxies } from '../api'
import { maskFreeTextIpsAndPorts } from '../data/geo-places'
import type {
  AntidetectAuditReport,
  AntidetectProfileBinding,
  AntidetectUpdateResult,
  FixedLineConfig,
} from '../types'

export function AntidetectAuditPanel({
  lines,
  apiKey,
  masked = false,
  bi,
}: {
  lines: FixedLineConfig[]
  apiKey: string
  masked?: boolean
  bi: (zh: string, en: string) => string
}) {
  const activeLines = useMemo(
    () => lines.filter((l) => l.enabled && !l.standby && l.localPort > 0),
    [lines],
  )
  const [vendor, setVendor] = useState<'adspower' | 'bitbrowser' | 'morelogin'>('adspower')
  const [busy, setBusy] = useState<'audit' | 'update' | null>(null)
  const [report, setReport] = useState<AntidetectAuditReport | null>(null)
  const [selectedMap, setSelectedMap] = useState<Record<string, string>>({})
  const [checkedIds, setCheckedIds] = useState<Set<string>>(new Set())
  const [confirming, setConfirming] = useState(false)
  const [updateResult, setUpdateResult] = useState<AntidetectUpdateResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  const handleVendorChange = (nextVendor: 'adspower' | 'bitbrowser' | 'morelogin') => {
    setVendor(nextVendor)
    setReport(null)
    setCheckedIds(new Set())
    setSelectedMap({})
    setUpdateResult(null)
    setConfirming(false)
    setError(null)
  }

  const applyAuditReport = useCallback(
    (res: AntidetectAuditReport) => {
      setReport(res)
      const defaultLineId = activeLines[0]?.id ?? ''
      const activeIds = new Set(activeLines.map((l) => l.id))
      const nextMap: Record<string, string> = {}
      const nextChecked = new Set<string>()
      for (const p of res.profiles) {
        const boundValid =
          p.boundAnchorLineId && activeIds.has(p.boundAnchorLineId) ? p.boundAnchorLineId : ''
        nextMap[p.profileId] = boundValid || defaultLineId
        if (p.riskFlags.includes('direct_unprotected') && defaultLineId) {
          nextChecked.add(p.profileId)
        }
      }
      setSelectedMap(nextMap)
      setCheckedIds(nextChecked)
    },
    [activeLines],
  )

  const handleAudit = async () => {
    setBusy('audit')
    setError(null)
    setUpdateResult(null)
    setConfirming(false)
    try {
      const res = await auditAntidetectBrowserProfiles({
        vendor,
        apiKey: apiKey.trim() || null,
      })
      applyAuditReport(res)
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e))
    } finally {
      setBusy(null)
    }
  }

  const toggleCheck = (pid: string) => {
    setCheckedIds((prev) => {
      const next = new Set(prev)
      if (next.has(pid)) next.delete(pid)
      else next.add(pid)
      return next
    })
  }

  const validBindings: AntidetectProfileBinding[] = useMemo(() => {
    if (!report) return []
    const activeIds = new Set(activeLines.map((l) => l.id))
    const bindings: AntidetectProfileBinding[] = []
    for (const p of report.profiles) {
      if (!checkedIds.has(p.profileId)) continue
      const targetLineId = selectedMap[p.profileId]
      if (!targetLineId || !activeIds.has(targetLineId)) continue
      bindings.push({
        profileId: p.profileId,
        profileName: p.profileName,
        lineId: targetLineId,
        prevProxyType: p.proxyType || null,
        prevProxyHost: p.proxyHost || null,
        prevProxyPort: p.proxyPort ?? null,
        prevRawProxyLabel: p.rawProxyLabel || null,
      })
    }
    return bindings
  }, [report, activeLines, checkedIds, selectedMap])

  const handleApplyUpdate = async () => {
    if (validBindings.length === 0) return
    setBusy('update')
    setError(null)
    try {
      const res = await updateAntidetectBrowserProxies({
        vendor,
        apiKey: apiKey.trim() || null,
        bindings: validBindings,
      })
      setUpdateResult(res)
      setConfirming(false)
      if (res.updatedCount > 0) {
        try {
          const refreshed = await auditAntidetectBrowserProfiles({
            vendor,
            apiKey: apiKey.trim() || null,
          })
          applyAuditReport(refreshed)
        } catch {
          // Keep updateResult visible even if follow-up refresh fails
        }
      }
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e))
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="gh-box">
      <div className="gh-box-header">
        <strong style={{ fontSize: 12.5 }}>
          {bi('1B. 已有指纹环境反向巡检 & 无损原地改绑（不删环境、不丢 Cookie、自动留备份）', '1B. Existing Profile Audit & In-Place Proxy Binding')}
        </strong>
      </div>
      <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
        <div className="row-actions" style={{ gap: 8, flexWrap: 'wrap' }}>
          <select
            className="select"
            style={{ width: 170 }}
            value={vendor}
            onChange={(e) =>
              handleVendorChange(e.target.value as 'adspower' | 'bitbrowser' | 'morelogin')
            }
          >
            <option value="adspower">AdsPower (:50325)</option>
            <option value="bitbrowser">{bi('比特浏览器 (:54345)', 'BitBrowser (:54345)')}</option>
            <option value="morelogin">MoreLogin (:40000)</option>
          </select>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy !== null}
            onClick={() => void handleAudit()}
          >
            <RefreshCw size={12} />
            {busy === 'audit' ? bi('只读巡检中…', 'Auditing…') : bi('只读拉取并巡检已有环境', 'Read-Only Audit Profiles')}
          </button>
          {report && report.profiles.length > 0 && vendor !== 'morelogin' && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy !== null || validBindings.length === 0 || activeLines.length === 0}
              onClick={() => setConfirming(true)}
            >
              <ShieldCheck size={12} />
              {busy === 'update'
                ? bi('正在安全改绑…', 'Updating…')
                : bi(
                    `无损更新已勾选环境代理 (${validBindings.length})`,
                    `Update Selected Proxies (${validBindings.length})`,
                  )}
            </button>
          )}
        </div>

        {activeLines.length === 0 && (
          <div className="gh-callout gh-callout-warn" style={{ fontSize: 11.5 }}>
            {bi(
              '当前暂无已启用的在网固定端口专线（热备池 IP 不占用本地监听端口）。您仍可先做只读巡检，添加或启用至少 1 条正式专线后即可原地改绑。',
              'No active port-bound Fixed IP lines available (Standby IPs do not bind local ports). Enable or add an active line first to rebind profiles.',
            )}
          </div>
        )}

        {confirming && validBindings.length > 0 && vendor !== 'morelogin' && (
          <div
            className="gh-callout gh-callout-warn"
            style={{ fontSize: 12, display: 'flex', flexDirection: 'column', gap: 8 }}
          >
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: 7 }}>
              <AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
              <div>
                <strong>
                  {bi(
                    `确认改绑已选的 ${validBindings.length} 个指纹浏览器环境？`,
                    `Confirm proxy update for ${validBindings.length} selected profile(s)?`,
                  )}
                </strong>
                <div style={{ marginTop: 2 }}>
                  {bi(
                    '改绑前系统会自动将原代理设置保存为本地备份快照（不删环境、不丢 Cookie）；执行前请先关闭已打开的指纹浏览器窗口，以便新端口立即生效。',
                    'An automatic backup snapshot of existing proxy configs will be saved before updating (profiles & Cookies remain intact). Please close any open antidetect browser windows first.',
                  )}
                </div>
              </div>
            </div>
            <div className="row-actions" style={{ justifyContent: 'flex-end', gap: 8 }}>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy !== null}
                onClick={() => setConfirming(false)}
              >
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busy !== null || validBindings.length === 0}
                onClick={() => void handleApplyUpdate()}
              >
                <ShieldCheck size={12} />
                {busy === 'update'
                  ? bi('备份并改绑中…', 'Backing up & updating…')
                  : bi(`已关闭窗口 · 立即执行改绑 (${validBindings.length})`, `Confirm & Update (${validBindings.length})`)}
              </button>
            </div>
          </div>
        )}

        {error && (
          <div className="gh-callout gh-callout-danger" style={{ fontSize: 12 }}>
            <AlertTriangle size={13} /> {maskFreeTextIpsAndPorts(error, masked)}
          </div>
        )}

        {report && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div className="row-actions" style={{ gap: 6, flexWrap: 'wrap' }}>
              <span className="pill">{bi(`总环境 ${report.totalProfiles}`, `Total ${report.totalProfiles}`)}</span>
              <span className="pill pill-ok">
                <CheckCircle2 size={11} />
                {bi(`已受 AnchorIP 保护 ${report.protectedCount}`, `Protected ${report.protectedCount}`)}
              </span>
              {report.unprotectedCount > 0 && (
                <span className="pill pill-warn">
                  <ShieldAlert size={11} />
                  {bi(`未受保护 ${report.unprotectedCount}`, `Unprotected ${report.unprotectedCount}`)}
                </span>
              )}
              {report.collisionCount > 0 && (
                <span className="pill pill-error">
                  {bi(`同 IP / 同 /24 碰撞 ${report.collisionCount}`, `Collisions ${report.collisionCount}`)}
                </span>
              )}
            </div>

            {report.warnings.map((w, i) => (
              <div key={i} className="gh-callout gh-callout-warn" style={{ fontSize: 11.5 }}>
                {maskFreeTextIpsAndPorts(w, masked)}
              </div>
            ))}

            {report.profiles.length === 0 ? (
              <div className="empty-state" style={{ padding: '14px 12px', fontSize: 12 }}>
                {bi(
                  '未读取到任何已有指纹环境配置（请确认已在指纹浏览器中创建环境）。',
                  'No existing browser profiles found in this antidetect browser.',
                )}
              </div>
            ) : (
              <div style={{ maxHeight: 220, overflowY: 'auto', border: '1px solid var(--gh-border)', borderRadius: 6 }}>
                <table className="gh-table" style={{ width: '100%', fontSize: 11.5 }}>
                  <thead>
                    <tr>
                      <th style={{ width: 28 }}></th>
                      <th>{bi('环境名称', 'Profile')}</th>
                      <th>{bi('当前代理', 'Current Proxy')}</th>
                      <th>{bi('巡检风险', 'Risk Flags')}</th>
                      <th>{bi('改绑目标专线', 'Target Line')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.profiles.map((p) => (
                      <tr key={p.profileId}>
                        <td>
                          <input
                            type="checkbox"
                            checked={checkedIds.has(p.profileId)}
                            onChange={() => toggleCheck(p.profileId)}
                          />
                        </td>
                        <td style={{ fontWeight: 600 }}>{p.profileName}</td>
                        <td className="mono">{maskFreeTextIpsAndPorts(p.rawProxyLabel, masked)}</td>
                        <td>
                          <div className="row-actions" style={{ gap: 4, flexWrap: 'wrap' }}>
                            {p.boundAnchorLineName && (
                              <span className="pill pill-ok">{p.boundAnchorLineName}</span>
                            )}
                            {p.riskFlags.includes('direct_unprotected') && (
                              <span className="pill pill-warn">{bi('裸连未锁', 'Unprotected')}</span>
                            )}
                            {p.riskFlags.includes('duplicate_exit_ip') && (
                              <span className="pill pill-error">{bi('重复出口 IP', 'Dup IP')}</span>
                            )}
                            {p.riskFlags.includes('shared_subnet_24') && (
                              <span className="pill pill-warn">{bi('同 /24 段', 'Same /24')}</span>
                            )}
                            {p.riskFlags.includes('line_paused') && (
                              <span className="pill pill-error">{bi('专线已暂停', 'Paused')}</span>
                            )}
                          </div>
                        </td>
                        <td>
                          <select
                            className="select"
                            style={{ fontSize: 11, height: 26 }}
                            value={selectedMap[p.profileId] ?? ''}
                            onChange={(e) =>
                              setSelectedMap((prev) => ({ ...prev, [p.profileId]: e.target.value }))
                            }
                          >
                            <option value="">{bi('选择专线…', 'Select line…')}</option>
                            {activeLines.map((l) => (
                              <option key={l.id} value={l.id}>
                                :{masked ? '••••' : l.localPort} · {l.name}
                              </option>
                            ))}
                          </select>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {updateResult && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="gh-callout gh-callout-info" style={{ fontSize: 12 }}>
              {bi(
                `更新完成：成功 ${updateResult.updatedCount} 个，失败 ${updateResult.failedCount} 个`,
                `Updated ${updateResult.updatedCount}, failed ${updateResult.failedCount}`,
              )}
              {updateResult.backupPath && (
                <div className="muted mono" style={{ fontSize: 11, marginTop: 4 }}>
                  {bi('改绑前快照已自动备份至：', 'Pre-update snapshot saved: ')}
                  {updateResult.backupPath}
                </div>
              )}
            </div>
            {updateResult.details.length > 0 && (
              <pre className="gh-code-block mono" style={{ maxHeight: 110 }}>
                {maskFreeTextIpsAndPorts(updateResult.details.join('\n'), masked)}
              </pre>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
