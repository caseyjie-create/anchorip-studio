import { AlertTriangle, CheckCircle2, Download, Globe, Radar, RefreshCw, Sparkles, Zap } from 'lucide-react'
import { useState } from 'react'
import type { ExtensionStatusSummary, RunningAppRadarItem } from '../types'
import type { ExtensionStoreBrowser } from './ExtensionStoreInstallBar'

const AI_LAUNCHABLE_FALLBACK = new Set([
  'antigravity',
  'cursor',
  'claude-desktop',
  'codex',
  'windsurf',
  'vscode',
  'trae',
  'kiro',
  'zed',
  'cherry-studio',
  'chatbox',
  'lm-studio',
  'tradingview',
])

export function RunningAppRadarCard({
  items,
  masked = false,
  busy,
  bi,
  onRefresh,
  onStartBrowserPairing,
  onInstallFromStore,
  extensionStatus,
  hasActiveFixedLine = false,
  onLaunchAiClient,
  onGoAiApps,
  compact = false,
}: {
  items?: RunningAppRadarItem[] | null
  masked?: boolean
  busy?: string | null
  bi: (zh: string, en: string) => string
  onRefresh?: () => void
  onStartBrowserPairing?: () => void
  onInstallFromStore?: (kind: ExtensionStoreBrowser, viaFixedLine?: boolean) => void
  extensionStatus?: ExtensionStatusSummary | null
  hasActiveFixedLine?: boolean
  onLaunchAiClient?: (appId: string) => void
  onGoAiApps?: () => void
  compact?: boolean
}) {
  const [showAll, setShowAll] = useState(false)
  const list = items ?? []
  const visibleList = compact && !showAll && list.length > 6 ? list.slice(0, 6) : list
  const hiddenCount = Math.max(0, list.length - visibleList.length)
  const bypassingCount = list.filter((i) => i.status === 'bypassing').length
  const routedCount = list.filter(
    (i) => i.status === 'routed' || i.status === 'partial_routed',
  ).length

  return (
    <section className="gh-box" style={{ minWidth: 0 }}>
      <div className="gh-box-header" style={{ flexWrap: 'wrap', gap: 8 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
          <h3 className="gh-box-title">
            <Radar size={14} color={bypassingCount > 0 ? 'var(--gh-warn-fg)' : 'var(--gh-success-fg)'} />
            {bi('本机运行中软件真走流体检雷达', 'Live App Traffic Radar')}
          </h3>
          {bypassingCount > 0 ? (
            <span className="pill pill-warn">
              {bi(`${bypassingCount} 款软件正在绕过专线`, `${bypassingCount} bypassing`)}
            </span>
          ) : routedCount > 0 ? (
            <span className="pill pill-ok">
              {bi(`${routedCount} 款受控走流中`, `${routedCount} routed`)}
            </span>
          ) : (
            <span className="pill">{bi('实时只读检测', 'Read-only socket scan')}</span>
          )}
        </div>
        {onRefresh && (
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy !== null}
            onClick={onRefresh}
          >
            <RefreshCw size={12} />
            {busy === 'refreshRadar' ? bi('扫描中…', 'Scanning…') : bi('重新扫描', 'Rescan')}
          </button>
        )}
      </div>

      <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: compact ? 6 : 8 }}>
        {list.length === 0 ? (
          <div className="muted" style={{ fontSize: 12, padding: '6px 2px' }}>
            {bi(
              '当前未检测到正在运行的受关注浏览器或 AI 客户端（支持 Antigravity、Cursor、Claude Desktop、Windsurf、VS Code、Chrome、Edge、Firefox、Telegram）。打开软件后点击「重新扫描」即可确认是否真走了固定专线。',
              'No tracked browsers or AI clients are currently running. Open an app and click Rescan to verify whether its sockets route through AnchorIP.',
            )}
          </div>
        ) : (
          <>
          {visibleList.map((item) => {
            const isBypass = item.status === 'bypassing'
            const isRouted = item.status === 'routed'
            const isSplit = item.status === 'partial_routed'
            const portsLabel = item.anchorPorts.length
              ? item.anchorPorts.map((p) => `:${masked ? '••••' : p}`).join(', ')
              : ''
            const canLaunchAi =
              Boolean(item.canLaunchFixedIp || AI_LAUNCHABLE_FALLBACK.has(item.appId)) &&
              Boolean(onLaunchAiClient)
            const isBrowser = item.category === 'browser'
            const domesticCount = item.domesticDirectCount ?? 0

            return (
              <div
                key={item.appId}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                  flexWrap: 'wrap',
                  padding: compact ? '7px 10px' : '9px 11px',
                  borderRadius: 9,
                  background: isBypass ? 'var(--gh-warn-bg)' : 'var(--gh-subtle)',
                  border: isBypass
                    ? '1px solid var(--gh-warn-border)'
                    : '1px solid var(--gh-border-muted)',
                  minWidth: 0,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0, flex: '1 1 200px' }}>
                  {isBypass ? (
                    <AlertTriangle size={15} color="var(--gh-warn-fg)" style={{ flexShrink: 0 }} />
                  ) : isRouted || isSplit ? (
                    <CheckCircle2 size={15} color="var(--gh-success-fg)" style={{ flexShrink: 0 }} />
                  ) : isBrowser ? (
                    <Globe size={15} color="var(--gh-fg-muted)" style={{ flexShrink: 0 }} />
                  ) : (
                    <Sparkles size={15} color="var(--gh-fg-muted)" style={{ flexShrink: 0 }} />
                  )}
                  <div style={{ minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <strong style={{ fontSize: 12.5 }}>{item.displayName}</strong>
                      {item.isCustom && (
                        <span className="pill pill-info" style={{ fontSize: 10, padding: '1px 6px' }}>
                          {bi('自定义', 'Custom')}
                        </span>
                      )}
                      <span className="muted mono" style={{ fontSize: 10.5 }}>
                        {item.processCount} {bi('进程', 'proc')}
                      </span>
                    </div>
                    <div className="muted" style={{ fontSize: 11.5 }}>
                      {isRouted
                        ? bi(
                            `已走固定专线 ${portsLabel}（${item.viaAnchorCount} 条受控连接${domesticCount > 0 ? ` · 国内直连 ${domesticCount}` : ''} · 0 旁路）`,
                            `On fixed IP ${portsLabel} (${item.viaAnchorCount} controlled${domesticCount > 0 ? ` · ${domesticCount} CN direct` : ''} · 0 bypass)`,
                          )
                        : isSplit
                          ? bi(
                              `按规则分流中：${item.viaAnchorCount} 条走专线 ${portsLabel}，${item.bypassCount} 条直连/其他${domesticCount > 0 ? `，国内直连 ${domesticCount}` : ''}`,
                              `Split-routed: ${item.viaAnchorCount} via ${portsLabel}, ${item.bypassCount} direct/other${domesticCount > 0 ? `, ${domesticCount} CN direct` : ''}`,
                            )
                          : isBypass
                            ? isBrowser
                              ? bi(
                                  `发现 ${item.bypassCount} 条连接未走专线 — 可能尚未配对浏览器扩展`,
                                  `${item.bypassCount} connection(s) bypassing AnchorIP — pair browser extension`,
                                )
                              : bi(
                                  `发现 ${item.bypassCount} 条外联未走专线（从桌面图标直接打开默认不走 AnchorIP）`,
                                  `${item.bypassCount} socket(s) bypassing AnchorIP (direct launch ignores proxy env)`,
                                )
                            : domesticCount > 0
                              ? bi(
                                  `仅国内直连 ${domesticCount} 条（0 旁路泄漏）`,
                                  `${domesticCount} domestic direct socket(s) (0 bypass)`,
                                )
                              : bi('已启动，暂无活跃外联连接', 'Running, idle (no active external sockets)')}
                    </div>
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', flexShrink: 0 }}>
                  {domesticCount > 0 && (
                    <span className="pill" style={{ fontSize: 10.5 }}>
                      {bi(`🏠 国内直连 ${domesticCount}`, `🏠 CN ${domesticCount}`)}
                    </span>
                  )}
                  <span
                    className={`pill ${
                      isRouted ? 'pill-ok' : isSplit ? 'pill-info' : isBypass ? 'pill-warn' : ''
                    }`}
                  >
                    {isRouted
                      ? bi('已走固定专线', 'On Fixed IP')
                      : isSplit
                        ? bi('部分按规则分流', 'Split-Routed')
                        : isBypass
                          ? bi('未走专线 · 绕过中', 'Bypassing')
                          : bi('待命', 'Idle')}
                  </span>

                  {isBypass && isBrowser && (onStartBrowserPairing || onInstallFromStore) && (
                    <>
                      {!extensionStatus?.everConnected && onInstallFromStore && (() => {
                        const storeKind: ExtensionStoreBrowser = item.appId.includes('edge')
                          ? 'edge'
                          : item.appId.includes('firefox')
                            ? 'firefox'
                            : 'chrome'
                        const viaFixed = storeKind === 'chrome' && hasActiveFixedLine
                        return (
                          <button
                            type="button"
                            className="btn btn-emerald btn-sm"
                            disabled={busy !== null}
                            onClick={() => onInstallFromStore(storeKind, viaFixed)}
                          >
                            <Download size={12} />
                            {viaFixed
                              ? bi('借用专线装扩展', 'Install via Fixed IP')
                              : bi('直连商店安装扩展', 'Install Extension')}
                          </button>
                        )
                      })()}
                      {onStartBrowserPairing && (
                        <button
                          type="button"
                          className={`btn btn-sm ${!extensionStatus?.everConnected && onInstallFromStore ? '' : 'btn-emerald'}`}
                          disabled={busy !== null}
                          onClick={onStartBrowserPairing}
                        >
                          <Zap size={12} />
                          {bi('一键免码配对浏览器', 'Pair Extension')}
                        </button>
                      )}
                    </>
                  )}

                  {isBypass && !isBrowser && canLaunchAi && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busy !== null}
                      onClick={() => onLaunchAiClient?.(item.appId)}
                    >
                      <Zap size={12} />
                      {bi('退出后用固定 IP 启动', 'Quit & Launch Fixed IP')}
                    </button>
                  )}

                  {isBypass && !isBrowser && !canLaunchAi && onGoAiApps && (
                    <button type="button" className="btn btn-sm" onClick={onGoAiApps}>
                      {bi('前往接管', 'Configure')}
                    </button>
                  )}
                </div>
              </div>
            )
          })}
          {compact && list.length > 6 && (
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              style={{ alignSelf: 'center', marginTop: 2 }}
              onClick={() => setShowAll((v) => !v)}
            >
              {showAll
                ? bi('收起列表', 'Show less')
                : bi(`查看全部 ${list.length} 个运行中软件（+${hiddenCount}）`, `Show all ${list.length} running apps (+${hiddenCount})`)}
            </button>
          )}
          </>
        )}
      </div>
    </section>
  )
}
