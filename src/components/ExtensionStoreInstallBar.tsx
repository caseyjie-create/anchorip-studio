import { Download, ExternalLink, ShieldCheck, Zap } from 'lucide-react'
import type { DashboardState } from '../types'

export type ExtensionStoreBrowser = 'edge' | 'firefox' | 'chrome'

export function hasOnlineFixedLine(state: DashboardState): boolean {
  return state.config.lines.some(
    (l) =>
      l.enabled &&
      !l.standby &&
      l.localPort > 0 &&
      state.snapshots.some(
        (s) => s.lineId === l.id && s.listening && s.gateState === 'active',
      ),
  )
}

export function pickPreferredStoreBrowser(state: DashboardState): ExtensionStoreBrowser {
  const kinds = new Set((state.browsers ?? []).map((b) => b.kind))
  if (kinds.has('edge')) return 'edge'
  if (kinds.has('firefox')) return 'firefox'
  if (kinds.has('chrome') || kinds.has('brave')) return 'chrome'
  return 'edge'
}

export function ExtensionStoreInstallBar({
  state,
  bi,
  busy,
  onInstallFromStore,
  onStartBrowserPairing,
  compact = false,
}: {
  state: DashboardState
  bi: (zh: string, en: string) => string
  busy: string | null
  onInstallFromStore: (kind: ExtensionStoreBrowser, viaFixedLine?: boolean) => void
  onStartBrowserPairing?: () => void
  compact?: boolean
}) {
  const everConnected = Boolean(state.extensionStatus?.everConnected)
  const online = Boolean(state.extensionStatus?.online)
  const installedKinds = new Set((state.browsers ?? []).map((b) => b.kind))
  const hasEdge = installedKinds.has('edge')
  const hasFirefox = installedKinds.has('firefox')
  const hasChromeOrBrave = installedKinds.has('chrome') || installedKinds.has('brave')
  const activeLineOnline = hasOnlineFixedLine(state)

  if (online) return null

  if (everConnected) {
    return (
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 6,
          flexWrap: 'wrap',
        }}
      >
        {onStartBrowserPairing && (
          <button
            type="button"
            className="btn btn-emerald btn-sm"
            disabled={busy !== null}
            onClick={onStartBrowserPairing}
          >
            <Zap size={12} />
            {bi('⚡ 一键免码连接浏览器', '⚡ 1-Click Reconnect Browser')}
          </button>
        )}
        <button
          type="button"
          className="btn btn-sm btn-ghost"
          disabled={busy !== null}
          onClick={() => onInstallFromStore('edge', false)}
        >
          <ExternalLink size={11} />
          {bi('Edge 商店', 'Edge Store')}
        </button>
        <button
          type="button"
          className="btn btn-sm btn-ghost"
          disabled={busy !== null}
          onClick={() => onInstallFromStore('firefox', false)}
        >
          <ExternalLink size={11} />
          {bi('Firefox 商店', 'Firefox AMO')}
        </button>
        <button
          type="button"
          className="btn btn-sm btn-ghost"
          disabled={busy !== null}
          onClick={() => onInstallFromStore('chrome', activeLineOnline)}
          title={
            activeLineOnline
              ? bi('借用在线固定专线打开 Chrome 官方商店', 'Open Chrome Web Store via active fixed IP')
              : bi('直连打开 Chrome 官方商店', 'Open Chrome Web Store directly')
          }
        >
          <ExternalLink size={11} />
          {bi('Chrome 商店', 'Chrome Store')}
        </button>
      </div>
    )
  }

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: compact ? 6 : 8,
        minWidth: 0,
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 6,
          flexWrap: 'wrap',
        }}
      >
        <button
          type="button"
          className={`btn btn-sm ${hasEdge || (!hasFirefox && !hasChromeOrBrave) ? 'btn-emerald' : ''}`}
          disabled={busy !== null}
          onClick={() => onInstallFromStore('edge', false)}
        >
          <Download size={12} />
          {bi('Edge 官方商店直连安装（国内秒开）', 'Install from Edge Add-ons')}
        </button>

        <button
          type="button"
          className={`btn btn-sm ${!hasEdge && hasFirefox ? 'btn-emerald' : ''}`}
          disabled={busy !== null}
          onClick={() => onInstallFromStore('firefox', false)}
        >
          <Download size={12} />
          {bi('Firefox 官方商店直连安装（国内秒开）', 'Install from Firefox AMO')}
        </button>

        {activeLineOnline ? (
          <>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy !== null}
              onClick={() => onInstallFromStore('chrome', true)}
              title={bi(
                '通过本机已启用的固定专线临时打开 Chrome 官方商店（零系统代理劫持）',
                'Open Chrome Web Store through your active fixed-IP port (no system proxy hijack)',
              )}
            >
              <ShieldCheck size={12} />
              {bi('借用固定专线装 Chrome 插件', 'Open Chrome Store via Fixed IP')}
            </button>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              disabled={busy !== null}
              onClick={() => onInstallFromStore('chrome', false)}
            >
              <ExternalLink size={11} />
              {bi('Chrome 商店直连', 'Chrome Direct')}
            </button>
          </>
        ) : (
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy !== null}
            onClick={() => onInstallFromStore('chrome', false)}
          >
            <ExternalLink size={11} />
            {bi('Chrome 官方商店安装', 'Chrome Web Store')}
          </button>
        )}

        {onStartBrowserPairing && (
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy !== null}
            onClick={onStartBrowserPairing}
          >
            <Zap size={12} />
            {bi('已安装？一键免码配对', 'Already installed? 1-Click Pair')}
          </button>
        )}
      </div>

      {!compact && (
        <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.45 }}>
          {bi(
            '未安装扩展前，仅勾选网站规则不会在日常浏览器生效；Edge / Firefox 官方商店国内可直接秒开安装，Chrome 用户可点「借用固定专线」安全直达商店。',
            'Rules in daily browsers require the official extension. Edge Add-ons and Firefox AMO work directly everywhere; Chrome users can open Chrome Web Store via an active fixed IP.',
          )}
        </div>
      )}
    </div>
  )
}
