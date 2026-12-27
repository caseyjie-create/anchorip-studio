import { Keyboard, QrCode, RefreshCw, ShieldAlert, Smartphone, Trash2 } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import {
  generateRemotePanelPair,
  revokeRemotePanelSessions,
  savePanicHotkey,
  saveRemotePanelSettings,
} from '../api'
import { maskFreeTextIpsAndPorts } from '../data/geo-places'
import type { DashboardState, RemotePanelPairInfo } from '../types'
import { encodeQrMatrix } from '../utils/qrcode'

export function RemotePanelCard({
  state,
  masked = false,
  bi,
  onConfigSynced,
  onNotify,
}: {
  state: DashboardState
  masked?: boolean
  bi: (zh: string, en: string) => string
  onConfigSynced?: () => void
  onNotify?: (kind: 'ok' | 'error', text: string) => void
}) {
  const { config } = state
  const [panelEnabled, setPanelEnabled] = useState(Boolean(config.remotePanel?.enabled))
  const [panelPort, setPanelPort] = useState(String(config.remotePanel?.listenPort || 18198))
  const [pairInfo, setPairInfo] = useState<RemotePanelPairInfo | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [hotkey, setHotkey] = useState(config.panicHotkey ?? '')

  useEffect(() => {
    const nextEnabled = Boolean(config.remotePanel?.enabled)
    setPanelEnabled(nextEnabled)
    setPanelPort(String(config.remotePanel?.listenPort || 18198))
    if (!nextEnabled) setPairInfo(null)
  }, [config.remotePanel?.enabled, config.remotePanel?.listenPort])

  useEffect(() => {
    setHotkey(config.panicHotkey ?? '')
  }, [config.panicHotkey])

  const qrMatrix = useMemo(
    () => (pairInfo?.pairUrl ? encodeQrMatrix(pairInfo.pairUrl) : null),
    [pairInfo?.pairUrl],
  )

  const handleTogglePanel = async (next: boolean) => {
    const parsedPort = Number(panelPort)
    if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
      onNotify?.('error', bi('遥控台端口须为 1024–65535 之间的整数', 'Remote panel port must be an integer between 1024 and 65535'))
      return
    }
    setBusy('panel')
    try {
      const info = await saveRemotePanelSettings(next, parsedPort)
      setPanelEnabled(info.enabled)
      if (!info.enabled) setPairInfo(null)
      onConfigSynced?.()
      const dispListen = masked ? '••••' : String(info.listenPort)
      const dispApi = masked ? '••••' : String(config.localApiPort)
      onNotify?.(
        'ok',
        info.enabled
          ? bi(
              `手机局域网遥控台已启动（独立端口 :${dispListen}，特权 API :${dispApi} 仍严守 127.0.0.1）`,
              `Mobile LAN panel listening on :${dispListen}`,
            )
          : bi('已关闭手机局域网遥控台', 'Mobile LAN panel stopped'),
      )
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusy(null)
    }
  }

  const handleGenerateQr = async () => {
    setBusy('pair')
    try {
      const info = await generateRemotePanelPair()
      setPairInfo(info)
      onNotify?.(
        'ok',
        bi('已生成 120 秒一次性扫码配对码，请用同一 Wi-Fi 下手机扫码进入', 'Generated 120s single-use pairing QR'),
      )
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusy(null)
    }
  }

  const handleRevoke = async () => {
    setBusy('revoke')
    try {
      await revokeRemotePanelSessions()
      setPairInfo(null)
      onNotify?.(
        'ok',
        bi(
          '已强制吊销全部已配对手机会话并清空一次性配对码',
          'Revoked all paired mobile sessions and active QR codes',
        ),
      )
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusy(null)
    }
  }

  const handleSaveHotkey = async (nextSpec: string | null) => {
    setBusy('hotkey')
    try {
      const saved = await savePanicHotkey(nextSpec)
      setHotkey(saved ?? '')
      onConfigSynced?.()
      onNotify?.(
        'ok',
        saved
          ? bi(`已注册全局紧急熔断热键：${saved}（托盘后台也可瞬间全线断网）`, `Registered global panic hotkey: ${saved}`)
          : bi('已清除全局紧急熔断热键', 'Cleared global panic hotkey'),
      )
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusy(null)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {/* Mobile LAN Remote Control Panel (:18198) */}
      <div
        style={{
          border: '1px solid var(--gh-border)',
          borderRadius: 9,
          padding: '10px 12px',
          background: 'var(--gh-subtle)',
          display: 'flex',
          flexDirection: 'column',
          gap: 8,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <Smartphone size={14} color="var(--gh-accent)" />
            <strong style={{ fontSize: 13 }}>
              {bi('手机局域网轻量遥控台（独立端口 :18198，默认关闭）', 'Mobile LAN Remote Panel (:18198, Default OFF)')}
            </strong>
          </div>
          <label className="ui-switch">
            <input
              type="checkbox"
              disabled={busy !== null}
              checked={panelEnabled}
              onChange={(e) => void handleTogglePanel(e.target.checked)}
            />
            <span className="ui-switch-track" />
          </label>
        </div>

        <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.5 }}>
          {bi(
            '独立监听于局域网端口（绝不暴露 :18199 特权接口）。仅输出零密码脱敏状态（IP 遮罩为 x.x.*.*），采用 120 秒一次性扫码配对 + HttpOnly 会话 Cookie + CSRF 校验 + 连续 5 次失败自动锁 IP。',
            'Isolated LAN listener (never exposes :18199). Zero-password masked DTO, 120s single-use QR nonce, HttpOnly cookie, CSRF header, and 5-strike IP lockout.',
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span className="muted" style={{ fontSize: 12 }}>
            {bi('监听端口', 'Port')}
          </span>
          <input
            type="number"
            className="input mono"
            style={{ width: 92, minHeight: 26, fontSize: 12 }}
            value={panelPort}
            min={1024}
            max={65535}
            disabled={panelEnabled}
            onChange={(e) => setPanelPort(e.target.value)}
          />
          {panelEnabled && (
            <>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busy !== null}
                onClick={() => void handleGenerateQr()}
              >
                <QrCode size={12} />
                {bi('生成 120 秒扫码配对码', 'Generate 120s Pairing QR')}
              </button>
              <button
                type="button"
                className="btn btn-danger btn-sm"
                disabled={busy !== null}
                onClick={() => void handleRevoke()}
              >
                <Trash2 size={12} />
                {bi('强制踢出全部已配对手机', 'Revoke All Phones')}
              </button>
            </>
          )}
        </div>

        {pairInfo?.pairUrl && qrMatrix && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 14,
              flexWrap: 'wrap',
              padding: 10,
              borderRadius: 8,
              background: 'var(--gh-canvas)',
              border: '1px solid var(--gh-border)',
            }}
          >
            <svg
              width={132}
              height={132}
              viewBox={`0 0 ${qrMatrix.length + 4} ${qrMatrix.length + 4}`}
              style={{
                background: '#fff',
                borderRadius: 6,
                flexShrink: 0,
                filter: masked ? 'blur(7px)' : undefined,
              }}
            >
              <rect width="100%" height="100%" fill="#fff" />
              {qrMatrix.map((row, y) =>
                row.map((cell, x) =>
                  cell ? <rect key={`${x}-${y}`} x={x + 2} y={y + 2} width={1} height={1} fill="#111" /> : null,
                ),
              )}
            </svg>
            <div style={{ minWidth: 0, flex: 1 }}>
              <div style={{ fontWeight: 700, fontSize: 12.5 }}>
                {bi('请用同一 Wi-Fi 下的手机扫码（仅限使用 1 次，120 秒失效）', 'Scan on same Wi-Fi (single-use, 120s TTL)')}
              </div>
              <div className="muted mono" style={{ fontSize: 11, wordBreak: 'break-all', marginTop: 4 }}>
                {masked
                  ? maskFreeTextIpsAndPorts(pairInfo.pairUrl, true).replace(
                      /([?&]pair=)[^&]+/i,
                      '$1••••••••••••••••',
                    )
                  : pairInfo.pairUrl}
              </div>
              <button
                type="button"
                className="btn btn-sm"
                style={{ marginTop: 8 }}
                onClick={() => void handleGenerateQr()}
              >
                <RefreshCw size={11} />
                {bi('刷新配对码', 'Refresh QR')}
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Global OS Emergency Panic Kill Hotkey */}
      <div
        style={{
          border: '1px solid var(--gh-border)',
          borderRadius: 9,
          padding: '10px 12px',
          background: 'var(--gh-subtle)',
          display: 'flex',
          flexDirection: 'column',
          gap: 8,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
          <ShieldAlert size={14} color="var(--gh-danger-fg)" />
          <strong style={{ fontSize: 13 }}>
            {bi('全局紧急物理熔断热键（支持最小化托盘后台触发）', 'Global Emergency Panic Kill Hotkey')}
          </strong>
        </div>
        <div className="muted" style={{ fontSize: 11.5 }}>
          {bi(
            '需包含至少 2 个修饰键（如 Ctrl+Shift+Alt+X）；按下瞬间物理暂停全部固定专线并切断活跃 AI 租借沙盒。另在主界面任意位置按 Ctrl+K 可唤起全局命令面板。',
            'Requires at least 2 modifiers (e.g. Ctrl+Shift+Alt+X). Instantly pauses all lines & agent leases even when minimized. Press Ctrl+K anytime for Command Palette.',
          )}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <Keyboard size={14} color="var(--gh-fg-muted)" />
          <input
            className="input mono"
            style={{ width: 200, minHeight: 28, fontSize: 12 }}
            value={hotkey}
            onChange={(e) => setHotkey(e.target.value)}
            placeholder="Ctrl+Shift+Alt+X"
          />
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={busy !== null || !hotkey.trim()}
            onClick={() => void handleSaveHotkey(hotkey.trim())}
          >
            {bi('注册热键', 'Register')}
          </button>
          {config.panicHotkey && (
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy !== null}
              onClick={() => void handleSaveHotkey(null)}
            >
              {bi('取消热键', 'Clear')}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
