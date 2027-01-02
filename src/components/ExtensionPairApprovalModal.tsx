import { ShieldCheck, X } from 'lucide-react'
import type { PendingExtensionPairingPrompt } from '../types'

function formatBrowserName(raw: string, bi: (zh: string, en: string) => string): string {
  const lower = raw.toLowerCase()
  if (lower.includes('firefox')) return bi('Firefox 浏览器扩展', 'Firefox Extension')
  if (lower.includes('edge')) return bi('Microsoft Edge 扩展', 'Microsoft Edge Extension')
  if (lower.includes('chrome')) return bi('Google Chrome 扩展', 'Google Chrome Extension')
  return raw || bi('浏览器扩展', 'Browser Extension')
}

export function ExtensionPairApprovalModal({
  prompts,
  busy,
  bi,
  onApprove,
  onReject,
}: {
  prompts?: PendingExtensionPairingPrompt[] | null
  busy?: string | null
  bi: (zh: string, en: string) => string
  onApprove: (requestId: string) => void
  onReject: (requestId: string) => void
}) {
  const prompt = prompts && prompts.length > 0 ? prompts[0] : null
  if (!prompt) return null

  const browserLabel = formatBrowserName(prompt.browser, bi)
  const pending = busy === `pairApprove:${prompt.requestId}` || busy === `pairReject:${prompt.requestId}`

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label={bi('浏览器扩展免码配对确认', 'Browser Extension Pairing Confirmation')}>
      <div className="modal" style={{ width: 'min(460px, 92vw)' }} onClick={(e) => e.stopPropagation()}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
            <ShieldCheck size={20} color="var(--emerald)" />
            <h3 style={{ margin: 0, fontSize: 15.5 }}>
              {bi('浏览器扩展请求免码配对', 'Browser Extension Pairing Request')}
            </h3>
          </div>
          <button
            type="button"
            className="star-close-btn"
            disabled={pending}
            onClick={() => onReject(prompt.requestId)}
            title={bi('拒绝并关闭', 'Reject & Close')}
          >
            <X size={15} />
          </button>
        </div>

        <div className="muted" style={{ fontSize: 12.5, lineHeight: 1.55 }}>
          {bi(
            `检测到本机「${browserLabel}」正在请求建立 127.0.0.1 回环连接。请核对插件弹窗中的 4 位确认码一致后点击允许：`,
            `Your local "${browserLabel}" requested a 127.0.0.1 loopback pairing. Confirm this 4-digit code matches the popup before allowing:`,
          )}
        </div>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '16px 12px',
            borderRadius: 10,
            background: 'var(--gh-subtle)',
            border: '1px solid var(--gh-border)',
          }}
        >
          <span
            className="mono"
            style={{
              fontSize: 32,
              fontWeight: 800,
              letterSpacing: '0.28em',
              color: 'var(--gh-accent)',
              paddingLeft: '0.28em',
            }}
          >
            {prompt.confirmCode}
          </span>
        </div>

        <div
          style={{
            borderRadius: 8,
            padding: '8px 11px',
            fontSize: 11.5,
            lineHeight: 1.5,
            background: 'var(--gh-success-tint)',
            border: '1px solid var(--gh-success-border)',
            color: 'var(--gh-fg-secondary)',
          }}
        >
          {bi(
            '安全校验：已强制验证 chrome-extension:// / moz-extension:// 来源与本机回环地址，普通网页无法伪造配对。令牌仅在本次一次性下发。',
            'Origin-verified: Only genuine chrome-extension:// or moz-extension:// callers on 127.0.0.1 loopback can request this one-time token.',
          )}
        </div>

        <div className="row-actions" style={{ justifyContent: 'flex-end', gap: 8 }}>
          <button
            type="button"
            className="btn btn-sm"
            disabled={pending}
            onClick={() => onReject(prompt.requestId)}
          >
            {bi('拒绝', 'Reject')}
          </button>
          <button
            type="button"
            className="btn btn-emerald btn-sm"
            disabled={pending}
            onClick={() => onApprove(prompt.requestId)}
          >
            <ShieldCheck size={13} />
            {bi('允许并自动开启分流', 'Allow & Enable Routing')}
          </button>
        </div>
      </div>
    </div>
  )
}
