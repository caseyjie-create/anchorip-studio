import { ExternalLink, Star, X } from 'lucide-react'
import { useState } from 'react'
import { openExternal } from '../api'
import type { StarPromptStatus } from '../types'

export function StarPromptPopover({
  status,
  lang,
  bi,
  onDismiss,
}: {
  status?: StarPromptStatus | null
  lang: string
  bi: (zh: string, en: string) => string
  onDismiss: (clickedStar: boolean) => void
}) {
  const [collapsed, setCollapsed] = useState(false)

  if (!status?.shouldShow) return null

  const hours = Math.max(2, Math.floor(status.activeUsageSecs / 3600))
  const customTitle = lang === 'en' ? status.titleEn || status.title : status.title
  const title =
    customTitle?.trim() ||
    bi(`已累计稳定守护满 ${hours} 小时`, `${hours}+ Hours of Active Protection`)

  const handleStarClick = () => {
    void openExternal(status.repoUrl)
    onDismiss(true)
  }

  return (
    <div className="star-prompt-anchor">
      <button
        type="button"
        className="btn btn-sm star-pill-btn"
        onClick={() => setCollapsed((v) => !v)}
        title={bi('喜欢 AnchorIP Studio？去 GitHub 点颗 Star', 'Star AnchorIP Studio on GitHub')}
      >
        <Star size={13} fill="#eac54f" color="#d4a72c" />
        <span>Star</span>
      </button>

      {!collapsed && (
        <aside
          className="star-popover"
          role="region"
          aria-label={bi('GitHub Star 邀请提示', 'GitHub Star invitation')}
        >
          <div className="star-popover-head">
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0 }}>
              <span className="star-icon-badge">
                <Star size={13} fill="#eac54f" color="#b08800" />
              </span>
              <strong style={{ fontSize: 12.5, color: 'var(--gh-fg)' }}>{title}</strong>
            </div>
            <button
              type="button"
              className="star-close-btn"
              onClick={() => onDismiss(false)}
              aria-label={bi('稍后提醒', 'Snooze')}
              title={bi(`${status.intervalDays} 天后再提醒`, `Remind in ${status.intervalDays} days`)}
            >
              <X size={13} />
            </button>
          </div>

          <p className="star-popover-body">
            {bi(
              '如果 AnchorIP Studio 帮你省下了排查 IP 漂移与配环境的时间，欢迎去 GitHub 点颗 Star 支持开源维护。',
              'If AnchorIP Studio helped keep your fixed IPs safe, consider giving us a Star on GitHub.',
            )}
          </p>

          <div className="star-popover-actions">
            <button type="button" className="btn btn-primary btn-sm" onClick={handleStarClick}>
              <Star size={12} fill="currentColor" />
              <span>{bi('去 GitHub 点颗星', 'Star on GitHub')}</span>
              <ExternalLink size={11} />
            </button>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => onDismiss(false)}
            >
              {bi(`${status.intervalDays} 天后再提醒`, `Remind in ${status.intervalDays}d`)}
            </button>
          </div>
        </aside>
      )}
    </div>
  )
}
