import { Download, ExternalLink, RefreshCw, Rocket, ShieldCheck, X } from 'lucide-react'
import { useState } from 'react'
import { downloadAndInstallUpdate, openExternal } from '../api'
import type { LatestReleaseInfo } from '../types'

export function UpdatePromptModal({
  currentVersion,
  release,
  lang,
  bi,
  onSnooze,
  onSkipVersion,
  onNotify,
}: {
  currentVersion: string
  release: LatestReleaseInfo
  lang: string
  bi: (zh: string, en: string) => string
  onSnooze: () => void
  onSkipVersion: (version: string) => void
  onNotify: (kind: 'ok' | 'error', text: string) => void
}) {
  const [installing, setInstalling] = useState(false)
  const [errText, setErrText] = useState<string | null>(null)

  const isMac =
    typeof navigator !== 'undefined' && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent)
  const directInstallerUrl = isMac
    ? release.macosDownloadUrl || null
    : release.downloadUrl || null

  const rawNotes =
    (lang === 'en' ? release.notesEn || release.notes : release.notes || release.notesEn) || ''
  const noteLines = rawNotes
    .split(/\r?\n|；|;/)
    .map((s) => s.trim().replace(/^[-•*]\s*/, ''))
    .filter(Boolean)

  const handleOneClickUpgrade = async () => {
    if (!directInstallerUrl) {
      await openExternal(release.url)
      onSnooze()
      return
    }
    setInstalling(true)
    setErrText(null)
    try {
      const msg = await downloadAndInstallUpdate({
        version: release.version,
        downloadUrl: directInstallerUrl,
        expectedSha256: release.sha256 ?? null,
      })
      setInstalling(false)
      onNotify('ok', msg)
      if (isMac || typeof window === 'undefined' || !('__TAURI_INTERNALS__' in window)) {
        onSnooze()
      }
    } catch (err) {
      setErrText(String(err))
      setInstalling(false)
    }
  }

  return (
    <div
      className="gh-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={bi('发现新版本可升级', 'New Update Available')}
      onClick={() => {
        if (!installing && !release.mandatory) onSnooze()
      }}
    >
      <div
        className="gh-modal"
        style={{ width: 'min(510px, 94vw)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="gh-modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 9, flexWrap: 'wrap' }}>
            <span
              style={{
                width: 28,
                height: 28,
                borderRadius: 8,
                display: 'grid',
                placeItems: 'center',
                background: 'var(--gh-success-tint)',
                border: '1px solid var(--gh-success-border)',
                color: 'var(--gh-success-fg)',
              }}
            >
              <Rocket size={15} />
            </span>
            <div>
              <strong style={{ fontSize: 14.5 }}>
                {bi(
                  `发现新版本 · AnchorIP Studio v${release.version}`,
                  `Update Available · AnchorIP Studio v${release.version}`,
                )}
              </strong>
              <div className="muted mono" style={{ fontSize: 11.5 }}>
                v{currentVersion} → <strong style={{ color: 'var(--gh-success-fg)' }}>v{release.version}</strong>
                {release.publishedAt ? ` · ${release.publishedAt.slice(0, 10)}` : ''}
              </div>
            </div>
          </div>

          {!installing && !release.mandatory && (
            <button
              type="button"
              className="star-close-btn"
              title={bi('稍后提醒', 'Remind me later')}
              onClick={onSnooze}
            >
              <X size={14} />
            </button>
          )}
        </div>

        <div className="gh-modal-body" style={{ gap: 11 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            {release.mandatory ? (
              <span className="pill pill-warn">
                {bi('重要安全与核心功能升级', 'Recommended Core Update')}
              </span>
            ) : (
              <span className="pill pill-ok">
                {bi('无损覆盖升级 · 保留全部专线、空间与分流配置', 'Keeps all lines, workspaces & PAC rules intact')}
              </span>
            )}
            {release.sha256 && (
              <span className="pill pill-info mono" title={`SHA-256: ${release.sha256}`}>
                <ShieldCheck size={11} />
                {bi('SHA-256 完整性校验', 'SHA-256 Verified')}
              </span>
            )}
          </div>

          {noteLines.length > 0 ? (
            <div
              style={{
                border: '1px solid var(--gh-border-muted)',
                background: 'var(--gh-subtle)',
                borderRadius: 9,
                padding: '10px 13px',
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
                fontSize: 12.5,
                lineHeight: 1.55,
                maxHeight: 200,
                overflowY: 'auto',
              }}
            >
              <strong style={{ fontSize: 12, color: 'var(--gh-fg-muted)' }}>
                {bi('本次升级重点：', "What's new in this release:")}
              </strong>
              {noteLines.map((line, idx) => (
                <div key={idx} style={{ display: 'flex', gap: 7, alignItems: 'flex-start' }}>
                  <span style={{ color: 'var(--gh-success-fg)', fontWeight: 700 }}>•</span>
                  <span>{line}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="muted" style={{ fontSize: 12.5 }}>
              {bi(
                '新版本包含稳定性增强、固定出口实证加固与体验优化，建议立即升级（原有配置与隔离环境数据 100% 自动保留）。',
                'Includes stability improvements and zero-trust verification upgrades. All local profiles and rules are preserved.',
              )}
            </div>
          )}

          {errText && (
            <div
              style={{
                background: 'var(--gh-danger-bg)',
                border: '1px solid var(--gh-danger-border)',
                color: 'var(--gh-danger-fg)',
                borderRadius: 8,
                padding: '8px 11px',
                fontSize: 12,
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
              }}
            >
              <div>{errText}</div>
              <div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void openExternal(directInstallerUrl || release.url)}
                >
                  <ExternalLink size={12} />
                  {bi('改用浏览器直接下载安装包 ↗', 'Download Installer in Browser ↗')}
                </button>
              </div>
            </div>
          )}
        </div>

        <div
          className="gh-modal-footer"
          style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}
        >
          <div className="row-actions" style={{ gap: 6 }}>
            {!release.mandatory && (
              <>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  disabled={installing}
                  onClick={() => onSkipVersion(release.version)}
                >
                  {bi('跳过此版本', 'Skip Version')}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={installing}
                  onClick={onSnooze}
                >
                  {bi('明天再提醒', 'Remind Tomorrow')}
                </button>
              </>
            )}
          </div>

          <div className="row-actions" style={{ gap: 8 }}>
            <button
              type="button"
              className="btn btn-sm"
              disabled={installing}
              onClick={() => void openExternal(release.url)}
            >
              <ExternalLink size={12} />
              {bi('查看详情 / 手动下载', 'Release Page')}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={installing}
              onClick={() => void handleOneClickUpgrade()}
            >
              {installing ? (
                <>
                  <RefreshCw size={12} />
                  {bi('正在下载校验并启动升级…', 'Downloading & Verifying…')}
                </>
              ) : directInstallerUrl ? (
                <>
                  <Download size={12} />
                  {bi(`一键下载并升级 v${release.version}`, `Download & Upgrade v${release.version}`)}
                </>
              ) : (
                <>
                  <Rocket size={12} />
                  {bi(`立即前往升级 v${release.version}`, `Upgrade to v${release.version}`)}
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
