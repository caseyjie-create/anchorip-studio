import { AlertTriangle, CheckCircle2, Cloud, Download, RefreshCw, Save, Upload } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { pullConfigFromSyncDir, pushConfigToSyncDir, saveSyncDirSettings } from '../api'
import type { StudioConfig, SyncActionResult, SyncDirSettings } from '../types'

export type SyncUpdateReason = 'saved' | 'pushed' | 'pulled'

export function SyncDirCard({
  config,
  bi,
  onConfigUpdated,
}: {
  config: StudioConfig
  bi: (zh: string, en: string) => string
  onConfigUpdated: (cfg: StudioConfig, reason?: SyncUpdateReason) => void
}) {
  const initial = config.syncDir ?? {
    enabled: false,
    folderPath: '',
    passphrase: null,
    autoPush: false,
    autoPullOnStartup: false,
    lastSyncedHash: null,
    lastSyncedAt: null,
  }

  const [enabled, setEnabled] = useState(initial.enabled)
  const [folderPath, setFolderPath] = useState(initial.folderPath)
  const [passphrase, setPassphrase] = useState('')
  const [autoPush, setAutoPush] = useState(Boolean(initial.autoPush))
  const [autoPullOnStartup, setAutoPullOnStartup] = useState(Boolean(initial.autoPullOnStartup))
  const [busy, setBusy] = useState<string | null>(null)
  const [result, setResult] = useState<SyncActionResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  const computeSig = (s?: SyncDirSettings | null) =>
    JSON.stringify({
      enabled: Boolean(s?.enabled),
      folderPath: s?.folderPath ?? '',
      autoPush: Boolean(s?.autoPush),
      autoPullOnStartup: Boolean(s?.autoPullOnStartup),
    })

  const syncSig = computeSig(config.syncDir)
  const prevSigRef = useRef(syncSig)

  useEffect(() => {
    if (syncSig === prevSigRef.current) return
    prevSigRef.current = syncSig
    const s = config.syncDir
    if (!s) {
      setEnabled(false)
      setFolderPath('')
      setAutoPush(false)
      setAutoPullOnStartup(false)
      return
    }
    setEnabled(s.enabled)
    setFolderPath(s.folderPath)
    setAutoPush(Boolean(s.autoPush))
    setAutoPullOnStartup(Boolean(s.autoPullOnStartup))
  }, [syncSig, config.syncDir])

  const hasSavedPass = Boolean(config.syncDir?.passphrase)

  const buildPayload = (forceEnabled = false): SyncDirSettings => ({
    enabled: forceEnabled ? true : enabled,
    folderPath: folderPath.trim(),
    passphrase: passphrase.trim() || null,
    autoPush,
    autoPullOnStartup,
    lastSyncedHash: config.syncDir?.lastSyncedHash ?? null,
    lastSyncedAt: config.syncDir?.lastSyncedAt ?? null,
  })

  const hasUnsavedSyncDraft = () =>
    enabled !== Boolean(config.syncDir?.enabled) ||
    folderPath.trim() !== (config.syncDir?.folderPath ?? '') ||
    autoPush !== Boolean(config.syncDir?.autoPush) ||
    autoPullOnStartup !== Boolean(config.syncDir?.autoPullOnStartup)

  const handleSave = async () => {
    setBusy('save')
    setError(null)
    try {
      const next = await saveSyncDirSettings(buildPayload(false))
      prevSigRef.current = computeSig(next.syncDir)
      onConfigUpdated(next, 'saved')
      setPassphrase('')
      setResult({
        status: 'up_to_date',
        lineCount: next.lines.length,
        pacRuleCount: next.pacRules.length,
        message: bi('同步目录设置已保存（口令已通过本机加密保护）', 'Sync directory settings saved'),
      })
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e))
    } finally {
      setBusy(null)
    }
  }

  const handlePush = async () => {
    setBusy('push')
    setError(null)
    try {
      let baseCfg = config
      const overridePass = passphrase.trim() || null
      if (hasUnsavedSyncDraft() || !config.syncDir?.enabled) {
        setEnabled(true)
        baseCfg = await saveSyncDirSettings(buildPayload(true))
        prevSigRef.current = computeSig(baseCfg.syncDir)
      }
      const res = await pushConfigToSyncDir(overridePass)
      if (overridePass) setPassphrase('')
      setResult(res)
      onConfigUpdated(
        {
          ...baseCfg,
          syncDir: {
            ...(baseCfg.syncDir ?? buildPayload(true)),
            enabled: true,
            folderPath: folderPath.trim(),
            lastSyncedHash: res.contentHash ?? baseCfg.syncDir?.lastSyncedHash ?? null,
            lastSyncedAt: res.updatedAt ?? new Date().toISOString(),
          },
        },
        'pushed',
      )
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e))
    } finally {
      setBusy(null)
    }
  }

  const handlePull = async (forceOverwrite: boolean) => {
    setBusy('pull')
    setError(null)
    try {
      const overridePass = passphrase.trim() || null
      if (hasUnsavedSyncDraft() || !config.syncDir?.enabled) {
        setEnabled(true)
        const savedCfg = await saveSyncDirSettings(buildPayload(true))
        prevSigRef.current = computeSig(savedCfg.syncDir)
        onConfigUpdated(savedCfg, 'saved')
      }
      const [nextCfg, res] = await pullConfigFromSyncDir({
        passphraseOverride: overridePass,
        forceOverwrite,
      })
      if (overridePass) setPassphrase('')
      if (res.status === 'pulled') {
        prevSigRef.current = computeSig(nextCfg.syncDir)
        onConfigUpdated(nextCfg, 'pulled')
      }
      setResult(res)
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e))
    } finally {
      setBusy(null)
    }
  }

  return (
    <div
      style={{
        marginTop: 14,
        paddingTop: 14,
        borderTop: '1px solid var(--gh-border-muted)',
        display: 'flex',
        flexDirection: 'column',
        gap: 10,
      }}
    >
      <div className="row-between" style={{ gap: 10 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <Cloud size={14} color="var(--gh-accent)" />
          <strong style={{ fontSize: 13 }}>
            {bi('零服务端多机加密同步目录（OneDrive / iCloud / Syncthing）', 'Zero-Server Encrypted Sync Folder')}
          </strong>
          <span className="gh-label">{bi('默认关闭 · 仅同步可移植配置', 'Default OFF · Portable Subset Only')}</span>
        </div>
        <label className="ui-switch">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          <span className="ui-switch-track" />
        </label>
      </div>

      <div className="muted" style={{ fontSize: 12 }}>
        {bi(
          '在本地网盘同步目录写入 AES-256-GCM 加密文件（anchorip-sync.enc.json），仅同步专线、分流规则、防火墙与工作空间逻辑定义；自动排除本机 API 令牌、本地上游端口与系统绝对路径，Windows ↔ macOS 零冲突。',
          'Writes an AES-256-GCM file into your local OneDrive/iCloud/Syncthing folder. Syncs only portable lines/PAC/workspaces while strictly preserving local API token, upstream proxy, and OS paths.',
        )}
      </div>

      {enabled && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div className="field-row">
            <div className="field" style={{ flex: 2 }}>
              <label>{bi('本机同步文件夹路径', 'Local Sync Folder Path')}</label>
              <input
                className="input mono"
                value={folderPath}
                onChange={(e) => setFolderPath(e.target.value)}
                placeholder={bi('例如 C:\\Users\\你的用户名\\OneDrive\\AnchorIP-Sync', 'e.g. ~/Library/Mobile Documents/com~apple~CloudDocs/AnchorIP')}
              />
            </div>
            <div className="field" style={{ flex: 1 }}>
              <label>
                {bi('多机共享加密口令（≥6位）', 'Shared Sync Passphrase')}
                {hasSavedPass && (
                  <span className="muted" style={{ marginLeft: 6, fontSize: 11 }}>
                    {bi('（已加密保存，留空沿用）', '(saved)')}
                  </span>
                )}
              </label>
              <input
                className="input mono"
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder={hasSavedPass ? '••••••••' : bi('至少 6 位口令', 'Min 6 chars')}
              />
            </div>
          </div>

          <div className="row-actions" style={{ gap: 14, flexWrap: 'wrap', fontSize: 12 }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={autoPush}
                onChange={(e) => setAutoPush(e.target.checked)}
              />
              <span>{bi('变更后提示/自动推送加密快照', 'Auto-push encrypted snapshot')}</span>
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={autoPullOnStartup}
                onChange={(e) => setAutoPullOnStartup(e.target.checked)}
              />
              <span>{bi('启动时自动检查拉取（遇冲突绝不静默覆盖）', 'Check & pull on startup (never overwrites conflicts)')}</span>
            </label>
          </div>

          <div className="row-actions" style={{ gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy !== null}
              onClick={() => void handleSave()}
            >
              <Save size={12} />
              {busy === 'save' ? bi('保存中…', 'Saving…') : bi('保存同步配置', 'Save Sync Config')}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy !== null || !folderPath.trim()}
              onClick={() => void handlePush()}
            >
              <Upload size={12} />
              {busy === 'push' ? bi('推送中…', 'Pushing…') : bi('立即加密推送', 'Push Now')}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy !== null || !folderPath.trim()}
              onClick={() => void handlePull(false)}
            >
              <Download size={12} />
              {busy === 'pull' ? bi('拉取中…', 'Pulling…') : bi('立即拉取合并', 'Pull & Merge')}
            </button>
            {config.syncDir?.lastSyncedAt && (
              <span className="muted mono" style={{ fontSize: 11 }}>
                {bi('上次同步：', 'Last synced: ')}
                {new Date(config.syncDir.lastSyncedAt).toLocaleString()}
              </span>
            )}
          </div>
        </div>
      )}

      {!enabled && config.syncDir?.enabled && (
        <div>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy !== null}
            onClick={() => void handleSave()}
          >
            <Save size={12} />
            {bi('确认关闭同步目录', 'Confirm Disable Sync')}
          </button>
        </div>
      )}

      {error && (
        <div className="gh-callout gh-callout-danger" style={{ fontSize: 12 }}>
          <AlertTriangle size={13} /> {error}
        </div>
      )}

      {result && (
        <div
          className={`gh-callout ${result.status === 'conflict' ? 'gh-callout-warn' : 'gh-callout-info'}`}
          style={{ fontSize: 12, display: 'flex', flexDirection: 'column', gap: 6 }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            {result.status === 'conflict' ? <AlertTriangle size={13} /> : <CheckCircle2 size={13} />}
            <span>
              {bi(
                result.message,
                result.status === 'pushed'
                  ? 'Encrypted config snapshot pushed to sync directory.'
                  : result.status === 'pulled'
                    ? 'Config synced from directory and applied locally.'
                    : result.status === 'up_to_date'
                      ? 'Already up to date with sync directory.'
                      : result.status === 'conflict'
                        ? 'Sync conflict detected — choose which version to keep below.'
                        : result.status === 'empty'
                          ? 'No sync snapshot found in directory yet.'
                          : result.message,
              )}
            </span>
          </div>
          {result.conflictBackupPath && (
            <div className="muted mono" style={{ fontSize: 11 }}>
              {bi('本地冲突备份已留存：', 'Local conflict backup saved: ')}
              {result.conflictBackupPath}
            </div>
          )}
          {result.status === 'conflict' && (
            <div className="row-actions" style={{ gap: 8 }}>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy !== null}
                onClick={() => void handlePull(true)}
              >
                <RefreshCw size={12} />
                {bi('以同步目录为准（自动备份本机冲突版）', 'Use Remote (Keep Local Backup)')}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busy !== null}
                onClick={() => void handlePush()}
              >
                <Upload size={12} />
                {bi('以本机为准覆盖同步目录', 'Overwrite Remote with Local')}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
