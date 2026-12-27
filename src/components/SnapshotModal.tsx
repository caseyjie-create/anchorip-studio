import { AlertTriangle, Camera, RotateCcw, Trash2, X } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  createWorkspaceSnapshot,
  deleteWorkspaceSnapshot,
  listWorkspaceSnapshots,
  restoreWorkspaceSnapshot,
} from '../api'
import type { WorkspaceConfig, WorkspaceSnapshotMeta } from '../types'

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

export function SnapshotModal({
  workspace,
  isRunning,
  bi,
  onClose,
  onNotify,
  onRestored,
}: {
  workspace: WorkspaceConfig | null
  isRunning: boolean
  bi: (zh: string, en: string) => string
  onClose: () => void
  onNotify?: (kind: 'ok' | 'error', text: string) => void
  onRestored?: () => Promise<void>
}) {
  const [items, setItems] = useState<WorkspaceSnapshotMeta[]>([])
  const [loading, setLoading] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [label, setLabel] = useState('')
  const [error, setError] = useState<string | null>(null)
  const activeWsIdRef = useRef<string | null>(workspace?.id ?? null)
  const reqSeqRef = useRef(0)

  const refresh = useCallback(async (wsId: string) => {
    const seq = ++reqSeqRef.current
    setLoading(true)
    setError(null)
    try {
      const list = await listWorkspaceSnapshots(wsId)
      if (activeWsIdRef.current !== wsId || reqSeqRef.current !== seq) return
      setItems(list)
    } catch (e) {
      if (activeWsIdRef.current !== wsId || reqSeqRef.current !== seq) return
      setError(String(e))
    } finally {
      if (activeWsIdRef.current === wsId && reqSeqRef.current === seq) {
        setLoading(false)
      }
    }
  }, [])

  useEffect(() => {
    activeWsIdRef.current = workspace?.id ?? null
    reqSeqRef.current += 1
    setItems([])
    setLabel('')
    setError(null)
    setBusyId(null)
    if (!workspace) {
      setLoading(false)
      return
    }
    void refresh(workspace.id)
  }, [workspace?.id, refresh])

  if (!workspace) return null

  const handleCreate = async () => {
    const wsId = workspace.id
    setBusyId('create')
    setError(null)
    try {
      const meta = await createWorkspaceSnapshot(wsId, label.trim() || null)
      if (activeWsIdRef.current !== wsId) return
      setLabel('')
      await refresh(wsId)
      onNotify?.(
        'ok',
        bi(
          `已创建加密纯净快照「${meta.label}」（${meta.fileCount} 个核心会话文件）`,
          `Created encrypted clean snapshot "${meta.label}" (${meta.fileCount} files)`,
        ),
      )
    } catch (e) {
      if (activeWsIdRef.current === wsId) setError(String(e))
    } finally {
      if (activeWsIdRef.current === wsId) setBusyId(null)
    }
  }

  const handleRestore = async (snap: WorkspaceSnapshotMeta) => {
    const wsId = workspace.id
    setBusyId(`restore:${snap.id}`)
    setError(null)
    try {
      const restoredCount = await restoreWorkspaceSnapshot(wsId, snap.id)
      await onRestored?.()
      onNotify?.(
        'ok',
        bi(
          `已原子回滚至「${snap.label}」（恢复 ${restoredCount} 个核心会话文件）`,
          `Atomically rolled back to "${snap.label}" (${restoredCount} files restored)`,
        ),
      )
      if (activeWsIdRef.current === wsId) onClose()
    } catch (e) {
      if (activeWsIdRef.current === wsId) setError(String(e))
    } finally {
      if (activeWsIdRef.current === wsId) setBusyId(null)
    }
  }

  const handleDelete = async (snap: WorkspaceSnapshotMeta) => {
    const wsId = workspace.id
    setBusyId(`delete:${snap.id}`)
    setError(null)
    try {
      await deleteWorkspaceSnapshot(wsId, snap.id)
      if (activeWsIdRef.current !== wsId) return
      await refresh(wsId)
    } catch (e) {
      if (activeWsIdRef.current === wsId) setError(String(e))
    } finally {
      if (activeWsIdRef.current === wsId) setBusyId(null)
    }
  }

  return (
    <div className="modal-backdrop" onClick={() => !busyId && onClose()}>
      <div
        className="modal"
        style={{ width: 'min(600px, 94vw)', maxHeight: '86vh', overflowY: 'auto' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
          <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Camera size={16} color="var(--gh-accent)" />
            {bi(`纯净环境快照（时光机）· ${workspace.name}`, `Clean Snapshots · ${workspace.name}`)}
          </h3>
          <button type="button" className="btn btn-sm" disabled={busyId !== null} onClick={onClose}>
            <X size={13} />
          </button>
        </div>

        <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
          {bi(
            '采用本机 AES-256-GCM 加密归档核心 Cookie 与登录态（自动跳过巨型缓存，最多保留最近 10 份）；AI Agent 租借前也会自动打底快照。回滚走原子暂存切换，失败 100% 恢复原目录。',
            'Archives Cookies & session state with local AES-256-GCM (skips caches, keeps up to 10 snapshots). Atomic rollback guarantees zero partial corruption.',
          )}
        </div>

        {isRunning && (
          <div className="gh-callout gh-callout-warn" style={{ fontSize: 12 }}>
            <AlertTriangle size={14} />
            <span>
              {bi(
                '检测到该隔离浏览器正在运行中：为避免 SQLite Cookie 数据库损坏，创建或回滚快照前请先关闭该窗口。',
                'This workspace browser appears running. Close its window first before creating or restoring a snapshot to protect SQLite files.',
              )}
            </span>
          </div>
        )}

        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <input
            className="input"
            style={{ flex: 1, minWidth: 200 }}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder={bi('备注名称（如：新号已过 2FA 干净基线）', 'Snapshot label (e.g. Clean post-2FA baseline)')}
          />
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={busyId !== null}
            onClick={() => void handleCreate()}
          >
            <Camera size={12} />
            {busyId === 'create'
              ? bi('归档加密中…', 'Archiving…')
              : bi('立即拍一份纯净快照', 'Take Clean Snapshot')}
          </button>
        </div>

        {error && (
          <div className="gh-callout gh-callout-danger" style={{ fontSize: 12 }}>
            {error}
          </div>
        )}

        {loading ? (
          <div className="empty-state">{bi('正在读取快照列表…', 'Loading snapshots…')}</div>
        ) : items.length === 0 ? (
          <div className="empty-state">
            {bi(
              '尚无快照。完成账号登录并关闭浏览器窗口后，点击上方按钮保存第一份纯净基线。',
              'No snapshots yet. Log in, close the browser window, and save your first clean baseline above.',
            )}
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {items.map((snap) => (
              <div
                key={snap.id}
                style={{
                  border: '1px solid var(--gh-border)',
                  borderRadius: 8,
                  padding: '10px 12px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: 13 }}>{snap.label}</strong>
                    {snap.autoCreated && (
                      <span className="pill pill-info">{bi('AI 租借前自动打底', 'Auto Pre-Lease')}</span>
                    )}
                  </div>
                  <div className="muted mono" style={{ fontSize: 11, marginTop: 2 }}>
                    {new Date(snap.createdAt).toLocaleString()} · {snap.fileCount}{' '}
                    {bi('个文件', 'files')} · {formatBytes(snap.payloadBytes)}
                  </div>
                </div>
                <div className="row-actions" style={{ gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyId !== null}
                    onClick={() => void handleRestore(snap)}
                  >
                    <RotateCcw size={12} />
                    {busyId === `restore:${snap.id}`
                      ? bi('回滚中…', 'Restoring…')
                      : bi('原子回滚', 'Restore')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    disabled={busyId !== null}
                    onClick={() => void handleDelete(snap)}
                    title={bi('删除此快照', 'Delete snapshot')}
                  >
                    <Trash2 size={12} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
