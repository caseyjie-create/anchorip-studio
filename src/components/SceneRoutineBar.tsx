import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Flame,
  Play,
  Plus,
  Power,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react'
import { useState } from 'react'
import {
  completeAgentHandoff,
  deleteSceneRoutine,
  launchEphemeralSandbox,
  releaseAgentLease,
  runSceneRoutine,
  tidySceneRoutine,
  upsertSceneRoutine,
} from '../api'
import type {
  AgentLeaseRecord,
  BrowserKind,
  FixedLineConfig,
  SceneRoutine,
  WorkspaceConfig,
} from '../types'

function formatMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

export function SceneRoutineBar({
  activeLines,
  workspaces,
  scenes,
  agentLeases,
  defaultBrowser,
  masked = false,
  bi,
  onRefreshState,
  onNotify,
}: {
  activeLines: FixedLineConfig[]
  workspaces: WorkspaceConfig[]
  scenes: SceneRoutine[]
  agentLeases: AgentLeaseRecord[]
  defaultBrowser?: BrowserKind
  masked?: boolean
  bi: (zh: string, en: string) => string
  onRefreshState?: () => Promise<void>
  onNotify?: (kind: 'ok' | 'error', text: string) => void
}) {
  const [sandboxLineId, setSandboxLineId] = useState(activeLines[0]?.id ?? '')
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [sceneModalOpen, setSceneModalOpen] = useState(false)
  const [sceneName, setSceneName] = useState('')
  const [sceneWsIds, setSceneWsIds] = useState<string[]>([])
  const [staggerSecs, setStaggerSecs] = useState(2)
  const [closeAction, setCloseAction] = useState<'pause_non_bg' | 'keep_lines'>('pause_non_bg')

  const effSandboxLine = activeLines.some((l) => l.id === sandboxLineId)
    ? sandboxLineId
    : (activeLines[0]?.id ?? '')

  const liveLeases = agentLeases.filter(
    (l) => l.state === 'active' || l.state === 'waitingHuman' || l.state === 'resumed',
  )

  const handleLaunchSandbox = async () => {
    if (!effSandboxLine) return
    setBusyAction('sandbox')
    try {
      await launchEphemeralSandbox({
        lineId: effSandboxLine,
        browser: defaultBrowser ?? 'chrome',
      })
      const lineName = activeLines.find((l) => l.id === effSandboxLine)?.name ?? effSandboxLine
      onNotify?.(
        'ok',
        bi(
          `已启动阅后即焚临时沙盒（${lineName}），关闭浏览器后自动彻底抹除目录`,
          `Launched burn-after-use sandbox (${lineName}); profile auto-wipes on close`,
        ),
      )
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusyAction(null)
    }
  }

  const handleCompleteHandoff = async (leaseId: string) => {
    setBusyAction(`handoff:${leaseId}`)
    try {
      await completeAgentHandoff(leaseId)
      await onRefreshState?.()
      onNotify?.(
        'ok',
        bi('已将控制权交还给 AI Agent，Agent 将自动恢复后续操作', 'Control returned to AI Agent'),
      )
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusyAction(null)
    }
  }

  const handleReleaseLease = async (leaseId: string) => {
    setBusyAction(`release:${leaseId}`)
    try {
      await releaseAgentLease(leaseId)
      await onRefreshState?.()
      onNotify?.('ok', bi('已释放 AI Agent 租借并关闭专属沙盒端口', 'Released AI Agent lease'))
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusyAction(null)
    }
  }

  const handleCreateScene = async () => {
    if (!sceneName.trim() || sceneWsIds.length === 0) return
    setBusyAction('save_scene')
    try {
      await upsertSceneRoutine({
        id: '',
        name: sceneName.trim(),
        icon: 'sparkles',
        workspaceIds: sceneWsIds,
        staggerSecs,
        preflightAllLines: true,
        closeAction,
      })
      setSceneName('')
      setSceneWsIds([])
      setSceneModalOpen(false)
      await onRefreshState?.()
      onNotify?.('ok', bi('已保存一键场景', 'Saved scene routine'))
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusyAction(null)
    }
  }

  const handleRunScene = async (scene: SceneRoutine) => {
    setBusyAction(`run:${scene.id}`)
    try {
      const res = await runSceneRoutine(scene.id)
      await onRefreshState?.()
      onNotify?.(
        res.failed > 0 ? 'error' : 'ok',
        bi(
          `场景「${res.sceneName}」已启动 ${res.launched} 个工作空间${res.failed > 0 ? `，${res.failed} 个失败` : ''}`,
          `Scene "${res.sceneName}": launched ${res.launched}, failed ${res.failed}`,
        ),
      )
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusyAction(null)
    }
  }

  const handleTidyScene = async (scene: SceneRoutine) => {
    setBusyAction(`tidy:${scene.id}`)
    try {
      const res = await tidySceneRoutine(scene.id)
      await onRefreshState?.()
      onNotify?.(
        'ok',
        bi(
          `场景「${res.sceneName}」收工完成：暂停 ${res.pausedLines} 条专线，清理 ${res.cleanedEphemeral} 个残留沙盒`,
          `Tidied "${res.sceneName}": paused ${res.pausedLines} lines, cleaned ${res.cleanedEphemeral} sandboxes`,
        ),
      )
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusyAction(null)
    }
  }

  const handleDeleteScene = async (sceneId: string) => {
    setBusyAction(`del:${sceneId}`)
    try {
      await deleteSceneRoutine(sceneId)
      await onRefreshState?.()
    } catch (e) {
      onNotify?.('error', String(e))
    } finally {
      setBusyAction(null)
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 12 }}>
      {/* Live AI Agent Lease Banner */}
      {liveLeases.length > 0 && (
        <div
          style={{
            border: '1px solid var(--gh-accent)',
            borderRadius: 10,
            padding: '10px 12px',
            background: 'color-mix(in srgb, var(--gh-accent) 7%, var(--gh-canvas))',
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 700, fontSize: 13 }}>
            <Bot size={15} color="var(--gh-accent)" />
            <span>
              {bi(
                `AI Agent 正在租借 ${liveLeases.length} 个隔离工作空间`,
                `AI Agent Active Leases (${liveLeases.length})`,
              )}
            </span>
          </div>
          {liveLeases.map((lease) => {
            const pct =
              lease.budgetBytes > 0
                ? Math.min(100, Math.round((lease.usedBytes / lease.budgetBytes) * 100))
                : 0
            const waiting = lease.state === 'waitingHuman'
            return (
              <div
                key={lease.leaseId}
                style={{
                  border: `1px solid ${waiting ? 'var(--gh-warn-border, #d29922)' : 'var(--gh-border)'}`,
                  background: 'var(--gh-canvas)',
                  borderRadius: 8,
                  padding: '8px 10px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: 13 }}>{lease.workspaceName}</strong>
                    <span className="pill mono">
                      CDP :{masked ? '••••' : lease.cdpPort} · Proxy :
                      {masked ? '••••' : lease.leaseProxyPort}
                    </span>
                    {waiting ? (
                      <span className="pill pill-warn">
                        <AlertTriangle size={10} />
                        {bi('等待人工接管', 'Waiting Human')}
                      </span>
                    ) : (
                      <span className="pill pill-ok">{bi('Agent 运行中', 'Active')}</span>
                    )}
                  </div>
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                    {waiting && lease.handoffReason
                      ? `${bi('接管原因：', 'Reason: ')}${lease.handoffReason}`
                      : `${lease.purpose} · ${bi('预算进度', 'Budget')}: ${formatMb(lease.usedBytes)} / ${formatMb(lease.budgetBytes)} (${pct}%)`}
                  </div>
                </div>
                <div className="row-actions" style={{ gap: 6 }}>
                  {waiting && (
                    <button
                      type="button"
                      className="btn btn-emerald btn-sm"
                      disabled={busyAction !== null}
                      onClick={() => void handleCompleteHandoff(lease.leaseId)}
                    >
                      <CheckCircle2 size={12} />
                      {bi('我已处理，交还 Agent', 'Hand Back to Agent')}
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    disabled={busyAction !== null}
                    onClick={() => void handleReleaseLease(lease.leaseId)}
                  >
                    <Power size={12} />
                    {bi('释放租借', 'Release')}
                  </button>
                </div>
              </div>
            )
          })}
        </div>
      )}

      {/* Compact Single-Row Strip: Scene Routines (left) + Burn-after-Use Sandbox (right) */}
      <div className="slim-strip">
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', flex: 1, minWidth: 0 }}>
          <Sparkles size={13} color="var(--gh-accent)" />
          <strong style={{ fontSize: 12 }}>{bi('场景：', 'Scenes:')}</strong>
          {scenes.map((scene) => (
            <div
              key={scene.id}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 2,
                border: '1px solid var(--gh-border)',
                borderRadius: 6,
                padding: '1px 4px',
                background: 'var(--gh-canvas)',
              }}
            >
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{ padding: '2px 5px', minHeight: 20, fontSize: 11.5 }}
                disabled={busyAction !== null}
                onClick={() => void handleRunScene(scene)}
                title={bi(
                  `开工：逐个核验并错峰启动 ${scene.workspaceIds.length} 个工作空间`,
                  `Launch ${scene.workspaceIds.length} staggered workspaces`,
                )}
              >
                <Play size={10} />
                <span>{scene.name}</span>
              </button>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{ padding: '2px 4px', minHeight: 20 }}
                disabled={busyAction !== null}
                onClick={() => void handleTidyScene(scene)}
                title={bi('一键收工（暂停关联专线并清理临时沙盒）', 'Tidy up scene')}
              >
                <Power size={10} />
              </button>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{ padding: '2px 3px', minHeight: 20 }}
                disabled={busyAction !== null}
                onClick={() => void handleDeleteScene(scene.id)}
                title={bi('删除场景', 'Delete scene')}
              >
                <Trash2 size={10} />
              </button>
            </div>
          ))}
          <button
            type="button"
            className="btn btn-sm"
            style={{ minHeight: 24, padding: '2px 8px', fontSize: 11.5 }}
            disabled={workspaces.length === 0}
            onClick={() => {
              setSceneWsIds(workspaces.slice(0, 3).map((w) => w.id))
              setSceneModalOpen(true)
            }}
          >
            <Plus size={11} />
            {bi('新建场景', 'New Scene')}
          </button>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0, flexWrap: 'wrap' }}>
          <Flame size={13} color="var(--amber)" />
          <select
            className="select"
            style={{
              width: 'auto',
              maxWidth: 185,
              height: 26,
              minHeight: 26,
              padding: '0 8px',
              fontSize: 11.5,
              lineHeight: '24px',
              whiteSpace: 'nowrap',
            }}
            value={effSandboxLine}
            onChange={(e) => setSandboxLineId(e.target.value)}
            disabled={activeLines.length === 0}
            title={bi('选择临时沙盒出口专线', 'Select line for ephemeral sandbox')}
          >
            {activeLines.length === 0 ? (
              <option value="">{bi('无可用专线', 'No active line')}</option>
            ) : (
              activeLines.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.name} (:{masked ? '••••' : l.localPort})
                </option>
              ))
            )}
          </select>
          <button
            type="button"
            className="btn btn-sm"
            style={{ minHeight: 24, padding: '2px 8px', fontSize: 11.5 }}
            disabled={!effSandboxLine || busyAction !== null}
            onClick={() => void handleLaunchSandbox()}
            title={bi(
              '启动全新空目录隔离浏览器，关闭窗口瞬间自动销毁全部 Cookie 与缓存',
              'Launches a clean isolated browser that wipes all cookies/cache immediately upon close',
            )}
          >
            <Flame size={11} />
            {busyAction === 'sandbox'
              ? bi('启动中…', 'Starting…')
              : bi('临时沙盒', 'Sandbox')}
          </button>
        </div>
      </div>

      {sceneModalOpen && (
        <div className="modal-backdrop" onClick={() => setSceneModalOpen(false)}>
          <div
            className="modal"
            style={{ width: 'min(480px, 92vw)' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <h3 style={{ margin: 0 }}>{bi('新建一键开工/收工场景', 'New Scene Routine')}</h3>
              <button type="button" className="btn btn-sm" onClick={() => setSceneModalOpen(false)}>
                <X size={13} />
              </button>
            </div>
            <div className="field">
              <label>{bi('场景名称', 'Scene Name')}</label>
              <input
                className="input"
                value={sceneName}
                onChange={(e) => setSceneName(e.target.value)}
                placeholder={bi('例如：早间跨境运营开工 / AI 开发模式', 'e.g. Morning E-Commerce / AI Coding')}
              />
            </div>
            <div className="field">
              <label>{bi('勾选要编排的工作空间', 'Select Workspaces')}</label>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 170, overflowY: 'auto' }}>
                {workspaces.map((w) => {
                  const checked = sceneWsIds.includes(w.id)
                  return (
                    <label
                      key={w.id}
                      style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 12.5, cursor: 'pointer' }}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) =>
                          setSceneWsIds((prev) =>
                            e.target.checked ? [...prev, w.id] : prev.filter((id) => id !== w.id),
                          )
                        }
                      />
                      <span>{w.name}</span>
                    </label>
                  )
                })}
              </div>
            </div>
            <div className="field-row">
              <div className="field">
                <label>{bi('错峰间隔（秒）', 'Stagger Delay (s)')}</label>
                <input
                  type="number"
                  className="input mono"
                  min={0}
                  max={30}
                  value={staggerSecs}
                  onChange={(e) =>
                    setStaggerSecs(Math.max(0, Math.min(30, Math.trunc(Number(e.target.value) || 0))))
                  }
                />
              </div>
              <div className="field">
                <label>{bi('收工动作', 'Tidy Action')}</label>
                <select
                  className="select"
                  value={closeAction}
                  onChange={(e) =>
                    setCloseAction(e.target.value as 'pause_non_bg' | 'keep_lines')
                  }
                >
                  <option value="pause_non_bg">{bi('暂停关联专线并清理沙盒', 'Pause lines & clean sandboxes')}</option>
                  <option value="keep_lines">{bi('保持专线在线（仅清理沙盒）', 'Keep lines active')}</option>
                </select>
              </div>
            </div>
            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-sm" onClick={() => setSceneModalOpen(false)}>
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!sceneName.trim() || sceneWsIds.length === 0 || busyAction !== null}
                onClick={() => void handleCreateScene()}
              >
                {bi('保存场景', 'Save Scene')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
