import {
  Activity,
  Flame,
  Globe,
  Layers,
  Power,
  Search,
  Settings,
  ShieldAlert,
  Sparkles,
  Store,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import type { DashboardState } from '../types'

export interface CommandPaletteItem {
  id: string
  category: string
  label: string
  sublabel?: string
  danger?: boolean
  icon: 'nav' | 'line' | 'workspace' | 'scene' | 'sandbox' | 'panic'
  onSelect: () => void
}

export function CommandPalette({
  open,
  state,
  masked = false,
  bi,
  onClose,
  onNavigate,
  onGoRoutingTab,
  onGoSettingsSection,
  onFocusLine,
  onLaunchWorkspace,
  onLaunchSandbox,
  onRunScene,
  onPanicPauseAll,
  onStartBrowserPairing,
  onCopyPairingCode,
  onLaunchAntigravity,
}: {
  open: boolean
  state: DashboardState
  masked?: boolean
  bi: (zh: string, en: string) => string
  onClose: () => void
  onNavigate: (tab: string) => void
  onGoRoutingTab?: (subTab: 'pac' | 'isolated') => void
  onGoSettingsSection?: (section: string) => void
  onFocusLine: (lineId: string) => void
  onLaunchWorkspace: (wsId: string) => void
  onLaunchSandbox: (lineId: string) => void
  onRunScene: (sceneId: string) => void
  onPanicPauseAll: () => void
  onStartBrowserPairing?: () => void
  onCopyPairingCode?: () => void
  onLaunchAntigravity?: () => void
}) {
  const [query, setQuery] = useState('')
  const [selectedIdx, setSelectedIdx] = useState(0)
  const inputRef = useRef<HTMLInputElement | null>(null)
  const listRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (open) {
      setQuery('')
      setSelectedIdx(0)
      setTimeout(() => inputRef.current?.focus(), 20)
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    const activeEl = listRef.current?.querySelector<HTMLElement>('[data-cmd-active="true"]')
    activeEl?.scrollIntoView({ block: 'nearest' })
  }, [open, selectedIdx])

  const items = useMemo<CommandPaletteItem[]>(() => {
    const routerPortLabel = masked
      ? ':••••'
      : `:${state.config.smartRouter?.listenPort || 18100}`
    const out: CommandPaletteItem[] = [
      {
        id: 'nav-overview',
        category: bi('页面跳转', 'Navigate'),
        label: bi('前往：总览守护', 'Go to Overview'),
        icon: 'nav',
        onSelect: () => onNavigate('dashboard'),
      },
      {
        id: 'nav-browser-rules',
        category: bi('页面跳转', 'Navigate'),
        label: bi(
          `前往：日常浏览器分流（网站勾选 + ${routerPortLabel} 智能总口）`,
          `Go to Browser Routing (Sites + ${routerPortLabel} Smart Router)`,
        ),
        icon: 'nav',
        onSelect: () => (onGoRoutingTab ? onGoRoutingTab('pac') : onNavigate('browser-rules')),
      },
      {
        id: 'nav-ai-apps',
        category: bi('页面跳转', 'Navigate'),
        label: bi('前往：AI 客户端与开发（反重力 / Cursor / Claude）', 'Go to AI Clients & Dev Hub'),
        icon: 'nav',
        onSelect: () => onNavigate('ai-apps'),
      },
      {
        id: 'nav-workspaces-isolated',
        category: bi('页面跳转', 'Navigate'),
        label: bi(
          '前往：多账号隔离空间（独立浏览器 & 终端）',
          'Go to Isolated Workspaces',
        ),
        icon: 'nav',
        onSelect: () => (onGoRoutingTab ? onGoRoutingTab('isolated') : onNavigate('workspaces')),
      },
      {
        id: 'nav-router-gateway',
        category: bi('页面跳转', 'Navigate'),
        label: bi('前往：路由器与常驻网关（v1.4 预告）', 'Go to Router & Gateway (v1.4 Preview)'),
        icon: 'nav',
        onSelect: () => onNavigate('router-gateway'),
      },
      ...(onStartBrowserPairing
        ? ([
            {
              id: 'action-pair-ext',
              category: bi('快捷动作', 'Action'),
              label: bi('⚡ 一键免码配对浏览器扩展（Chrome / Edge / Firefox）', 'Pair Browser Extension in 1 Click'),
              icon: 'workspace',
              onSelect: () => onStartBrowserPairing(),
            },
          ] as CommandPaletteItem[])
        : []),
      ...(onCopyPairingCode
        ? ([
            {
              id: 'action-copy-ext-code',
              category: bi('快捷动作', 'Action'),
              label: bi('复制浏览器扩展手动配对码（端口:令牌）', 'Copy Browser Extension Pairing Code'),
              icon: 'workspace',
              onSelect: () => onCopyPairingCode(),
            },
          ] as CommandPaletteItem[])
        : []),
      ...(onLaunchAntigravity
        ? ([
            {
              id: 'action-launch-antigravity',
              category: bi('AI 客户端', 'AI Client'),
              label: bi('⚡ 用固定 IP 一键启动 Google Antigravity（反重力）', 'Launch Google Antigravity on Fixed IP'),
              icon: 'sandbox',
              onSelect: () => onLaunchAntigravity(),
            },
          ] as CommandPaletteItem[])
        : []),
      {
        id: 'nav-lines',
        category: bi('页面跳转', 'Navigate'),
        label: bi('前往：固定 IP 池与链路体检', 'Go to Fixed IP Pool'),
        icon: 'nav',
        onSelect: () => onNavigate('pool'),
      },
      {
        id: 'nav-traffic',
        category: bi('页面跳转', 'Navigate'),
        label: bi('前往：实时连接与流量账本', 'Go to Live Traffic & Ledger'),
        icon: 'nav',
        onSelect: () => onNavigate('monitor'),
      },
      {
        id: 'nav-providers',
        category: bi('页面跳转', 'Navigate'),
        label: bi('前往：服务商口碑雷达与 ROI 账本', 'Go to Providers, Radar & ROI'),
        icon: 'nav',
        onSelect: () => onNavigate('providers'),
      },
      {
        id: 'nav-settings',
        category: bi('页面跳转', 'Navigate'),
        label: bi('前往：设置总览（本机上网通道与守护）', 'Go to Settings'),
        icon: 'nav',
        onSelect: () => onNavigate('settings'),
      },
      ...(onGoSettingsSection
        ? ([
            {
              id: 'nav-settings-ext',
              category: bi('设置直达', 'Settings'),
              label: bi('设置：浏览器扩展配对与本地 API', 'Settings: Browser Extension Pairing'),
              icon: 'nav',
              onSelect: () => onGoSettingsSection('browserExt'),
            },
            {
              id: 'nav-settings-ai',
              category: bi('设置直达', 'Settings'),
              label: bi('设置：AI Agent 编排授权与 MCP / CLI 接入', 'Settings: AI Agent MCP & CLI Setup'),
              icon: 'nav',
              onSelect: () => onGoSettingsSection('ai'),
            },
            {
              id: 'nav-settings-remote',
              category: bi('设置直达', 'Settings'),
              label: bi('设置：局域网手机遥控台 & 全局紧急熔断热键', 'Settings: Mobile Remote & Emergency Hotkey'),
              icon: 'nav',
              onSelect: () => onGoSettingsSection('remote'),
            },
            {
              id: 'nav-settings-alerts',
              category: bi('设置直达', 'Settings'),
              label: bi('设置：Webhook / Telegram 离线告警推送', 'Settings: Webhook & Telegram Alerts'),
              icon: 'nav',
              onSelect: () => onGoSettingsSection('alerts'),
            },
            {
              id: 'nav-settings-backup',
              category: bi('设置直达', 'Settings'),
              label: bi('设置：AES-256 加密备份与换机同步', 'Settings: Encrypted Backup & Sync'),
              icon: 'nav',
              onSelect: () => onGoSettingsSection('backup'),
            },
          ] as CommandPaletteItem[])
        : []),
    ]

    for (const sc of state.config.scenes ?? []) {
      out.push({
        id: `scene:${sc.id}`,
        category: bi('一键场景', 'Scene'),
        label: bi(`启动场景：${sc.name}`, `Run Scene: ${sc.name}`),
        sublabel: bi(`${sc.workspaceIds.length} 个工作空间错峰开工`, `${sc.workspaceIds.length} workspaces`),
        icon: 'scene',
        onSelect: () => onRunScene(sc.id),
      })
    }

    for (const ws of state.config.workspaces) {
      const wsLine = state.config.lines.find((l) => l.id === ws.lineId)
      const wsSnap = state.snapshots.find((s) => s.lineId === ws.lineId)
      if (!wsLine || !wsLine.enabled || wsLine.standby || (wsSnap && wsSnap.gateState !== 'active')) {
        continue
      }
      const wsKindLabel =
        ws.kind === 'browser'
          ? bi('隔离浏览器', 'Isolated Browser')
          : ws.kind === 'terminal'
            ? bi('项目终端', 'Project Terminal')
            : bi('桌面应用', 'Desktop App')
      out.push({
        id: `ws:${ws.id}`,
        category: bi('工作空间', 'Workspace'),
        label: bi(`核验并启动：${ws.name}`, `Verify & Launch: ${ws.name}`),
        sublabel: wsKindLabel,
        icon: 'workspace',
        onSelect: () => onLaunchWorkspace(ws.id),
      })
    }

    for (const line of state.config.lines.filter((l) => !l.standby && l.localPort > 0)) {
      const portDisp = masked ? '••••' : String(line.localPort)
      const snap = state.snapshots.find((s) => s.lineId === line.id)
      out.push({
        id: `line:${line.id}`,
        category: bi('固定专线', 'Line'),
        label: `${line.name} (:${portDisp})`,
        sublabel: line.regionTag || line.providerName || undefined,
        icon: 'line',
        onSelect: () => onFocusLine(line.id),
      })
      if (line.enabled && snap?.listening && snap?.gateState === 'active') {
        out.push({
          id: `sandbox:${line.id}`,
          category: bi('临时沙盒', 'Ephemeral'),
          label: bi(`启动阅后即焚临时沙盒 · ${line.name}`, `Launch Burn-After-Use Sandbox · ${line.name}`),
          sublabel: `127.0.0.1:${portDisp}`,
          icon: 'sandbox',
          onSelect: () => onLaunchSandbox(line.id),
        })
      }
    }

    // Keep emergency Panic Kill at the end so pressing Enter immediately after Ctrl+K
    // (or confirming CJK IME composition) never triggers an accidental network kill-switch.
    out.push({
      id: 'panic-all',
      category: bi('安全急停', 'Emergency'),
      label: bi('一键紧急熔断：物理暂停全部固定专线与 AI 租借', 'Emergency Panic Kill: Pause All Lines & Agent Leases'),
      sublabel: 'Fail-Closed Kill-Switch',
      danger: true,
      icon: 'panic',
      onSelect: () => onPanicPauseAll(),
    })

    return out
  }, [
    state,
    masked,
    bi,
    onNavigate,
    onGoRoutingTab,
    onGoSettingsSection,
    onFocusLine,
    onLaunchWorkspace,
    onLaunchSandbox,
    onRunScene,
    onPanicPauseAll,
    onStartBrowserPairing,
    onCopyPairingCode,
    onLaunchAntigravity,
  ])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return items.slice(0, 60)
    return items
      .filter(
        (it) =>
          it.label.toLowerCase().includes(q) ||
          it.category.toLowerCase().includes(q) ||
          (it.sublabel ?? '').toLowerCase().includes(q),
      )
      .slice(0, 40)
  }, [items, query])

  if (!open) return null

  const renderIcon = (kind: CommandPaletteItem['icon']) => {
    switch (kind) {
      case 'panic':
        return <ShieldAlert size={14} color="var(--gh-danger-fg)" />
      case 'scene':
        return <Sparkles size={14} color="var(--gh-accent)" />
      case 'sandbox':
        return <Flame size={14} color="var(--amber)" />
      case 'workspace':
        return <Globe size={14} color="var(--gh-accent)" />
      case 'line':
        return <Layers size={14} color="var(--gh-success-fg)" />
      default:
        return <Activity size={14} color="var(--gh-fg-muted)" />
    }
  }

  return (
    <div
      className="modal-backdrop"
      style={{ alignItems: 'flex-start', paddingTop: '10vh' }}
      onClick={onClose}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          e.preventDefault()
          onClose()
        }
      }}
    >
      <div
        className="modal"
        style={{ width: 'min(580px, 94vw)', padding: 0, overflow: 'hidden', gap: 0 }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            padding: '10px 14px',
            borderBottom: '1px solid var(--gh-border)',
          }}
        >
          <Search size={15} color="var(--gh-fg-muted)" />
          <input
            ref={inputRef}
            className="input"
            style={{ border: 'none', background: 'transparent', boxShadow: 'none', padding: 0, flex: 1 }}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setSelectedIdx(0)
            }}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.keyCode === 229) return
              if (e.key === 'Escape') {
                e.preventDefault()
                onClose()
              } else if (e.key === 'ArrowDown') {
                e.preventDefault()
                setSelectedIdx((i) => Math.min(Math.max(0, filtered.length - 1), i + 1))
              } else if (e.key === 'ArrowUp') {
                e.preventDefault()
                setSelectedIdx((i) => Math.max(0, i - 1))
              } else if (e.key === 'Enter' && filtered[selectedIdx]) {
                e.preventDefault()
                filtered[selectedIdx].onSelect()
                onClose()
              }
            }}
            placeholder={bi(
              '输入命令、专线名、工作空间或场景…（↑↓ 切换，Enter 执行）',
              'Type a command, line, workspace, or scene…',
            )}
          />
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose}>
            <X size={13} />
          </button>
        </div>

        <div ref={listRef} style={{ maxHeight: 380, overflowY: 'auto', padding: 6 }}>
          {filtered.length === 0 ? (
            <div className="empty-state" style={{ padding: 20 }}>
              {bi('没有匹配的快捷指令', 'No matching commands')}
            </div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                data-cmd-active={idx === selectedIdx ? 'true' : undefined}
                onMouseEnter={() => setSelectedIdx(idx)}
                onClick={() => {
                  item.onSelect()
                  onClose()
                }}
                style={{
                  width: '100%',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                  padding: '8px 10px',
                  borderRadius: 7,
                  border: 'none',
                  textAlign: 'left',
                  cursor: 'pointer',
                  background:
                    idx === selectedIdx ? 'var(--gh-subtle)' : 'transparent',
                  color: item.danger ? 'var(--gh-danger-fg)' : 'var(--gh-fg)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
                  {renderIcon(item.icon)}
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13, fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {item.label}
                    </div>
                    {item.sublabel && (
                      <div className="muted mono" style={{ fontSize: 11 }}>
                        {item.sublabel}
                      </div>
                    )}
                  </div>
                </div>
                <span className="pill" style={{ flexShrink: 0 }}>
                  {item.category}
                </span>
              </button>
            ))
          )}
        </div>

        <div
          className="muted"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '7px 14px',
            borderTop: '1px solid var(--gh-border-muted)',
            fontSize: 11,
            background: 'var(--gh-subtle)',
          }}
        >
          <span>Ctrl+K / Cmd+K</span>
          <span>
            <Power size={10} style={{ verticalAlign: -1, marginRight: 3 }} />
            <Store size={10} style={{ verticalAlign: -1, marginRight: 3 }} />
            <Settings size={10} style={{ verticalAlign: -1 }} />
          </span>
        </div>
      </div>
    </div>
  )
}
