import {
  AlertTriangle,
  AppWindow,
  Bot,
  Camera,
  Check,
  ChevronDown,
  ChevronUp,
  Cookie,
  Copy,
  Disc,
  Download,
  Eraser,
  ExternalLink,
  FileCode2,
  FolderOpen,
  Globe,
  Layers,
  Lock,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { CHROME_STORE_URL, EDGE_STORE_URL, FIREFOX_STORE_URL, openExternal } from '../api'
import { actionMenuStyle, listenForMenuDismiss, type ActionMenuStyle } from '../utils/action-menu'
import { ExtensionStoreInstallBar, type ExtensionStoreBrowser } from './ExtensionStoreInstallBar'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from '../data/geo-places'
import {
  APP_PRESET_CATEGORIES,
  DESKTOP_APP_PRESETS,
  evaluateSitePresetStatus,
  normalizePacRuleTarget,
  SITE_PRESET_CATEGORIES,
  SITE_ROUTING_PRESETS,
  splitCustomPacTargets,
  type AppPresetCategory,
  type DesktopAppPreset,
  type SitePresetCategory,
  type SiteRoutingPreset,
} from '../data/routing-presets'
import {
  BrandIcon,
  PRESET_CATEGORIES,
  WORKSPACE_PRESETS,
  type PresetCategoryId,
  type WorkspacePreset,
} from '../data/workspace-presets'
import type {
  AppRouteBinding,
  BrowserKind,
  DashboardState,
  LocalRoutingPresetsResponse,
  RemoteRoutingPresets,
  WorkspaceConfig,
  WorkspaceKind,
} from '../types'
import { AgentSnippetModal } from './AgentSnippetModal'
import { CookieBridgeModal } from './CookieBridgeModal'
import { RuleRecorderModal } from './RuleRecorderModal'
import { SceneRoutineBar } from './SceneRoutineBar'
import { SmartRouterBar } from './SmartRouterBar'
import { SnapshotModal } from './SnapshotModal'

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

function isGeckoBrowser(
  browserKind?: BrowserKind | null,
  customPath?: string | null,
): boolean {
  if (browserKind === 'firefox' || browserKind === 'camoufox') return true
  if (browserKind === 'custom' && /camoufox|firefox/i.test(customPath ?? '')) return true
  return false
}

function classifyPacTarget(
  target: string,
  bi: (zh: string, en: string) => string,
): { label: string; isIp: boolean } {
  const clean = target.trim()
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(clean)) {
    return { label: 'CIDR · isInNet', isIp: true }
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean) || clean.includes(':')) {
    return { label: bi('单 IP 精确', 'Exact IP'), isIp: true }
  }
  return { label: bi('域名 + 子域', 'Domain + Sub'), isIp: false }
}

export type RoutingSubTab = 'pac' | 'isolated' | 'apps'

export function WorkspacesView({
  state,
  sitePresets = SITE_ROUTING_PRESETS,
  appPresets = DESKTOP_APP_PRESETS,
  localPresets,
  presetsVersionLabel,
  onHotReloadPresets,
  onOpenLocalPresetsFile,
  onSaveLocalPresets,
  bi,
  busy,
  masked = false,
  subTab,
  onSubTabChange,
  focusMode = 'all',
  onGoAiApps,
  onStartBrowserPairing,
  onInstallFromStore,
  onSaveWorkspace,
  onDeleteWorkspace,
  onLaunch,
  onExportWorkspaceBundle,
  onImportWorkspaceBundle,
  onExportRulePack,
  onImportRulePack,
  onToggleBypassHeavy,
  onAddBypassDomain,
  onBatchAddBypassDomains,
  onSyncLineWhitelist,
  onRemoveBypassDomain,
  onToggleTunBypassDirect,
  onAddDirectDomains,
  onRemoveDirectDomain,
  onRemoveDirectDomains,
  onClearDirectDomains,
  onCreateShortcut,
  onClearCache,
  onOpenProfileDir,
  onUpsertPacRule,
  onBatchUpsertPacRules,
  onBatchDeletePacRules,
  onDeletePacRule,
  onWriteProjectEnv,
  onUpsertAppRoute,
  onDeleteAppRoute,
  onCopyText,
  onRefreshState,
  onNotify,
}: {
  state: DashboardState
  sitePresets?: SiteRoutingPreset[]
  appPresets?: DesktopAppPreset[]
  localPresets?: LocalRoutingPresetsResponse | null
  presetsVersionLabel?: string
  onHotReloadPresets?: () => Promise<void>
  onOpenLocalPresetsFile?: () => Promise<void>
  onSaveLocalPresets?: (presets: RemoteRoutingPresets) => Promise<void>
  bi: (zh: string, en: string) => string
  busy: string | null
  masked?: boolean
  subTab: RoutingSubTab
  onSubTabChange: (tab: RoutingSubTab) => void
  focusMode?: 'all' | 'browser-rules' | 'isolated'
  onGoAiApps?: () => void
  onStartBrowserPairing?: () => void
  onInstallFromStore?: (kind: ExtensionStoreBrowser, viaFixedLine?: boolean) => void
  onSaveWorkspace: (ws: WorkspaceConfig) => Promise<void>
  onDeleteWorkspace: (id: string) => Promise<void>
  onLaunch: (id: string) => void
  onExportWorkspaceBundle: (wsId: string, passphrase: string, wsName: string) => Promise<void>
  onImportWorkspaceBundle: (
    bundleJson: string,
    passphrase: string,
    targetLineId?: string | null,
  ) => Promise<void>
  onExportRulePack: (name: string, description: string) => Promise<void>
  onImportRulePack: (packJson: string, targetLineId: string) => Promise<void>
  onToggleBypassHeavy: (enabled: boolean) => Promise<void>
  onAddBypassDomain: (domain: string) => Promise<void>
  onBatchAddBypassDomains?: (domains: string[]) => Promise<void>
  onSyncLineWhitelist?: (lineId: string, domains: string[]) => Promise<void>
  onRemoveBypassDomain: (domain: string) => Promise<void>
  onToggleTunBypassDirect?: (enabled: boolean) => Promise<void>
  onAddDirectDomains?: (domains: string[]) => Promise<void>
  onRemoveDirectDomain?: (domain: string) => Promise<void>
  onRemoveDirectDomains?: (domains: string[]) => Promise<void>
  onClearDirectDomains?: () => Promise<void>
  onCreateShortcut: (id: string) => void
  onClearCache: (id: string) => void
  onOpenProfileDir: (id: string) => void
  onUpsertPacRule: (domain: string, lineId: string, note?: string) => Promise<void>
  onBatchUpsertPacRules: (
    domains: string[],
    lineId: string,
    note?: string,
    onlyMissing?: boolean,
    presetId?: string | null,
  ) => Promise<void>
  onBatchDeletePacRules: (
    domains: string[],
    label?: string,
    sourcePresetId?: string | null,
  ) => Promise<void>
  onDeletePacRule: (ruleId: string) => Promise<void>
  onWriteProjectEnv: (projectDir: string, lineId: string) => Promise<void>
  onUpsertAppRoute: (route: AppRouteBinding) => Promise<void>
  onDeleteAppRoute: (routeId: string) => Promise<void>
  onCopyText: (text: string, label: string) => void
  onRefreshState?: () => Promise<void>
  onNotify?: (kind: 'ok' | 'error', text: string) => void
}) {
  const { config, browsers, probes, snapshots, workspaceRuntime } = state

  const activeLines = useMemo(
    () => config.lines.filter((l) => !l.standby && l.localPort > 0),
    [config.lines],
  )

  // Site / IP Checkbox Wall state
  const [pacLineId, setPacLineId] = useState(
    () => config.lines.find((l) => !l.standby && l.localPort > 0)?.id ?? '',
  )
  const [siteCat, setSiteCat] = useState<'all' | 'enabled' | SitePresetCategory>('all')
  const [siteSearch, setSiteSearch] = useState('')
  const [pinChecked, setPinChecked] = useState(true)
  const [showAllSites, setShowAllSites] = useState(false)
  const [customGroupModalOpen, setCustomGroupModalOpen] = useState(false)
  const [editingCustomGroupId, setEditingCustomGroupId] = useState<string | null>(null)
  const [cgName, setCgName] = useState('')
  const [cgCategory, setCgCategory] = useState<SitePresetCategory>('ai')
  const [cgDomainsText, setCgDomainsText] = useState('')
  const [cgBindNow, setCgBindNow] = useState(true)
  const [cgError, setCgError] = useState<string | null>(null)
  const [cgSaving, setCgSaving] = useState(false)
  const [pacDomain, setPacDomain] = useState('')
  const [pacNote, setPacNote] = useState('')
  const [showAllPacRules, setShowAllPacRules] = useState(false)
  const [pacBottomTab, setPacBottomTab] = useState<'custom' | 'direct' | 'bypass'>('custom')
  const [directInput, setDirectInput] = useState('')
  const [ruleToolsMenu, setRuleToolsMenu] = useState<ActionMenuStyle | null>(null)
  const [localEditorOpen, setLocalEditorOpen] = useState(false)
  const [localEditorText, setLocalEditorText] = useState('')
  const [localEditorError, setLocalEditorError] = useState<string | null>(null)
  const [recorderOpen, setRecorderOpen] = useState(false)

  // Isolated Workspaces state
  const [presetsModalOpen, setPresetsModalOpen] = useState(false)
  const [presetCat, setPresetCat] = useState<'all' | PresetCategoryId>('all')
  const [presetSearch, setPresetSearch] = useState('')
  const [quickLineId, setQuickLineId] = useState<string>(
    () => config.lines.find((l) => !l.standby && l.localPort > 0)?.id ?? '',
  )
  const [wsFilter, setWsFilter] = useState<'all' | PresetCategoryId>('all')
  const [menuState, setMenuState] = useState<{
    wsId: string
    style: ActionMenuStyle
  } | null>(null)

  // Custom / Edit workspace modal state
  const [open, setOpen] = useState(false)
  const [editingWs, setEditingWs] = useState<WorkspaceConfig | null>(null)
  const [draftPresetId, setDraftPresetId] = useState<string | null>(null)
  const [draftCategory, setDraftCategory] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [kind, setKind] = useState<WorkspaceKind>('browser')
  const [lineId, setLineId] = useState(
    () => config.lines.find((l) => !l.standby && l.localPort > 0)?.id ?? '',
  )
  const [browser, setBrowser] = useState<BrowserKind>(browsers[0]?.kind ?? 'chrome')
  const [urlsText, setUrlsText] = useState('https://anchor-ip.cc/check/')
  const [projectDir, setProjectDir] = useState('')
  const [appCommand, setAppCommand] = useState('')
  const [preflightCheck, setPreflightCheck] = useState(true)
  const [blockWebrtcLeak, setBlockWebrtcLeak] = useState(true)
  const [disableQuic, setDisableQuic] = useState(true)
  const [alignTimezoneLang, setAlignTimezoneLang] = useState(true)
  const [cdpEnabled, setCdpEnabled] = useState(false)
  const [cdpPort, setCdpPort] = useState<string>('19222')
  const [customBrowserPath, setCustomBrowserPath] = useState('')
  const [snapshotTarget, setSnapshotTarget] = useState<WorkspaceConfig | null>(null)
  const [cookieTarget, setCookieTarget] = useState<WorkspaceConfig | null>(null)
  const [agentSnippetTarget, setAgentSnippetTarget] = useState<WorkspaceConfig | null>(null)

  // Rule Pack & Heavy-Domain Bypass UI state
  const [bypassInput, setBypassInput] = useState('')
  const [rulePackModal, setRulePackModal] = useState<'export' | 'import' | null>(null)
  const [packName, setPackName] = useState(() =>
    bi('跨境电商 + AI 常用分流包', 'E-Commerce + AI Starter Rule Pack'),
  )
  const [packDesc, setPackDesc] = useState('')
  const [packImportJson, setPackImportJson] = useState('')

  // Encrypted Workspace Migration Bundle UI state
  const [wsExportTarget, setWsExportTarget] = useState<WorkspaceConfig | null>(null)
  const [wsBundlePass, setWsBundlePass] = useState('')
  const [wsImportOpen, setWsImportOpen] = useState(false)
  const [wsImportJson, setWsImportJson] = useState('')
  const [wsImportPass, setWsImportPass] = useState('')
  const [wsImportLineId, setWsImportLineId] = useState(
    () => config.lines.find((l) => !l.standby && l.localPort > 0)?.id ?? '',
  )

  // Desktop App Checkbox Wall state
  const [appLineId, setAppLineId] = useState(
    () => config.lines.find((l) => !l.standby && l.localPort > 0)?.id ?? '',
  )
  const [appCat, setAppCat] = useState<'all' | AppPresetCategory>('all')
  const [appSearch, setAppSearch] = useState('')
  const [appName, setAppName] = useState('')
  const [appExe, setAppExe] = useState('')
  const [includeChildren, setIncludeChildren] = useState(true)

  useEffect(() => {
    if (!menuState && !ruleToolsMenu) return
    return listenForMenuDismiss(() => {
      setMenuState(null)
      setRuleToolsMenu(null)
    })
  }, [menuState, ruleToolsMenu])

  const openRuleToolsMenu = (e: React.MouseEvent<HTMLButtonElement>) => {
    e.stopPropagation()
    setMenuState(null)
    if (ruleToolsMenu) {
      setRuleToolsMenu(null)
      return
    }
    setRuleToolsMenu(actionMenuStyle(e.currentTarget))
  }

  const openLocalPresetEditor = () => {
    setRuleToolsMenu(null)
    setLocalEditorError(null)
    const starter: RemoteRoutingPresets = localPresets?.presets ?? {
      version: 'local-custom-1',
      updatedAt: new Date().toISOString().slice(0, 10),
      sitePresets: [
        {
          id: 'site-claude',
          domains: [
            'claude.ai',
            'claude.com',
            'anthropic.com',
            'claudeusercontent.com',
            '160.79.104.0/23',
            '153.61.224.0/22',
          ],
        },
      ],
      appPresets: [],
      heavyBypassDomains: [],
    }
    setLocalEditorText(JSON.stringify(starter, null, 2))
    setLocalEditorOpen(true)
  }

  const handleSaveLocalEditor = async () => {
    if (!onSaveLocalPresets) return
    try {
      const parsed = JSON.parse(localEditorText) as RemoteRoutingPresets
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        setLocalEditorError(bi('请输入合法的 JSON 对象结构', 'Please provide a valid JSON object'))
        return
      }
      setLocalEditorError(null)
      await onSaveLocalPresets(parsed)
      setLocalEditorOpen(false)
    } catch (err) {
      setLocalEditorError(String(err))
    }
  }

  const effectivePacLine =
    activeLines.find((l) => l.id === pacLineId)?.id ?? activeLines[0]?.id ?? ''
  const effectiveQuickLine =
    activeLines.find((l) => l.id === quickLineId)?.id ?? activeLines[0]?.id ?? ''
  const effectiveAppLine =
    activeLines.find((l) => l.id === appLineId)?.id ?? activeLines[0]?.id ?? ''
  const effectiveWsImportLine =
    activeLines.find((l) => l.id === wsImportLineId)?.id ?? effectiveQuickLine

  // Map normalized domain -> PacRule for O(1) checkbox state lookup
  const pacByDomain = useMemo(() => {
    const map = new Map<string, (typeof config.pacRules)[number]>()
    for (const r of config.pacRules) {
      if (r.enabled) map.set(r.domain.trim().toLowerCase(), r)
    }
    return map
  }, [config.pacRules])

  const allPresetDomains = useMemo(() => {
    const set = new Set<string>()
    for (const p of sitePresets) {
      for (const d of p.domains) set.add(d.toLowerCase())
    }
    return set
  }, [sitePresets])

  const customPacRules = useMemo(
    () => config.pacRules.filter((r) => !allPresetDomains.has(r.domain.trim().toLowerCase())),
    [config.pacRules, allPresetDomains],
  )

  const checkedSitePresetCount = useMemo(
    () =>
      sitePresets.filter(
        (p) => evaluateSitePresetStatus(p, pacByDomain).state === 'checked',
      ).length,
    [sitePresets, pacByDomain],
  )

  const configuredDomains = useMemo(
    () => new Set(config.pacRules.map((r) => r.domain.trim().toLowerCase())),
    [config.pacRules],
  )
  const partialSitePresets = useMemo(
    () => sitePresets.flatMap((preset) => {
      const { state, otherLineId } = evaluateSitePresetStatus(preset, pacByDomain)
      if (state !== 'partial' || !otherLineId || !activeLines.some((l) => l.id === otherLineId)) return []
      const missing = preset.domains.filter((d) => !configuredDomains.has(d.toLowerCase()))
      return missing.length ? [{ preset, missing, lineId: otherLineId }] : []
    }),
    [sitePresets, pacByDomain, activeLines, configuredDomains],
  )

  const handleCompleteAllPartialPresets = async () => {
    for (const { preset, missing, lineId } of partialSitePresets) {
      await onBatchUpsertPacRules(missing, lineId, bi(preset.nameZh, preset.nameEn), true, preset.id)
    }
  }

  const openCustomGroupModal = (preset?: SiteRoutingPreset | null, seedDomain?: string) => {
    setCgError(null)
    if (preset?.isCustom) {
      setEditingCustomGroupId(preset.id)
      setCgName(preset.nameZh)
      setCgCategory(preset.category)
      setCgDomainsText(preset.domains.join('\n'))
      setCgBindNow(false)
    } else {
      setEditingCustomGroupId(null)
      setCgName(seedDomain ? seedDomain.replace(/^\*\./, '').split('/')[0] : '')
      setCgCategory(siteCat !== 'all' && siteCat !== 'enabled' ? siteCat : 'ai')
      setCgDomainsText(seedDomain ?? '')
      setCgBindNow(true)
    }
    setCustomGroupModalOpen(true)
  }

  const getProtectedDomains = (
    excludedPresetIds: Set<string>,
    removingDomains?: Set<string>,
  ): Set<string> => {
    const protectedSet = new Set<string>()
    for (const p of sitePresets) {
      if (excludedPresetIds.has(p.id)) continue
      const st = evaluateSitePresetStatus(p, pacByDomain).state
      let isActive = st === 'checked' || st === 'other-line'
      if (!isActive && st === 'partial') {
        isActive = p.domains.some((raw) => {
          const norm = normalizePacRuleTarget(raw)
          if (!norm) return false
          const rule = pacByDomain.get(norm)
          if (!rule) return false
          if (rule.presetId === p.id) return true
          return removingDomains ? !removingDomains.has(norm) : true
        })
      }
      if (isActive) {
        for (const d of p.domains) protectedSet.add(normalizePacRuleTarget(d) || d.toLowerCase())
      }
    }
    return protectedSet
  }

  const handleSaveCustomGroup = async () => {
    setCgError(null)
    const trimmedName = cgName.trim()
    if (!trimmedName) {
      setCgError(bi('请输入网站组名称', 'Please enter a site group name'))
      return
    }
    const domains = Array.from(
      new Set(
        splitCustomPacTargets(cgDomainsText)
          .map((d) => normalizePacRuleTarget(d))
          .filter(Boolean),
      ),
    )
    if (domains.length === 0) {
      setCgError(bi('请至少输入一个域名、IP 或 CIDR', 'Enter at least one domain, IP, or CIDR'))
      return
    }
    setCgSaving(true)
    try {
      const id = editingCustomGroupId || `site-custom-${Date.now().toString(36)}`
      const existingCustom = editingCustomGroupId
        ? (localPresets?.presets?.sitePresets ?? []).find((p) => p.id === editingCustomGroupId)
        : undefined
      const shortCode = trimmedName
        .replace(/[^a-zA-Z0-9\u4e00-\u9fa5]/g, '')
        .slice(0, 2)
        .toUpperCase() || 'CU'
      const baseLayer: RemoteRoutingPresets = {
        version: localPresets?.presets?.version ?? 'local',
        updatedAt: new Date().toISOString(),
        sitePresets: [...(localPresets?.presets?.sitePresets ?? [])],
        appPresets: [...(localPresets?.presets?.appPresets ?? [])],
        heavyBypassDomains: [...(localPresets?.presets?.heavyBypassDomains ?? [])],
      }
      const patch = {
        id,
        category: cgCategory,
        nameZh: trimmedName,
        nameEn: trimmedName,
        descZh: existingCustom?.descZh ?? '自定义网站组',
        descEn: existingCustom?.descEn ?? 'Custom site group',
        shortCode,
        badgeBg: existingCustom?.badgeBg ?? '#2563EB',
        badgeFg: existingCustom?.badgeFg ?? '#FFFFFF',
        domains,
        hidden: false,
      }
      const list = baseLayer.sitePresets ?? []
      const existingIdx = list.findIndex((p) => p.id === id)
      baseLayer.sitePresets =
        existingIdx >= 0
          ? list.map((p, i) => (i === existingIdx ? patch : p))
          : [...list, patch]
      if (onSaveLocalPresets) {
        await onSaveLocalPresets(baseLayer)
      }
      if (existingCustom?.domains?.length) {
        const nextSet = new Set(domains.map((d) => d.toLowerCase()))
        const candidateOrphans = existingCustom.domains
          .map((d) => normalizePacRuleTarget(d))
          .filter((d) => d && !nextSet.has(d))
        const protectedSet = getProtectedDomains(new Set([id]), new Set(candidateOrphans))
        const orphaned = candidateOrphans.filter((d) => !protectedSet.has(d))
        if (orphaned.length > 0) {
          await onBatchDeletePacRules(orphaned, trimmedName, id)
        }
      }
      if (cgBindNow && effectivePacLine) {
        await onBatchUpsertPacRules(domains, effectivePacLine, trimmedName, false, id)
      }
      setCustomGroupModalOpen(false)
    } catch (err) {
      setCgError(String(err))
    } finally {
      setCgSaving(false)
    }
  }

  const handleDeleteCustomGroup = async (preset: SiteRoutingPreset) => {
    if (!onSaveLocalPresets) return
    const baseLayer: RemoteRoutingPresets = {
      version: localPresets?.presets?.version ?? 'local',
      updatedAt: new Date().toISOString(),
      sitePresets: (localPresets?.presets?.sitePresets ?? []).filter((p) => p.id !== preset.id),
      appPresets: [...(localPresets?.presets?.appPresets ?? [])],
      heavyBypassDomains: [...(localPresets?.presets?.heavyBypassDomains ?? [])],
    }
    await onSaveLocalPresets(baseLayer)
    const removingSet = new Set(
      preset.domains.map((d) => normalizePacRuleTarget(d) || d.toLowerCase()),
    )
    const protectedSet = getProtectedDomains(new Set([preset.id]), removingSet)
    const removable = preset.domains.filter(
      (d) => !protectedSet.has(normalizePacRuleTarget(d) || d.toLowerCase()),
    )
    if (removable.length > 0) {
      await onBatchDeletePacRules(removable, bi(preset.nameZh, preset.nameEn), preset.id)
    }
  }

  const filteredSitePresets = useMemo(() => {
    const q = siteSearch.trim().toLowerCase()
    const matched = sitePresets.filter((p) => {
      const status = evaluateSitePresetStatus(p, pacByDomain)
      if (siteCat === 'enabled' && status.state === 'unchecked') return false
      if (siteCat !== 'all' && siteCat !== 'enabled' && p.category !== siteCat) return false
      if (!q) return true
      return (
        p.nameZh.toLowerCase().includes(q) ||
        p.nameEn.toLowerCase().includes(q) ||
        p.descZh.toLowerCase().includes(q) ||
        p.descEn.toLowerCase().includes(q) ||
        (p.keywords ?? []).some((k) => k.toLowerCase().includes(q)) ||
        p.domains.some((d) => d.toLowerCase().includes(q))
      )
    })
    if (!pinChecked) return matched
    const rank = (p: SiteRoutingPreset) => {
      const st = evaluateSitePresetStatus(p, pacByDomain, effectivePacLine).state
      if (st === 'checked') return 0
      if (st === 'partial' || st === 'other-line') return 1
      if (p.isCustom) return 2
      if (p.featured) return 3
      return 4
    }
    return [...matched].sort((a, b) => rank(a) - rank(b))
  }, [sitePresets, siteCat, siteSearch, pacByDomain, effectivePacLine, pinChecked])

  const canFoldSites = siteCat === 'all' && !siteSearch.trim()
  const visibleSitePresets = useMemo(() => {
    if (!canFoldSites || showAllSites) return filteredSitePresets
    const important = filteredSitePresets.filter((p) => {
      const st = evaluateSitePresetStatus(p, pacByDomain).state
      return st !== 'unchecked' || Boolean(p.isCustom) || Boolean(p.featured)
    })
    return important.length > 0 ? important : filteredSitePresets.slice(0, 24)
  }, [canFoldSites, showAllSites, filteredSitePresets, pacByDomain])
  const hiddenSitePresetCount = Math.max(0, filteredSitePresets.length - visibleSitePresets.length)

  const allVisibleCheckedOnCurrentLine = useMemo(
    () =>
      Boolean(effectivePacLine) &&
      visibleSitePresets.length > 0 &&
      visibleSitePresets.every(
        (p) => evaluateSitePresetStatus(p, pacByDomain, effectivePacLine).state === 'checked',
      ),
    [visibleSitePresets, pacByDomain, effectivePacLine],
  )

  const handleToggleAllFilteredSites = async () => {
    if (!effectivePacLine || visibleSitePresets.length === 0) return
    const domains = Array.from(new Set(visibleSitePresets.flatMap((p) => p.domains)))
    const catLabel =
      siteCat === 'all'
        ? hiddenSitePresetCount > 0
          ? bi(`当前显示的 ${visibleSitePresets.length} 组网站`, `${visibleSitePresets.length} Visible Websites`)
          : bi('全部常用网站', 'All Websites')
        : siteCat === 'enabled'
          ? bi('已启用网站', 'Enabled Websites')
          : bi(
              SITE_PRESET_CATEGORIES.find((c) => c.id === siteCat)?.zh ?? '当前分类',
              SITE_PRESET_CATEGORIES.find((c) => c.id === siteCat)?.en ?? 'Current Category',
            )
    if (allVisibleCheckedOnCurrentLine) {
      const excludedIds = new Set(visibleSitePresets.map((p) => p.id))
      const removingSet = new Set(
        domains.map((d) => normalizePacRuleTarget(d) || d.toLowerCase()),
      )
      const protectedSet = getProtectedDomains(excludedIds, removingSet)
      const removable = domains.filter(
        (d) => !protectedSet.has(normalizePacRuleTarget(d) || d.toLowerCase()),
      )
      if (removable.length > 0) {
        await onBatchDeletePacRules(removable, catLabel)
      }
    } else {
      await onBatchUpsertPacRules(domains, effectivePacLine, catLabel)
    }
  }

  const handleToggleSitePreset = async (preset: SiteRoutingPreset) => {
    if (!effectivePacLine) return
    const status = evaluateSitePresetStatus(preset, pacByDomain, effectivePacLine)
    if (status.state === 'checked') {
      // Uncheck: preserve domains still shared by any other active preset
      const removingSet = new Set(
        preset.domains.map((d) => normalizePacRuleTarget(d) || d.toLowerCase()),
      )
      const protectedSet = getProtectedDomains(new Set([preset.id]), removingSet)
      const removable = preset.domains.filter(
        (d) => !protectedSet.has(normalizePacRuleTarget(d) || d.toLowerCase()),
      )
      if (removable.length > 0) {
        await onBatchDeletePacRules(removable, bi(preset.nameZh, preset.nameEn), preset.id)
      }
      return
    }
    const missing = preset.domains.filter((d) => !configuredDomains.has(d.toLowerCase()))
    const complete = status.state === 'partial' && missing.length > 0
    const targetLineId =
      complete && status.otherLineId && activeLines.some((l) => l.id === status.otherLineId)
        ? status.otherLineId
        : effectivePacLine
    await onBatchUpsertPacRules(
      complete ? missing : preset.domains,
      targetLineId,
      bi(preset.nameZh, preset.nameEn),
      complete,
      preset.id,
    )
  }

  // Desktop App preset state lookup
  const appByExe = useMemo(() => {
    const map = new Map<string, AppRouteBinding>()
    for (const r of config.appRoutes) {
      if (r.enabled) map.set(r.executableName.trim().toLowerCase(), r)
    }
    return map
  }, [config.appRoutes])

  const filteredAppPresets = useMemo(() => {
    const q = appSearch.trim().toLowerCase()
    return appPresets.filter((p) => {
      if (appCat !== 'all' && p.category !== appCat) return false
      if (!q) return true
      return (
        p.nameZh.toLowerCase().includes(q) ||
        p.nameEn.toLowerCase().includes(q) ||
        p.executableName.toLowerCase().includes(q) ||
        p.descZh.toLowerCase().includes(q)
      )
    })
  }, [appPresets, appCat, appSearch])

  const handleToggleAppPreset = async (preset: DesktopAppPreset) => {
    if (!effectiveAppLine) return
    const existing = appByExe.get(preset.executableName.toLowerCase())
    if (existing && existing.lineId === effectiveAppLine) {
      await onDeleteAppRoute(existing.id)
    } else {
      await onUpsertAppRoute({
        id: existing?.id ?? '',
        appName: bi(preset.nameZh, preset.nameEn),
        executableName: preset.executableName,
        lineId: effectiveAppLine,
        includeChildren: preset.includeChildren,
        enabled: true,
      })
    }
  }

  const filteredPresets = useMemo(() => {
    const q = presetSearch.trim().toLowerCase()
    return WORKSPACE_PRESETS.filter((p) => {
      if (presetCat !== 'all' && p.category !== presetCat) return false
      if (!q) return true
      return (
        p.nameZh.toLowerCase().includes(q) ||
        p.nameEn.toLowerCase().includes(q) ||
        p.descZh.toLowerCase().includes(q) ||
        p.descEn.toLowerCase().includes(q) ||
        p.pacDomains.some((d) => d.toLowerCase().includes(q))
      )
    })
  }, [presetCat, presetSearch])

  const filteredWorkspaces = useMemo(
    () =>
      wsFilter === 'all'
        ? config.workspaces
        : config.workspaces.filter((w) => w.category === wsFilter),
    [config.workspaces, wsFilter],
  )

  const browserLinePeers = useMemo(() => {
    const map = new Map<string, WorkspaceConfig[]>()
    for (const w of config.workspaces) {
      if (w.kind !== 'browser') continue
      const arr = map.get(w.lineId) ?? []
      arr.push(w)
      map.set(w.lineId, arr)
    }
    return map
  }, [config.workspaces])

  const pickNextFreeCdpPort = (excludeWsId?: string | null): number => {
    const used = new Set<number>()
    for (const w of config.workspaces) {
      if (excludeWsId && w.id === excludeWsId) continue
      if (w.cdpEnabled && w.cdpPort) used.add(w.cdpPort)
    }
    for (let p = 19222; p <= 19399; p += 1) {
      if (!used.has(p)) return p
    }
    return 19222
  }

  const handleQuickAddPreset = async (preset: WorkspacePreset) => {
    if (!effectiveQuickLine) return
    if (preset.kind !== 'browser') {
      setPresetsModalOpen(false)
      setEditingWs(null)
      setDraftPresetId(preset.id)
      setDraftCategory(preset.category)
      setName(bi(preset.nameZh, preset.nameEn))
      setKind(preset.kind)
      setLineId(effectiveQuickLine)
      setBrowser(browsers[0]?.kind ?? 'chrome')
      setUrlsText('')
      setProjectDir('')
      setAppCommand('')
      setPreflightCheck(true)
      setBlockWebrtcLeak(true)
      setDisableQuic(true)
      setAlignTimezoneLang(true)
      setCdpEnabled(false)
      setCdpPort(String(pickNextFreeCdpPort(null)))
      setCustomBrowserPath('')
      setOpen(true)
      return
    }
    await onSaveWorkspace({
      id: '',
      name: bi(preset.nameZh, preset.nameEn),
      kind: preset.kind,
      lineId: effectiveQuickLine,
      presetId: preset.id,
      category: preset.category,
      browser: preset.defaultBrowser ?? browsers[0]?.kind ?? 'chrome',
      startupUrls: preset.startupUrls,
      projectDir: null,
      appCommand: null,
      preflightCheck: true,
      blockWebrtcLeak: true,
      disableQuic: true,
      alignTimezoneLang: true,
      createdAt: new Date().toISOString(),
    })
    setPresetsModalOpen(false)
  }

  const handleOpenCustom = () => {
    setEditingWs(null)
    setDraftPresetId(null)
    setDraftCategory(null)
    setName('')
    setKind('browser')
    setLineId(effectiveQuickLine)
    setBrowser(browsers[0]?.kind ?? 'chrome')
    setUrlsText('https://anchor-ip.cc/check/')
    setProjectDir('')
    setAppCommand('')
    setPreflightCheck(true)
    setBlockWebrtcLeak(true)
    setDisableQuic(true)
    setAlignTimezoneLang(true)
    setCdpEnabled(false)
    setCdpPort(String(pickNextFreeCdpPort(null)))
    setCustomBrowserPath('')
    setOpen(true)
  }

  const handleOpenEdit = (ws: WorkspaceConfig) => {
    setEditingWs(ws)
    setDraftPresetId(ws.presetId ?? null)
    setDraftCategory(ws.category ?? null)
    setName(ws.name)
    setKind(ws.kind)
    setLineId(activeLines.find((l) => l.id === ws.lineId)?.id ?? effectiveQuickLine)
    setBrowser(ws.browser ?? browsers[0]?.kind ?? 'chrome')
    setUrlsText((ws.startupUrls ?? []).join('\n'))
    setProjectDir(ws.projectDir ?? '')
    setAppCommand(ws.appCommand ?? '')
    setPreflightCheck(ws.preflightCheck)
    setBlockWebrtcLeak(ws.blockWebrtcLeak ?? true)
    setDisableQuic(ws.disableQuic ?? true)
    setAlignTimezoneLang(ws.alignTimezoneLang ?? true)
    setCdpEnabled(Boolean(ws.cdpEnabled))
    setCdpPort(String(ws.cdpPort ?? pickNextFreeCdpPort(ws.id)))
    setCustomBrowserPath(ws.customBrowserPath ?? '')
    setOpen(true)
  }

  const handleSubmitModal = async () => {
    if (!name.trim() || !lineId || !activeLines.some((l) => l.id === lineId)) return
    if (kind === 'browser' && browser === 'custom' && !customBrowserPath.trim()) return
    const supportsCdp = kind === 'browser' && !isGeckoBrowser(browser, customBrowserPath)
    const parsedCdpPort = Number(cdpPort.trim())
    const normalizedCdpPort =
      supportsCdp && cdpEnabled
        ? Math.max(
            1024,
            Math.min(65535, Number.isInteger(parsedCdpPort) && parsedCdpPort > 0 ? parsedCdpPort : 19222),
          )
        : null
    if (normalizedCdpPort !== null) {
      const conflict = config.workspaces.find(
        (w) =>
          w.id !== (editingWs?.id ?? '') &&
          w.cdpEnabled &&
          w.cdpPort === normalizedCdpPort,
      )
      if (conflict) {
        onNotify?.(
          'error',
          bi(
            `CDP 端口 :${normalizedCdpPort} 已被工作空间「${conflict.name}」占用，请改用其他端口（如 :${pickNextFreeCdpPort(editingWs?.id)}）以防多账号 Cookie 串号`,
            `CDP port :${normalizedCdpPort} is already used by workspace "${conflict.name}". Pick a free port (e.g. :${pickNextFreeCdpPort(editingWs?.id)}).`,
          ),
        )
        return
      }
      const reservedBySystem =
        normalizedCdpPort === (config.localApiPort || 18199) ||
        normalizedCdpPort === config.smartRouter?.listenPort ||
        normalizedCdpPort === config.remotePanel?.listenPort ||
        config.lines.some((l) => !l.standby && l.localPort === normalizedCdpPort)
      if (reservedBySystem) {
        onNotify?.(
          'error',
          bi(
            `CDP 端口 :${normalizedCdpPort} 与 AnchorIP Studio 监听端口冲突，请改用 :${pickNextFreeCdpPort(editingWs?.id)}`,
            `CDP port :${normalizedCdpPort} conflicts with an AnchorIP Studio listening port. Use :${pickNextFreeCdpPort(editingWs?.id)}.`,
          ),
        )
        return
      }
    }
    await onSaveWorkspace({
      id: editingWs?.id ?? '',
      name: name.trim(),
      kind,
      lineId,
      presetId: draftPresetId,
      category: draftCategory ?? (kind === 'browser' ? 'ecommerce' : 'ai'),
      browser: kind === 'browser' ? browser : null,
      startupUrls:
        kind === 'browser'
          ? urlsText
              .split(/\r?\n/)
              .map((s) => s.trim())
              .filter(Boolean)
          : [],
      projectDir: kind !== 'browser' ? projectDir.trim() || null : null,
      appCommand: kind !== 'browser' ? appCommand.trim() || null : null,
      preflightCheck,
      blockWebrtcLeak,
      disableQuic,
      alignTimezoneLang,
      cdpEnabled: supportsCdp ? cdpEnabled : false,
      cdpPort: normalizedCdpPort,
      customBrowserPath: kind === 'browser' && browser === 'custom' ? customBrowserPath.trim() || null : null,
      createdAt: editingWs?.createdAt ?? new Date().toISOString(),
    })
    setOpen(false)
  }

  const openWsMenu = (e: React.MouseEvent<HTMLButtonElement>, wsId: string) => {
    e.stopPropagation()
    setRuleToolsMenu(null)
    if (menuState?.wsId === wsId) {
      setMenuState(null)
      return
    }
    setMenuState({ wsId, style: actionMenuStyle(e.currentTarget) })
  }

  const menuWs = menuState ? config.workspaces.find((w) => w.id === menuState.wsId) ?? null : null
  const menuWsLine = menuWs ? activeLines.find((l) => l.id === menuWs.lineId) ?? null : null
  const pacUrl = `http://127.0.0.1:${config.localApiPort || 18199}/proxy.pac`
  const effectiveSubTab: RoutingSubTab =
    focusMode === 'browser-rules'
      ? 'pac'
      : focusMode === 'isolated'
        ? 'isolated'
        : subTab
  const hasDesktopAiSiteTicked =
    config.pacRules.some(
      (r) =>
        r.enabled &&
        (r.domain.includes('antigravity') ||
          r.domain.includes('cloudcode-pa') ||
          r.domain.includes('cursor.') ||
          r.domain.includes('claude.ai') ||
          r.domain.includes('anthropic.com')),
    )

  return (
    <div className="stack" style={{ overflowWrap: 'anywhere' }}>
      {/* GitHub Signature UnderlineNav (shown only in legacy unified 'all' mode) */}
      {focusMode === 'all' && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            flexWrap: 'wrap',
            borderBottom: '1px solid var(--gh-border)',
          }}
        >
          <div className="gh-underline-nav" role="tablist" style={{ borderBottom: 'none' }}>
            <button
              type="button"
              role="tab"
              aria-selected={effectiveSubTab === 'pac'}
              className={`gh-underline-tab ${effectiveSubTab === 'pac' ? 'active' : ''}`}
              onClick={() => onSubTabChange('pac')}
            >
              <Layers size={14} />
              <span>{bi('网站与 IP 勾选分流', 'Website & IP Checklist')}</span>
              <span className="gh-counter">{checkedSitePresetCount + customPacRules.length}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={effectiveSubTab === 'isolated'}
              className={`gh-underline-tab ${effectiveSubTab === 'isolated' ? 'active' : ''}`}
              onClick={() => onSubTabChange('isolated')}
            >
              <Globe size={14} />
              <span>{bi('独立隔离浏览器 & 终端', 'Isolated Browsers & CLI')}</span>
              <span className="gh-counter">{config.workspaces.length}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={effectiveSubTab === 'apps'}
              className={`gh-underline-tab ${effectiveSubTab === 'apps' ? 'active' : ''}`}
              onClick={() => onSubTabChange('apps')}
            >
              <AppWindow size={14} />
              <span>{bi('桌面软件勾选转发', 'Desktop App Checklist')}</span>
              <span className="gh-counter">{config.appRoutes.length}</span>
            </button>
          </div>
          <span className="muted" style={{ fontSize: 11.5, paddingBottom: 6 }}>
            {effectiveSubTab === 'pac'
              ? bi('最轻最常用：勾选常用网站或填 IP/CIDR 即在日常浏览器生效', 'Lightest mode: tick sites or add IPs/CIDRs for your regular browser')
              : effectiveSubTab === 'isolated'
                ? bi('多店铺/多账号防串号：独立 Cookie、防 WebRTC 泄漏、自动对时区', 'Multi-account isolation: separate Cookies, WebRTC lock & timezone alignment')
                : bi('让 Cursor / Telegram / Discord 等桌面软件走固定 IP', 'Route native desktop apps through fixed IP')}
          </span>
        </div>
      )}

      {/* Sub-Tab 1 (DEFAULT): V2.4-Inspired Website & IP Checkbox Wall */}
      {effectiveSubTab === 'pac' && (
        <div className="stack" style={{ gap: 14, width: '100%' }}>
          {focusMode === 'browser-rules' && (
            <section
              className="gh-box"
              style={{
                borderColor: state.extensionStatus?.online
                  ? 'var(--gh-success-border)'
                  : 'var(--gh-warn-border)',
              }}
            >
              <div
                className="gh-box-body"
                style={{
                  background: state.extensionStatus?.online
                    ? 'var(--gh-success-tint)'
                    : 'var(--gh-warn-bg)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 9,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 }}>
                    <span className={`dot ${state.extensionStatus?.online ? 'dot-ok' : 'dot-warn'}`} />
                    <strong style={{ fontSize: 13 }}>
                      {state.extensionStatus?.online
                        ? bi(
                            `日常浏览器扩展已连接 (${state.extensionStatus.connectedBrowsers.join(', ') || 'online'})`,
                            `Browser extension connected (${state.extensionStatus.connectedBrowsers.join(', ') || 'online'})`,
                          )
                        : bi(
                            '未检测到浏览器扩展连接 — 仅勾选下方网站不会在日常浏览器生效！',
                            'Browser extension not connected — ticked sites will NOT route until paired!',
                          )}
                    </strong>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    {onStartBrowserPairing && state.extensionStatus?.online && (
                      <button
                        type="button"
                        className="btn btn-emerald btn-sm"
                        disabled={busy !== null}
                        onClick={onStartBrowserPairing}
                      >
                        {bi('⚡ 重新配对浏览器', '⚡ Re-pair Browser')}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        onCopyText(
                          `${config.localApiPort || 18199}:${config.apiToken}`,
                          bi('已复制插件连接码（也可在「设置 → 浏览器扩展配对」随时查看）', 'Copied extension pairing code'),
                        )
                      }
                    >
                      <Copy size={12} />
                      {bi('复制插件连接码', 'Copy Code')}
                    </button>
                  </div>
                </div>
                {onInstallFromStore && !state.extensionStatus?.online ? (
                  <ExtensionStoreInstallBar
                    state={state}
                    bi={bi}
                    busy={busy}
                    onInstallFromStore={onInstallFromStore}
                    onStartBrowserPairing={onStartBrowserPairing}
                  />
                ) : (
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap', fontSize: 11.5 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <span className="muted">{bi('官方商店安装：', 'Official stores:')}</span>
                      <button type="button" className="btn btn-sm btn-ghost" style={{ height: 24, padding: '0 8px' }} onClick={() => onInstallFromStore ? onInstallFromStore('chrome', false) : void openExternal(CHROME_STORE_URL)}>
                        <ExternalLink size={11} /> Chrome
                      </button>
                      <button type="button" className="btn btn-sm btn-ghost" style={{ height: 24, padding: '0 8px' }} onClick={() => onInstallFromStore ? onInstallFromStore('edge', false) : void openExternal(EDGE_STORE_URL)}>
                        <ExternalLink size={11} /> Edge
                      </button>
                      <button type="button" className="btn btn-sm btn-ghost" style={{ height: 24, padding: '0 8px' }} onClick={() => onInstallFromStore ? onInstallFromStore('firefox', false) : void openExternal(FIREFOX_STORE_URL)}>
                        <ExternalLink size={11} /> Firefox AMO
                      </button>
                    </div>
                  </div>
                )}
                <div style={{ fontSize: 11.5 }}>
                  <span className="muted">
                    {bi(
                      'macOS Safari 不支持 PAC 扩展分流，请改用「多账号隔离空间」启动独立窗口。',
                      'Safari lacks PAC extension support; use Isolated Workspaces instead.',
                    )}
                  </span>
                </div>
              </div>
            </section>
          )}

          {focusMode === 'browser-rules' && hasDesktopAiSiteTicked && onGoAiApps && (
            <div
              className="gh-callout gh-callout-info"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
                flexWrap: 'wrap',
              }}
            >
              <span>
                {bi(
                  '提示：下方勾选仅对浏览器网页生效；若要让反重力 (Google Antigravity) / Cursor / Claude 桌面客户端走固定 IP，请前往「AI 客户端与开发」一键接管。',
                  'Note: Ticked rules only apply to browser tabs. To route Google Antigravity, Cursor, or Claude Desktop, use AI Clients & Dev.',
                )}
              </span>
              <button type="button" className="btn btn-primary btn-sm" onClick={onGoAiApps}>
                {bi('前往 AI 客户端接管 →', 'Open AI Clients & Dev →')}
              </button>
            </div>
          )}

          <SmartRouterBar
            settings={
              config.smartRouter ?? {
                enabled: false,
                listenPort: 18100,
                fallbackMode: 'upstreamOrDirect',
                allowWslDockerBridge: false,
                lanShare: false,
              }
            }
            status={state.smartRouterStatus}
            lanIp={state.lanIp}
            masked={masked}
            bi={bi}
            onUpdated={async () => {
              await onRefreshState?.()
            }}
            onCopyText={onCopyText}
            onNotify={(k, m) => onNotify?.(k, m)}
          />
          {/* Target Fixed IP Picker + Browser Activation Strip */}
          <section className="gh-box">
            <div className="gh-box-body" style={{ background: 'var(--gh-subtle)' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
                <div className="row-actions" style={{ gap: 10, minWidth: 0, maxWidth: '100%' }}>
                  <strong style={{ fontSize: 13 }}>
                    {bi('① 当前分配到哪条固定 IP：', '① Assign ticked sites to:')}
                  </strong>
                  <select
                    className="select"
                    style={{ width: 'auto', minWidth: 'min(230px, 100%)', maxWidth: '100%', fontWeight: 600 }}
                    value={effectivePacLine}
                    onChange={(e) => setPacLineId(e.target.value)}
                  >
                    {activeLines.length === 0 ? (
                      <option value="">
                        {bi('请先在「固定 IP 池」添加在用住宅 IP（非热备）', 'Add an active Fixed IP line first')}
                      </option>
                    ) : (
                      activeLines.map((l) => {
                        const p = probes[l.id]
                        const portText = masked ? '••••' : String(l.localPort)
                        return (
                          <option key={l.id} value={l.id}>
                            :{portText} · {maskFreeTextIpsAndPorts(l.name, masked)}
                            {p?.exitIp ? ` · ${maskIpDisplay(p.exitIp, masked)} (${p.grade === '-' ? bi('待复核', 'Pending') : p.grade})` : ''}
                          </option>
                        )
                      })
                    )}
                  </select>
                </div>

                <div className="row-actions" style={{ gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setRecorderOpen(true)}
                    title={bi(
                      '打开实时域名规则录制器，操作一次网站即可自动捕获全部关联域名与 CDN',
                      'Open Live Rule Recorder to auto-capture companion domains & CDNs',
                    )}
                  >
                    <Disc size={12} color="var(--gh-danger-fg)" />
                    {bi('规则录制器', 'Rule Recorder')}
                  </button>
                  {onHotReloadPresets && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy !== null}
                      onClick={() => void onHotReloadPresets()}
                      title={bi(
                        '实时拉取云端最新规则库并重读本地 routing_presets.local.json',
                        'Hot-reload cloud presets and local routing_presets.local.json',
                      )}
                    >
                      <RefreshCw size={12} />
                      {busy === 'hotReloadPresets'
                        ? bi('热更中…', 'Reloading…')
                        : bi('热更规则库', 'Hot Reload')}
                    </button>
                  )}
                  <button type="button" className="btn btn-sm" onClick={openRuleToolsMenu}>
                    <span>{bi('规则包与本地文件', 'Rules & Local')}</span>
                    <ChevronDown size={11} />
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() =>
                      onCopyText(
                        `${config.localApiPort || 18199}:${config.apiToken}`,
                        bi('已复制浏览器助手连接码！打开 Chrome/Edge 扩展粘贴一次，以后勾选自动同步', 'Copied browser extension pairing code'),
                      )
                    }
                  >
                    <Copy size={12} />
                    {bi('复制插件连接码', 'Copy Extension Code')}
                  </button>
                </div>
              </div>
              <div
                className="muted"
                style={{
                  marginTop: 8,
                  fontSize: 11.5,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                  flexWrap: 'wrap',
                }}
              >
                <span>
                  {bi(
                    '勾选常用网站（已补全登录、验证、API 与官方 IPv4 网段），未勾选网站照常直连。支持云端及本地 JSON 实时热更新。',
                    'Tick websites to cover login, API & official IPv4 CIDRs cleanly. Supports cloud + local JSON hot-reloading.',
                  )}
                </span>
                <span className="mono" style={{ fontSize: 11 }}>
                  {bi('规则库', 'Presets')}: {presetsVersionLabel || 'builtin'}
                  {localPresets?.exists ? bi(' · 本地覆盖已激活', ' · Local Active') : ''}
                </span>
              </div>
            </div>
          </section>

          {ruleToolsMenu && (
            <div
              className="action-menu"
              style={ruleToolsMenu}
              onClick={(e) => e.stopPropagation()}
            >
              {onOpenLocalPresetsFile && (
                <button
                  type="button"
                  className="action-menu-item"
                  onClick={() => {
                    setRuleToolsMenu(null)
                    void onOpenLocalPresetsFile()
                  }}
                >
                  <FolderOpen size={13} />
                  <span>{bi('打开本地实时规则文件 (.json)', 'Open Local Rules File (.json)')}</span>
                </button>
              )}
              {onSaveLocalPresets && (
                <button
                  type="button"
                  className="action-menu-item"
                  onClick={openLocalPresetEditor}
                >
                  <FileCode2 size={13} />
                  <span>{bi('内置编辑本地实时规则覆盖', 'Edit Local Preset Overrides')}</span>
                </button>
              )}
              <div className="action-menu-sep" />
              <button
                type="button"
                className="action-menu-item"
                onClick={() => {
                  setRuleToolsMenu(null)
                  const dispPac = masked ? 'http://127.0.0.1:••••/proxy.pac' : pacUrl
                  onCopyText(pacUrl, bi(`已复制 PAC 链接：${dispPac}`, `Copied PAC URL: ${dispPac}`))
                }}
              >
                <Copy size={13} />
                <span>{bi('复制 PAC 订阅链接', 'Copy PAC URL')}</span>
              </button>
              <button
                type="button"
                className="action-menu-item"
                onClick={() => {
                  setRuleToolsMenu(null)
                  setPackName(bi('跨境电商 + AI 常用分流包', 'E-Commerce + AI Starter Rule Pack'))
                  setRulePackModal('export')
                }}
              >
                <Download size={13} />
                <span>{bi('导出可分享规则包 (.anchor-rules.json)', 'Export Rule Pack')}</span>
              </button>
              <button
                type="button"
                className="action-menu-item"
                disabled={!effectivePacLine}
                onClick={() => {
                  setRuleToolsMenu(null)
                  setRulePackModal('import')
                }}
              >
                <Upload size={13} />
                <span>{bi('导入分流规则包', 'Import Rule Pack')}</span>
              </button>
            </div>
          )}

          {/* Partial Preset Auto-Complete Banner (e.g. after Hot-Reload adds new domains/IP CIDRs) */}
          {partialSitePresets.length > 0 && (
            <div
              style={{
                borderRadius: 10,
                padding: '9px 14px',
                background: 'var(--gh-accent-subtle)',
                border: '1px solid var(--gh-accent-border)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
                flexWrap: 'wrap',
                fontSize: 12,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Sparkles size={14} color="var(--gh-accent)" />
                <span>
                  {bi(
                    `检测到 ${partialSitePresets.length} 个已勾选套件有新增域名/IP 段（${partialSitePresets.map((x) => x.preset.nameZh).slice(0, 3).join('、')}），一键补全防漏走流：`,
                    `${partialSitePresets.length} ticked bundle(s) have newly added domains/CIDRs (${partialSitePresets.map((x) => x.preset.nameEn).slice(0, 3).join(', ')}):`,
                  )}
                </span>
              </div>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={busy !== null}
                onClick={() => void handleCompleteAllPartialPresets()}
              >
                {bi('一键补全全部新增规则', 'Complete All New Targets')}
              </button>
            </div>
          )}

          {/* Curated Website / Service Preset Checkbox Wall */}
          <section className="gh-box">
            <div className="gh-box-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <h3 className="gh-box-title">
                  <Sparkles size={14} color="var(--gh-success-fg)" />
                  {bi('常用网站一键勾选', 'Popular Websites')}
                  <span className="gh-counter">
                    {checkedSitePresetCount} / {sitePresets.length}
                  </span>
                </h3>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                {onSaveLocalPresets && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => openCustomGroupModal(null)}
                  >
                    <Plus size={12} />
                    {bi('自定义网站/组', 'Custom Site Group')}
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy !== null || !effectivePacLine || visibleSitePresets.length === 0}
                  onClick={() => void handleToggleAllFilteredSites()}
                >
                  {allVisibleCheckedOnCurrentLine
                    ? hiddenSitePresetCount > 0
                      ? bi(`取消当前显示 (${visibleSitePresets.length})`, `Uncheck Visible (${visibleSitePresets.length})`)
                      : bi('取消全选当前列表', 'Uncheck Filtered')
                    : hiddenSitePresetCount > 0
                      ? bi(`一键勾选当前显示 (${visibleSitePresets.length})`, `Tick Visible (${visibleSitePresets.length})`)
                      : bi('一键全选当前列表', 'Tick All Filtered')}
                </button>
                <div style={{ position: 'relative', minWidth: 180, maxWidth: 250, flex: '0 1 230px' }}>
                  <Search
                    size={13}
                    style={{ position: 'absolute', left: 9, top: '50%', transform: 'translateY(-50%)', color: 'var(--gh-fg-muted)' }}
                  />
                  <input
                    className="input"
                    style={{ paddingLeft: 28, minHeight: 27, paddingTop: 3, paddingBottom: 3, fontSize: 12 }}
                    value={siteSearch}
                    onChange={(e) => setSiteSearch(e.target.value)}
                    placeholder={bi('搜索 Claude / OpenRouter / IBKR…', 'Search websites or CIDRs…')}
                  />
                </div>
              </div>
            </div>

            <div className="gh-box-body">
              <div style={{ marginBottom: 11, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                <div className="segmented" role="group">
                  <button type="button" aria-pressed={siteCat === 'all'} onClick={() => setSiteCat('all')}>
                    {bi(`全部 (${sitePresets.length})`, `All (${sitePresets.length})`)}
                  </button>
                  <button type="button" aria-pressed={siteCat === 'enabled'} onClick={() => setSiteCat('enabled')}>
                    {bi(`已启用 (${checkedSitePresetCount})`, `Enabled (${checkedSitePresetCount})`)}
                  </button>
                  {SITE_PRESET_CATEGORIES.map((cat) => (
                    <button
                      key={cat.id}
                      type="button"
                      aria-pressed={siteCat === cat.id}
                      onClick={() => setSiteCat(cat.id)}
                    >
                      {bi(cat.zh, cat.en)}
                    </button>
                  ))}
                </div>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11.5, color: 'var(--gh-fg-muted)', cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={pinChecked}
                    onChange={(e) => setPinChecked(e.target.checked)}
                  />
                  <span>{bi('已勾选置顶', 'Pin ticked')}</span>
                </label>
              </div>

              {siteSearch.trim() && filteredSitePresets.length === 0 ? (
                <div
                  style={{
                    padding: '16px 14px',
                    borderRadius: 10,
                    border: '1.5px dashed var(--gh-border)',
                    background: 'var(--gh-subtle)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 10,
                    flexWrap: 'wrap',
                    fontSize: 12.5,
                  }}
                >
                  <span>
                    {bi(
                      `未找到「${siteSearch.trim()}」对应的预置网站`,
                      `No built-in preset matches "${siteSearch.trim()}"`,
                    )}
                  </span>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    {effectivePacLine && /^[a-z0-9.*:/-]+$/i.test(siteSearch.trim()) && (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={busy !== null}
                        onClick={() => {
                          const dom = siteSearch.trim().toLowerCase()
                          void onUpsertPacRule(dom, effectivePacLine, dom).then(() => setSiteSearch(''))
                        }}
                      >
                        <Plus size={12} />
                        {bi(`直接加入「${siteSearch.trim()}」`, `Add "${siteSearch.trim()}"`)}
                      </button>
                    )}
                    {onSaveLocalPresets && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => openCustomGroupModal(null, siteSearch.trim())}
                      >
                        {bi('新建自定义网站组…', 'Create Custom Group…')}
                      </button>
                    )}
                  </div>
                </div>
              ) : (
                <>
                  <div className="check-wall">
                    {onSaveLocalPresets && !siteSearch.trim() && (
                      <button
                        type="button"
                        className="check-card"
                        style={{
                          borderStyle: 'dashed',
                          borderColor: 'var(--gh-border)',
                          background: 'var(--gh-subtle)',
                        }}
                        onClick={() => openCustomGroupModal(null)}
                      >
                        <span
                          className="mono-badge"
                          style={{ background: 'var(--gh-accent-subtle)', color: 'var(--gh-accent)' }}
                        >
                          <Plus size={14} />
                        </span>
                        <div style={{ minWidth: 0, flex: 1 }}>
                          <div style={{ fontWeight: 700, fontSize: 12, color: 'var(--gh-fg)' }}>
                            {bi('自定义网站 / 域名组', 'Custom Site Group')}
                          </div>
                          <div className="muted" style={{ fontSize: 10.5 }}>
                            {bi('保存后同步浏览器扩展', 'Syncs to browser extension')}
                          </div>
                        </div>
                      </button>
                    )}
                    {visibleSitePresets.map((preset) => {
                      const status = evaluateSitePresetStatus(preset, pacByDomain, effectivePacLine)
                      const isCurrentLine = status.state === 'checked'
                      const isOtherLine = status.state === 'other-line'
                      const isPartial = status.state === 'partial'
                      const canComplete = isPartial && preset.domains.some((d) => !configuredDomains.has(d.toLowerCase()))
                      const otherLineName = status.otherLineId
                        ? maskFreeTextIpsAndPorts(config.lines.find((l) => l.id === status.otherLineId)?.name, masked)
                        : ''

                      return (
                        <button
                          key={preset.id}
                          type="button"
                          role="checkbox"
                          aria-checked={isPartial ? 'mixed' : isCurrentLine || isOtherLine}
                          disabled={busy !== null || !effectivePacLine}
                          className={`check-card ${isCurrentLine ? 'checked' : isOtherLine || isPartial ? 'other-line' : ''}`}
                          title={preset.domains.join(', ')}
                          onClick={() => void handleToggleSitePreset(preset)}
                        >
                          <span className="check-box">
                            {(isCurrentLine || isOtherLine) && <Check size={11} strokeWidth={3} />}
                            {isPartial && <span style={{ width: 7, height: 2, background: 'currentColor', borderRadius: 1 }} />}
                          </span>
                          {preset.iconId ? (
                            <BrandIcon presetId={preset.iconId} size={15} />
                          ) : (
                            <span
                              className="mono-badge"
                              style={{ background: preset.badgeBg, color: preset.badgeFg }}
                            >
                              {preset.shortCode}
                            </span>
                          )}
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                              <strong style={{ fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                {bi(preset.nameZh, preset.nameEn)}
                              </strong>
                              {preset.isCustom && (
                                <span className="pill pill-info" style={{ fontSize: 9.5, padding: '0 5px', flexShrink: 0 }}>
                                  {bi('自定义', 'Custom')}
                                </span>
                              )}
                              <span className="muted mono" style={{ fontSize: 10, flexShrink: 0 }}>
                                {preset.domains.length}{bi('域', 'd')}
                              </span>
                            </div>
                            <div className="muted" style={{ fontSize: 10.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                              {canComplete
                                ? bi(
                                    `已绑 ${status.matchedCount}/${preset.domains.length} 域（仅补缺失）`,
                                    `${status.matchedCount}/${preset.domains.length} domains (add missing only)`,
                                  )
                                : isPartial
                                  ? bi('绑定不一致（点击统一改绑）', 'Mixed rules (click to reassign all)')
                                  : isOtherLine
                                    ? bi(`当前走：${otherLineName}`, `On: ${otherLineName}`)
                                    : bi(preset.descZh, preset.descEn)}
                            </div>
                          </div>
                          {preset.isCustom && onSaveLocalPresets && (
                            <span
                              style={{ display: 'inline-flex', alignItems: 'center', gap: 3, flexShrink: 0 }}
                              onClick={(e) => e.stopPropagation()}
                            >
                              <span
                                role="button"
                                tabIndex={0}
                                title={bi('编辑自定义网站组', 'Edit custom group')}
                                style={{ padding: 3, borderRadius: 4, color: 'var(--gh-fg-muted)' }}
                                onClick={(e) => {
                                  e.stopPropagation()
                                  openCustomGroupModal(preset)
                                }}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter' || e.key === ' ') {
                                    e.preventDefault()
                                    e.stopPropagation()
                                    openCustomGroupModal(preset)
                                  }
                                }}
                              >
                                <Pencil size={11} />
                              </span>
                              <span
                                role="button"
                                tabIndex={0}
                                title={bi('删除自定义网站组', 'Delete custom group')}
                                style={{ padding: 3, borderRadius: 4, color: 'var(--gh-danger-fg)' }}
                                onClick={(e) => {
                                  e.stopPropagation()
                                  void handleDeleteCustomGroup(preset)
                                }}
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter' || e.key === ' ') {
                                    e.preventDefault()
                                    e.stopPropagation()
                                    void handleDeleteCustomGroup(preset)
                                  }
                                }}
                              >
                                <Trash2 size={11} />
                              </span>
                            </span>
                          )}
                        </button>
                      )
                    })}
                  </div>
                  {canFoldSites && (hiddenSitePresetCount > 0 || showAllSites) && (
                    <div style={{ marginTop: 10, display: 'flex', justifyContent: 'center' }}>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        onClick={() => setShowAllSites((v) => !v)}
                      >
                        {showAllSites ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                        {showAllSites
                          ? bi('收起预置列表（仅显示精选与已启用）', 'Collapse presets (featured & enabled)')
                          : bi(
                              `展开其余 ${hiddenSitePresetCount} 个预置网站`,
                              `Show ${hiddenSitePresetCount} more website presets`,
                            )}
                      </button>
                    </div>
                  )}
                </>
              )}
            </div>
          </section>

          {/* Unified 3-Tab Bottom Box: Custom Rules | Physical NIC Direct (Bypass TUN) | Heavy-Domain Data Saver Bypass */}
          <section className="gh-box">
            <div className="gh-box-header" style={{ paddingTop: 0, paddingBottom: 0, flexWrap: 'wrap', gap: 6 }}>
              <div className="gh-underline-tabs" style={{ borderBottom: 'none', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className={`gh-underline-tab ${pacBottomTab === 'custom' ? 'active' : ''}`}
                  onClick={() => setPacBottomTab('custom')}
                >
                  <Plus size={13} />
                  <span>{bi('自定义域名 / IP / CIDR', 'Custom Domains & IPs')}</span>
                  <span className="gh-counter">{customPacRules.length}</span>
                </button>
                <button
                  type="button"
                  className={`gh-underline-tab ${pacBottomTab === 'direct' ? 'active' : ''}`}
                  onClick={() => setPacBottomTab('direct')}
                >
                  <Sparkles size={13} />
                  <span>{bi('⚡ 物理真直连 (绕过 TUN)', 'Physical Direct (Bypass TUN)')}</span>
                  <span className="gh-counter">{(config.smartRouter?.directDomains ?? []).length}</span>
                </button>
                <button
                  type="button"
                  className={`gh-underline-tab ${pacBottomTab === 'bypass' ? 'active' : ''}`}
                  onClick={() => setPacBottomTab('bypass')}
                >
                  <ShieldCheck size={13} />
                  <span>{bi('大文件省流排除 (直连)', 'Data-Saver Bypass')}</span>
                  <span className="gh-counter">{(config.bypassDomains ?? []).length}</span>
                </button>
              </div>

              <div className="row-actions-nowrap" style={{ padding: '7px 0' }}>
                {pacBottomTab === 'custom' ? (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setShowAllPacRules((v) => !v)}
                  >
                    {showAllPacRules ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                    {showAllPacRules
                      ? bi('只看自定义规则', 'Custom Only')
                      : bi(`查看全部明细 (${config.pacRules.length})`, `All Rules (${config.pacRules.length})`)}
                  </button>
                ) : pacBottomTab === 'direct' ? (
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12, cursor: 'pointer' }}>
                    <span className="muted">
                      {bi(
                        `穿透 TUN/Fake-IP（经 :${masked ? '••••' : (config.smartRouter?.listenPort || 18100)} 物理网卡）`,
                        `Bypass TUN/Fake-IP (via :${masked ? '••••' : (config.smartRouter?.listenPort || 18100)})`,
                      )}
                    </span>
                    <span className="ui-switch">
                      <input
                        type="checkbox"
                        checked={config.smartRouter?.tunBypassDirect !== false}
                        onChange={(e) => void onToggleTunBypassDirect?.(e.target.checked)}
                      />
                      <span className="ui-switch-track" />
                    </span>
                  </label>
                ) : (
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12, cursor: 'pointer' }}>
                    <span className="muted">{bi('自动排除 OS / Chrome 更新域', 'Auto-bypass OS updates')}</span>
                    <span className="ui-switch">
                      <input
                        type="checkbox"
                        checked={config.bypassHeavyDomains ?? true}
                        onChange={(e) => void onToggleBypassHeavy(e.target.checked)}
                      />
                      <span className="ui-switch-track" />
                    </span>
                  </label>
                )}
              </div>
            </div>

            {pacBottomTab === 'custom' ? (
              <>
                <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div className="muted" style={{ fontSize: 12 }}>
                    {bi(
                      '上面没列出的网站或公司内网/服务器 IP 均可直接添加，支持域名（example.com）、单个 IP（203.0.113.5）和网段（203.0.113.0/24）。',
                      'Add any custom hostname (example.com), single IP (203.0.113.5), or IPv4 CIDR subnet (203.0.113.0/24).',
                    )}
                  </div>

                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                    <input
                      className="input mono"
                      style={{ flex: '1 1 220px', minWidth: 0 }}
                      value={pacDomain}
                      onChange={(e) => setPacDomain(e.target.value)}
                      placeholder={bi('输入域名、单个 IP 或 CIDR（逗号/空格批量，如 api.mycorp.com, 203.0.113.5, 198.51.100.0/24）', 'Domain, IP, or CIDR (e.g. 203.0.113.5, 198.51.100.0/24)')}
                    />
                    <input
                      className="input"
                      style={{ flex: '0 1 160px', minWidth: 0 }}
                      value={pacNote}
                      onChange={(e) => setPacNote(e.target.value)}
                      placeholder={bi('备注（可选）', 'Note (optional)')}
                    />
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={splitCustomPacTargets(pacDomain).length === 0 || !effectivePacLine}
                      onClick={() => {
                        const targets = splitCustomPacTargets(pacDomain)
                        if (targets.length === 0 || !effectivePacLine) return
                        const req =
                          targets.length === 1
                            ? onUpsertPacRule(targets[0], effectivePacLine, pacNote.trim() || undefined)
                            : onBatchUpsertPacRules(
                                targets,
                                effectivePacLine,
                                pacNote.trim() || bi('自定义规则', 'Custom Rules'),
                              )
                        void req
                          .then(() => {
                            setPacDomain('')
                            setPacNote('')
                          })
                          .catch(() => {})
                      }}
                    >
                      <Plus size={12} />
                      {bi('添加到当前固定 IP', 'Add Rule')}
                    </button>
                  </div>
                </div>

                {(showAllPacRules ? config.pacRules : customPacRules).length > 0 && (
                  <div style={{ borderTop: '1px solid var(--gh-border-muted)', overflowX: 'auto' }}>
                    <table className="table">
                      <thead>
                        <tr>
                          <th>{bi('目标（域名 / IP / 网段）', 'Target (Domain / IP / CIDR)')}</th>
                          <th>{bi('匹配模式', 'Match Mode')}</th>
                          <th>{bi('归属固定 IP', 'Assigned Line')}</th>
                          <th>{bi('备注', 'Note')}</th>
                          <th style={{ width: 70 }}>{bi('移除', 'Remove')}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(showAllPacRules ? config.pacRules : customPacRules).map((rule) => {
                          const line = config.lines.find((l) => l.id === rule.lineId)
                          const matchKind = classifyPacTarget(rule.domain, bi)
                          return (
                            <tr key={rule.id}>
                              <td className="mono" style={{ fontWeight: 600 }}>
                                {matchKind.isIp
                                  ? maskFreeTextIpsAndPorts(rule.domain, masked, false)
                                  : rule.domain}
                              </td>
                              <td>
                                <span className={`gh-label ${matchKind.isIp ? 'gh-label-info' : ''}`}>
                                  {matchKind.label}
                                </span>
                              </td>
                              <td>
                                {line ? (
                                  <>
                                    {maskFreeTextIpsAndPorts(line.name, masked)}{' '}
                                    <span className="muted mono">
                                      {line.standby || !line.localPort
                                        ? `(${bi('热备池', 'Standby')})`
                                        : `(:${masked ? '••••' : line.localPort})`}
                                    </span>
                                  </>
                                ) : (
                                  bi('专线已删除', 'Deleted')
                                )}
                              </td>
                              <td className="muted">{rule.note || '—'}</td>
                              <td>
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ghost"
                                  onClick={() => void onDeletePacRule(rule.id)}
                                  title={bi('移除规则', 'Remove rule')}
                                >
                                  <Trash2 size={12} />
                                </button>
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            ) : pacBottomTab === 'direct' ? (
              <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
                  {bi(
                    '命中以下自定义域名/IP/网段时，浏览器 PAC 与智能总口均会强制绑定本机真实物理网卡并直连国内公共 DNS（223.5.5.5 / 119.29.29.29），彻底绕过 Clash TUN + Fake-IP（198.18.x.x）虚拟网卡减速，也不消耗固定住宅 IP 流量。',
                    'Matched domains/IPs/CIDRs bind outbound sockets directly to your physical NIC and resolve via public DNS (223.5.5.5), completely bypassing Clash TUN + Fake-IP (198.18.x.x) and metered residential proxies.',
                  )}
                </div>

                {/* One-click Domestic Cloud Drive & High-Speed CDN Presets */}
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {(
                    [
                      {
                        zh: '📦 115网盘全套',
                        en: '📦 115 Cloud',
                        domains: ['115.com', '115cdn.net', '115cdn.com', '115img.com', 'anxia.com'],
                      },
                      {
                        zh: '☁️ 百度网盘',
                        en: '☁️ Baidu Pan',
                        domains: ['pan.baidu.com', 'baidupcs.com', 'pcs.baidu.com', 'yun.baidu.com'],
                      },
                      {
                        zh: '⚡ 阿里云盘 / 夸克',
                        en: '⚡ Alipan / Quark',
                        domains: ['alipan.com', 'aliyundrive.com', 'aliyunpan.com', 'quark.cn', 'myquark.cn'],
                      },
                      {
                        zh: '🚀 天翼 / 123 / 蓝奏 / 迅雷',
                        en: '🚀 189 / 123 / Xunlei',
                        domains: ['cloud.189.cn', 'ctyunxs.cn', '123pan.com', '123pan.cn', 'lanzoui.com', 'lanzoux.com', 'lanzouv.com', 'xunlei.com', 'sandai.net', 'thundercdn.com'],
                      },
                      {
                        zh: '🎮 Steam / 游戏国内 CDN',
                        en: '🎮 Steam CN CDN',
                        domains: ['steamchina.com', 'clngaa.com', 'eccdnx.com', 'bscstorage.net', 'pvp.qq.com'],
                      },
                      {
                        zh: '🎬 B站 / 抖音原画 CDN',
                        en: '🎬 Bilibili / Douyin CDN',
                        domains: ['bilibili.com', 'bilivideo.com', 'hdslb.com', 'douyin.com', 'douyincdn.com', 'douyinvod.com'],
                      },
                    ] as { zh: string; en: string; domains: string[] }[]
                  ).map((pack) => {
                    const activeSet = new Set(
                      (config.smartRouter?.directDomains ?? []).map((d) => d.toLowerCase()),
                    )
                    const allActive = pack.domains.every((d) => activeSet.has(d))
                    return (
                      <button
                        key={pack.zh}
                        type="button"
                        className={`btn btn-sm ${allActive ? 'btn-primary' : ''}`}
                        disabled={busy !== null}
                        title={pack.domains.join(', ')}
                        onClick={() => {
                          if (allActive) {
                            if (onRemoveDirectDomains) {
                              void onRemoveDirectDomains(pack.domains)
                            } else {
                              void Promise.all(
                                pack.domains.map((d) => onRemoveDirectDomain?.(d)),
                              )
                            }
                          } else {
                            void onAddDirectDomains?.(pack.domains)
                          }
                        }}
                      >
                        {bi(pack.zh, pack.en)}
                      </button>
                    )
                  })}
                </div>

                {/* Freeform Custom Physical Direct Input */}
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <input
                    className="input mono"
                    style={{ flex: '1 1 260px', minWidth: 0, minHeight: 28, fontSize: 12 }}
                    value={directInput}
                    onChange={(e) => setDirectInput(e.target.value)}
                    placeholder={bi(
                      '自由填写任意域名 / *.domain / IP / CIDR（逗号或换行批量，如 115cdn.net, nas.local.cn）',
                      'Any domain / *.domain / IP / CIDR (comma or newline separated)',
                    )}
                  />
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={splitCustomPacTargets(directInput).length === 0 || busy !== null}
                    onClick={() => {
                      const targets = splitCustomPacTargets(directInput)
                      if (targets.length === 0) return
                      void onAddDirectDomains?.(targets).then(() => setDirectInput(''))
                    }}
                  >
                    <Plus size={12} />
                    {bi('添加物理真直连', 'Add Physical Direct')}
                  </button>
                  {(config.smartRouter?.directDomains ?? []).length > 0 && onClearDirectDomains && (
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      disabled={busy !== null}
                      onClick={() => void onClearDirectDomains()}
                    >
                      <Trash2 size={12} />
                      {bi('清空', 'Clear')}
                    </button>
                  )}
                </div>

                {(config.smartRouter?.directDomains ?? []).length > 0 && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {(config.smartRouter?.directDomains ?? []).map((dom) => (
                      <span key={dom} className="pill mono" style={{ gap: 5 }}>
                        🏠 {maskFreeTextIpsAndPorts(dom, masked)}
                        <button
                          type="button"
                          style={{
                            border: 'none',
                            background: 'transparent',
                            cursor: 'pointer',
                            padding: 0,
                            display: 'inline-flex',
                            color: 'inherit',
                          }}
                          title={bi('移除', 'Remove')}
                          onClick={() => void onRemoveDirectDomain?.(dom)}
                        >
                          <X size={11} />
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="muted" style={{ fontSize: 12 }}>
                  {bi(
                    '命中以下域名时强制直连（PAC 优先级高于代理规则），避免浏览器静默更新或下载大安装包白白烧掉按量计费的住宅流量。',
                    'Matched domains bypass the fixed IP (evaluated before proxy rules in PAC) so OS/Chrome updates and CDNs never waste metered residential traffic.',
                  )}
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <input
                    className="input mono"
                    style={{ maxWidth: 320, minHeight: 28, fontSize: 12 }}
                    value={bypassInput}
                    onChange={(e) => setBypassInput(e.target.value)}
                    placeholder={bi('添加省流排除域名（如 dl.google.com, cdn.example.com）', 'Add bypass domain (e.g. dl.google.com)')}
                  />
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={splitCustomPacTargets(bypassInput).length === 0 || busy !== null}
                    onClick={() => {
                      const targets = splitCustomPacTargets(bypassInput)
                      if (targets.length === 0) return
                      const op =
                        targets.length > 1 && onBatchAddBypassDomains
                          ? onBatchAddBypassDomains(targets)
                          : onAddBypassDomain(targets[0])
                      void op.then(() => setBypassInput('')).catch(() => {})
                    }}
                  >
                    <Plus size={12} />
                    {bi('加入省流排除', 'Add Bypass')}
                  </button>
                  {(config.bypassDomains ?? []).map((dom) => (
                    <span key={dom} className="pill mono" style={{ gap: 5 }}>
                      {maskFreeTextIpsAndPorts(dom, masked)}
                      <button
                        type="button"
                        style={{
                          border: 'none',
                          background: 'transparent',
                          cursor: 'pointer',
                          padding: 0,
                          display: 'inline-flex',
                          color: 'inherit',
                        }}
                        title={bi('移除', 'Remove')}
                        onClick={() => void onRemoveBypassDomain(dom)}
                      >
                        <X size={11} />
                      </button>
                    </span>
                  ))}
                </div>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Sub-Tab 2: Isolated Browser & Terminal Workspaces */}
      {effectiveSubTab === 'isolated' && (
        <section className="gh-box">
          <div className="gh-box-header">
            <h3 className="gh-box-title">
              <Globe size={14} color="var(--gh-accent)" />
              {bi('独立隔离浏览器 & AI 专属终端', 'Isolated Browsers & Developer Terminals')}
              <span className="gh-counter">{config.workspaces.length}</span>
            </h3>
            <div className="row-actions">
              <div className="segmented">
                <button type="button" aria-pressed={wsFilter === 'all'} onClick={() => setWsFilter('all')}>
                  {bi('全部', 'All')}
                </button>
                {PRESET_CATEGORIES.map((c) => (
                  <button key={c.id} type="button" aria-pressed={wsFilter === c.id} onClick={() => setWsFilter(c.id)}>
                    {bi(c.zh, c.en)}
                  </button>
                ))}
              </div>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={activeLines.length === 0}
                onClick={() => setPresetsModalOpen(true)}
              >
                <Sparkles size={13} />
                {bi(`从常用场景创建 (${WORKSPACE_PRESETS.length})`, `Add Preset (${WORKSPACE_PRESETS.length})`)}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={activeLines.length === 0}
                onClick={handleOpenCustom}
              >
                <Plus size={12} />
                {bi('自定义空间', 'Custom')}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={activeLines.length === 0}
                onClick={() => {
                  setWsImportLineId(effectiveQuickLine)
                  setWsImportOpen(true)
                }}
                title={bi('导入其他电脑导出的 AES-256-GCM 加密环境包（含 Cookie 登录态）', 'Import encrypted workspace bundle (.anchorws.json)')}
              >
                <Upload size={12} />
                {bi('导入加密环境包', 'Import Bundle')}
              </button>
            </div>
          </div>

          <div className="gh-box-body">
            <SceneRoutineBar
              activeLines={activeLines.filter((l) => {
                const s = snapshots.find((sn) => sn.lineId === l.id)
                return l.enabled && s?.listening && s?.gateState === 'active'
              })}
              workspaces={config.workspaces}
              scenes={config.scenes ?? []}
              agentLeases={state.agentLeases ?? []}
              defaultBrowser={browsers[0]?.kind}
              masked={masked}
              bi={bi}
              onRefreshState={onRefreshState}
              onNotify={onNotify}
            />
            <div className="muted" style={{ marginBottom: 12, fontSize: 12 }}>
              {bi(
                '平时只用几个网站时，前面「网站与 IP 勾选分流」最轻便；只有同平台多账号 / 多店铺需要彻底隔离 Cookie、防 WebRTC 与对时区时，在这里创建独立窗口。',
                'Use Website Checklist for everyday browsing; use Isolated Browsers here when running multiple accounts/stores needing separate Cookies, WebRTC protection & aligned timezone.',
              )}
            </div>
          {filteredWorkspaces.length === 0 ? (
            <div className="empty-state" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 10 }}>
              <div>
                {activeLines.length === 0
                  ? bi('请先在「固定 IP 池」添加一条在用住宅 IP（非热备），再创建独立隔离浏览器。', 'Add an active Fixed Residential IP line first before creating isolated workspaces.')
                  : bi('当前分类还没有独立隔离工作空间，点击下方按钮从 18 个官方场景中一键创建。', 'No isolated workspaces in this category yet — browse the 18 official presets.')}
              </div>
              {activeLines.length > 0 && (
                <button type="button" className="btn btn-primary btn-sm" onClick={() => setPresetsModalOpen(true)}>
                  <Sparkles size={13} />
                  {bi('打开常用场景库（Claude / ChatGPT / TikTok / Amazon…）', 'Browse Official Presets')}
                </button>
              )}
            </div>
          ) : (
            <div className="grid-2">
              {filteredWorkspaces.map((ws) => {
                const rawLine = config.lines.find((l) => l.id === ws.lineId)
                const line =
                  rawLine && !rawLine.standby && rawLine.localPort > 0 ? rawLine : undefined
                const probe = line ? probes[line.id] : undefined
                const snap = line ? snapshots.find((s) => s.lineId === line.id) : undefined
                const rt = workspaceRuntime?.[ws.id]
                const paused = snap?.gateState === 'pausedByLock' || snap?.gateState === 'pausedManual'
                return (
                  <div
                    key={ws.id}
                    style={{
                      border: '1px solid var(--border)',
                      borderRadius: 11,
                      padding: '13px 15px',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 10,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 10 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                        <BrandIcon presetId={ws.presetId} size={20} />
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                            <strong style={{ fontSize: 14.5, minWidth: 0 }}>
                              {maskFreeTextIpsAndPorts(ws.name, masked)}
                            </strong>
                            <span className="pill">
                              {ws.kind === 'browser'
                                ? ws.browser === 'camoufox'
                                  ? 'Camoufox'
                                  : ws.browser === 'cloakBrowser'
                                    ? 'CloakBrowser'
                                    : ws.browser === 'custom'
                                      ? bi('自定义', 'Custom')
                                      : (ws.browser ?? 'chrome').toUpperCase()
                                : ws.kind === 'terminal'
                                  ? bi('终端', 'CLI')
                                  : bi('应用', 'App')}
                            </span>
                            {line && !line.enabled && (
                              <span className="pill pill-warn">{bi('专线已停用', 'Line Disabled')}</span>
                            )}
                            {paused && <span className="pill pill-error">{bi('已自动拦截', 'Paused')}</span>}
                            {snap?.gateState === 'verifying' && (
                              <span className="pill pill-warn">{bi('零真空复核中', 'Verifying')}</span>
                            )}
                            {rt?.receiptState === 'bypass_alert' && (
                              <span
                                className="pill pill-error mono"
                                title={bi(
                                  `OS 级旁路审计检测到 PID ${rt.activePid} 存在 ${rt.bypassLeaks} 条绕过固定端口的连接！`,
                                  `OS bypass audit caught ${rt.bypassLeaks} leak(s) for PID ${rt.activePid}`,
                                )}
                              >
                                🔴 {bi(`旁路泄漏 (${rt.bypassLeaks})`, `Bypass (${rt.bypassLeaks})`)}
                              </span>
                            )}
                            {rt?.receiptState === 'verified_traffic' && (
                              <span
                                className="pill pill-ok mono"
                                title={bi(
                                  `OS 级实证：PID ${rt.activePid} 正经由固定端口转发（${rt.gatewayHits} 次命中，0 旁路直连）`,
                                  `Verified: PID ${rt.activePid} routing via fixed port (${rt.gatewayHits} hits, 0 bypass)`,
                                )}
                              >
                                🛡️ {bi(`已实证 · ${rt.gatewayHits}命中 · 0旁路`, `Verified · ${rt.gatewayHits} hits`)}
                              </span>
                            )}
                            {rt?.receiptState === 'waiting_traffic' && rt.activePid && (
                              <span
                                className="pill pill-warn mono"
                                title={bi(
                                  `工作空间 PID ${rt.activePid} 已启动，正在等待首次网络请求进入 :${masked ? '••••' : line?.localPort ?? ''}`,
                                  `PID ${rt.activePid} running, waiting for first request into :${masked ? '••••' : line?.localPort ?? ''}`,
                                )}
                              >
                                ⏳ PID {rt.activePid} · {bi('等待进端口', 'Waiting traffic')}
                              </span>
                            )}
                          </div>
                          <div className="muted" style={{ marginTop: 2 }}>
                            {line ? (
                              <>
                                {maskFreeTextIpsAndPorts(line.name, masked)}{' '}
                                <span className="mono">(:{masked ? '••••' : line.localPort})</span>
                                {probe?.exitIp && (
                                  <>
                                    {' · '}
                                    <span className="mono">
                                      {maskIpDisplay(probe.exitIp, masked)}
                                    </span>{' '}
                                    ({probe.grade === '-' ? bi('待复核', 'Pending') : probe.grade})
                                  </>
                                )}
                              </>
                            ) : rawLine?.standby ? (
                              bi(`原专线「${maskFreeTextIpsAndPorts(rawLine.name, masked)}」已转入热备池（请点更多编辑改绑）`, `Bound line "${maskFreeTextIpsAndPorts(rawLine.name, masked)}" is in Standby Pool`)
                            ) : (
                              bi('绑定的专线已删除', 'Bound line missing')
                            )}
                          </div>
                        </div>
                      </div>
                    </div>

                    {ws.kind === 'browser' && (
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 8,
                          flexWrap: 'wrap',
                          fontSize: 11.5,
                        }}
                      >
                        <div
                          className="muted"
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: 6,
                            flexWrap: 'wrap',
                            minWidth: 0,
                          }}
                        >
                          {ws.blockWebrtcLeak && (
                            <span>{bi('WebRTC 防漏', 'WebRTC Safe')}</span>
                          )}
                          {ws.alignTimezoneLang && (rt?.effectiveTimezone || rt?.effectiveLang) && (
                            <span className="mono">
                              · {[rt?.effectiveTimezone, rt?.effectiveLang].filter(Boolean).join(' / ')}
                            </span>
                          )}
                          {rt?.profileExists && (
                            <span className="mono">· {formatSize(rt.profileSizeBytes)}</span>
                          )}
                          {ws.cdpEnabled && !isGeckoBrowser(ws.browser, ws.customBrowserPath) && (
                            <span
                              className="mono"
                              style={{ color: 'var(--gh-accent)' }}
                              title={bi(
                                '已开启本机回环 CDP 端口，可供 Playwright / Browser-Use / Claude Code 接管',
                                'Loopback-only CDP enabled for Playwright / AI Agents',
                              )}
                            >
                              · CDP :{masked ? '••••' : ws.cdpPort || 19222}
                            </span>
                          )}
                        </div>
                        {(browserLinePeers.get(ws.lineId)?.length ?? 0) > 1 && (
                          <span
                            className="pill pill-warn"
                            title={bi(
                              `与 ${(browserLinePeers.get(ws.lineId) ?? []).filter((p) => p.id !== ws.id).map((p) => maskFreeTextIpsAndPorts(p.name, masked)).join('、')} 共用同一固定 IP；高敏多账号建议分配独立专线`,
                              'Shares this fixed IP with another browser workspace',
                            )}
                          >
                            <AlertTriangle size={10} />
                            {bi('共享出口防串号', 'Shared Exit')}
                          </span>
                        )}
                      </div>
                    )}

                    <div className="row-actions" style={{ justifyContent: 'space-between' }}>
                      <div className="row-actions" style={{ gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-emerald btn-sm"
                          disabled={
                            busy !== null ||
                            !line ||
                            !line.enabled ||
                            !snap?.listening ||
                            snap.gateState !== 'active'
                          }
                          onClick={() => onLaunch(ws.id)}
                        >
                          <Play size={12} />
                          {busy === `launch:${ws.id}` ? bi('核验启动…', 'Launching…') : bi('核验并启动', 'Verify & Launch')}
                        </button>
                        {ws.kind === 'browser' &&
                          ws.cdpEnabled &&
                          !isGeckoBrowser(ws.browser, ws.customBrowserPath) && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => setAgentSnippetTarget(ws)}
                            title={bi('查看 Playwright MCP / Chrome DevTools MCP / OpenClaw / browser-use / agent-browser 接管配置', 'Open 5-framework AI Agent connection snippets')}
                          >
                            <Bot size={12} />
                            {bi('AI 接管', 'AI Agent')}
                          </button>
                        )}
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={(e) => openWsMenu(e, ws.id)}
                      >
                        {bi('更多', 'More')}
                        <ChevronDown size={12} />
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
          </div>
        </section>
      )}

      {/* Sub-Tab 3: Pre-Built 16 Desktop App Checkbox Wall + Custom .exe */}
      {effectiveSubTab === 'apps' && (
        <div className="stack" style={{ gap: 14, width: '100%' }}>
          <section className="gh-box">
            <div className="gh-box-body" style={{ background: 'var(--gh-subtle)' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
                <div className="row-actions" style={{ gap: 10, minWidth: 0, maxWidth: '100%' }}>
                  <strong style={{ fontSize: 13 }}>
                    {bi('勾选软件将走哪条固定 IP：', 'Route ticked desktop apps via:')}
                  </strong>
                  <select
                    className="select"
                    style={{ width: 'auto', minWidth: 'min(220px, 100%)', maxWidth: '100%', fontWeight: 600 }}
                    value={effectiveAppLine}
                    onChange={(e) => setAppLineId(e.target.value)}
                  >
                    {activeLines.length === 0 ? (
                      <option value="">{bi('请先添加在用固定 IP（非热备）', 'Add an active Fixed IP first')}</option>
                    ) : (
                      activeLines.map((l) => (
                        <option key={l.id} value={l.id}>
                          :{masked ? '••••' : l.localPort} · {maskFreeTextIpsAndPorts(l.name, masked)}
                        </option>
                      ))
                    )}
                  </select>
                </div>
                <span className={`pill ${state.appRouterStatus?.addonInstalled ? 'pill-ok' : 'pill-info'}`}>
                  {state.appRouterStatus?.addonInstalled
                    ? bi('已检测到 ProxiFyre 插件', 'ProxiFyre Add-On Detected')
                    : bi('配置自动同步 · 按需放入可选 ProxiFyre 插件', 'Config Synced · Optional ProxiFyre Add-On')}
                </span>
              </div>
              <div className="muted" style={{ marginTop: 7, fontSize: 11.5 }}>
                {bi(
                  '直接勾选你想单独走固定 IP 的 Windows 桌面软件（含子进程继承），也支持在下方手动填写任意 .exe 文件名；主程序始终保持零驱动轻量化。',
                  'Tick Windows desktop apps to route through this fixed IP (with child-process inheritance), or add any custom .exe below.',
                )}
              </div>
            </div>
          </section>

          {/* 16 Curated Desktop App Checkbox Wall */}
          <section className="gh-box">
            <div className="gh-box-header">
              <h3 className="gh-box-title">
                <AppWindow size={14} color="var(--gh-success-fg)" />
                {bi('常用桌面软件一键勾选', 'Popular Desktop Apps')}
                <span className="gh-counter">{appPresets.length}</span>
              </h3>
              <div style={{ position: 'relative', minWidth: 200, maxWidth: 250, flex: '0 1 240px' }}>
                <Search
                  size={13}
                  style={{ position: 'absolute', left: 9, top: '50%', transform: 'translateY(-50%)', color: 'var(--gh-fg-muted)' }}
                />
                <input
                  className="input"
                  style={{ paddingLeft: 28, minHeight: 27, paddingTop: 3, paddingBottom: 3, fontSize: 12 }}
                  value={appSearch}
                  onChange={(e) => setAppSearch(e.target.value)}
                  placeholder={bi('搜索 Cursor / Telegram…', 'Search desktop apps…')}
                />
              </div>
            </div>

            <div className="gh-box-body">
              <div style={{ marginBottom: 11 }}>
                <div className="segmented" role="group">
                  <button type="button" aria-pressed={appCat === 'all'} onClick={() => setAppCat('all')}>
                    {bi(`全部 (${appPresets.length})`, `All (${appPresets.length})`)}
                  </button>
                  {APP_PRESET_CATEGORIES.map((cat) => (
                    <button
                      key={cat.id}
                      type="button"
                      aria-pressed={appCat === cat.id}
                      onClick={() => setAppCat(cat.id)}
                    >
                      {bi(cat.zh, cat.en)}
                    </button>
                  ))}
                </div>
              </div>

              <div className="check-wall">
                {filteredAppPresets.map((preset) => {
                  const matched = appByExe.get(preset.executableName.toLowerCase())
                  const isCurrentLine = Boolean(matched && matched.lineId === effectiveAppLine)
                  const isOtherLine = Boolean(matched && matched.lineId !== effectiveAppLine)
                  const otherName = isOtherLine
                    ? maskFreeTextIpsAndPorts(config.lines.find((l) => l.id === matched?.lineId)?.name, masked)
                    : ''
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      role="checkbox"
                      aria-checked={isCurrentLine || isOtherLine}
                      disabled={busy !== null || !effectiveAppLine}
                      className={`check-card ${isCurrentLine ? 'checked' : isOtherLine ? 'other-line' : ''}`}
                      onClick={() => void handleToggleAppPreset(preset)}
                    >
                      <span className="check-box">
                        {(isCurrentLine || isOtherLine) && <Check size={11} strokeWidth={3} />}
                      </span>
                      <span className="mono-badge" style={{ background: preset.badgeBg, color: preset.badgeFg }}>
                        {preset.shortCode}
                      </span>
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                          <strong style={{ fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {bi(preset.nameZh, preset.nameEn)}
                          </strong>
                          <span className="muted mono" style={{ fontSize: 10, flexShrink: 0 }}>
                            {preset.executableName}
                          </span>
                        </div>
                        <div className="muted" style={{ fontSize: 10.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {isOtherLine
                            ? bi(`当前走：${otherName}`, `On: ${otherName}`)
                            : bi(preset.descZh, preset.descEn)}
                        </div>
                      </div>
                    </button>
                  )
                })}
              </div>
            </div>
          </section>

          {/* Custom Desktop App Form + Bound Apps Table */}
          <section className="gh-box">
            <div className="gh-box-header">
              <h3 className="gh-box-title">
                <Plus size={14} color="var(--gh-accent)" />
                {bi('自定义其他桌面软件 (.exe)', 'Custom Desktop Executable (.exe)')}
                <span className="gh-counter">{config.appRoutes.length}</span>
              </h3>
            </div>
            <div className="gh-box-body">
              <div style={{ display: 'grid', gridTemplateColumns: '170px minmax(0,1fr) auto auto', gap: 8, alignItems: 'center' }}>
                <input
                  className="input"
                  value={appName}
                  onChange={(e) => setAppName(e.target.value)}
                  placeholder={bi('软件名 (如 企业工具)', 'App name')}
                />
                <input
                  className="input mono"
                  value={appExe}
                  onChange={(e) => setAppExe(e.target.value)}
                  placeholder="MyApp.exe"
                />
                <label style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 12, whiteSpace: 'nowrap', cursor: 'pointer' }}>
                  <input type="checkbox" checked={includeChildren} onChange={(e) => setIncludeChildren(e.target.checked)} />
                  <span>{bi('含子进程', '+Children')}</span>
                </label>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={!appExe.trim() || !effectiveAppLine}
                  onClick={() => {
                    const existing = appByExe.get(appExe.trim().toLowerCase())
                    void onUpsertAppRoute({
                      id: existing?.id ?? '',
                      appName: appName.trim() || existing?.appName || appExe.trim(),
                      executableName: appExe.trim(),
                      lineId: effectiveAppLine,
                      includeChildren,
                      enabled: true,
                    })
                      .then(() => {
                        setAppName('')
                        setAppExe('')
                      })
                      .catch(() => {})
                  }}
                >
                  <Plus size={12} />
                  {bi('添加软件', 'Add App')}
                </button>
              </div>
              {state.appRouterStatus && (
                <div className="muted mono" style={{ marginTop: 8, fontSize: 11 }}>
                  {bi('配置文件路径：', 'Config path: ')}
                  {state.appRouterStatus.configPath}
                </div>
              )}
            </div>

            {config.appRoutes.length > 0 && (
              <div style={{ borderTop: '1px solid var(--gh-border-muted)', overflowX: 'auto' }}>
                <table className="table">
                  <thead>
                    <tr>
                      <th>{bi('已启用转发的软件', 'Bound App')}</th>
                      <th>{bi('程序文件名', 'Executable')}</th>
                      <th>{bi('固定通道端口', 'Channel Port')}</th>
                      <th>{bi('子进程继承', 'Children')}</th>
                      <th style={{ width: 70 }}>{bi('移除', 'Remove')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {config.appRoutes.map((r) => {
                      const line = config.lines.find((l) => l.id === r.lineId)
                      return (
                        <tr key={r.id}>
                          <td><strong>{r.appName}</strong></td>
                          <td className="mono">{r.executableName}</td>
                          <td className="mono">
                            {line
                              ? line.standby || !line.localPort
                                ? `${maskFreeTextIpsAndPorts(line.name, masked)} (${bi('热备池 · 未监听', 'Standby')})`
                                : `${maskFreeTextIpsAndPorts(line.name, masked)} (127.0.0.1:${masked ? '••••' : line.localPort})`
                              : bi('专线已删除', 'Deleted')}
                          </td>
                          <td>
                            <span className={`pill ${r.includeChildren ? 'pill-ok' : ''}`}>
                              {r.includeChildren ? bi('自动继承子进程', 'Included') : bi('仅主进程', 'Main only')}
                            </span>
                          </td>
                          <td>
                            <button type="button" className="btn btn-sm btn-ghost" onClick={() => void onDeleteAppRoute(r.id)}>
                              <Trash2 size={12} />
                            </button>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Floating More Action Menu for Workspace Cards */}
      {menuState && menuWs && (
        <div
          className="action-menu"
          style={menuState.style}
          onClick={(e) => e.stopPropagation()}
        >
          {/* Group 1: Shortcut & Self-Verify */}
          {menuWsLine && !menuWsLine.standby && menuWsLine.localPort > 0 && (
            <>
              <button
                type="button"
                className="action-menu-item"
                disabled={busy !== null}
                onClick={() => {
                  setMenuState(null)
                  onCreateShortcut(menuWs.id)
                }}
              >
                <ExternalLink size={13} />
                <span>{bi('生成桌面快捷方式', 'Create Desktop Shortcut')}</span>
              </button>
              {menuWs.kind === 'browser' && (
                <button
                  type="button"
                  className="action-menu-item"
                  onClick={() => {
                    setMenuState(null)
                    onCopyText(
                      `http://127.0.0.1:${config.localApiPort || 18199}/verify?port=${menuWsLine.localPort}`,
                      bi(
                        '已复制防关联真走流自检页网址，粘贴到该隔离浏览器打开即可核验出口 IP、WebRTC 与时区！',
                        'Copied anti-correlation verification URL',
                      ),
                    )
                  }}
                >
                  <ShieldCheck size={13} />
                  <span>{bi('复制防关联自检网址', 'Copy Verification URL')}</span>
                </button>
              )}
              <div className="action-menu-sep" />
            </>
          )}

          {/* Group 2: Session, Snapshots & Migration */}
          {menuWs.kind === 'browser' && (
            <>
              <button
                type="button"
                className="action-menu-item"
                onClick={() => {
                  setMenuState(null)
                  setSnapshotTarget(menuWs)
                }}
              >
                <Camera size={13} />
                <span>{bi('纯净环境快照（时光机）', 'Clean Snapshots (Time Machine)')}</span>
              </button>
              <button
                type="button"
                className="action-menu-item"
                onClick={() => {
                  setMenuState(null)
                  setCookieTarget(menuWs)
                }}
              >
                <Cookie size={13} />
                <span>{bi('离线 Cookie 桥接与保活体检', 'Offline Cookie Bridge')}</span>
              </button>
              <button
                type="button"
                className="action-menu-item"
                onClick={() => {
                  setMenuState(null)
                  setWsBundlePass('')
                  setWsExportTarget(menuWs)
                }}
              >
                <Lock size={13} />
                <span>{bi('导出加密环境包 (含 Cookie)', 'Export Encrypted Bundle')}</span>
              </button>
              <button
                type="button"
                className="action-menu-item"
                onClick={() => {
                  setMenuState(null)
                  onClearCache(menuWs.id)
                }}
              >
                <Eraser size={13} />
                <span>{bi('仅清缓存（保留 Cookie）', 'Clear Cache (Keep Cookies)')}</span>
              </button>
              <div className="action-menu-sep" />
            </>
          )}

          {/* Group 3: Management */}
          {menuWs.kind === 'browser' && (
            <button
              type="button"
              className="action-menu-item"
              onClick={() => {
                setMenuState(null)
                onOpenProfileDir(menuWs.id)
              }}
            >
              <FolderOpen size={13} />
              <span>{bi('打开独立数据目录', 'Open Profile Folder')}</span>
            </button>
          )}
          {menuWs.kind !== 'browser' && menuWs.projectDir && menuWsLine && (
            <button
              type="button"
              className="action-menu-item"
              onClick={() => {
                setMenuState(null)
                void onWriteProjectEnv(menuWs.projectDir!, menuWsLine.id)
              }}
            >
              <FileCode2 size={13} />
              <span>{bi('生成 .anchor-ip.yaml', 'Write .anchor-ip.yaml')}</span>
            </button>
          )}
          <button
            type="button"
            className="action-menu-item"
            onClick={() => {
              setMenuState(null)
              handleOpenEdit(menuWs)
            }}
          >
            <Pencil size={13} />
            <span>{bi('编辑工作空间配置', 'Edit Workspace')}</span>
          </button>
          <div className="action-menu-sep" />
          <button
            type="button"
            className="action-menu-item danger"
            onClick={() => {
              setMenuState(null)
              void onDeleteWorkspace(menuWs.id)
            }}
          >
            <Trash2 size={13} />
            <span>{bi('删除此工作空间', 'Delete Workspace')}</span>
          </button>
        </div>
      )}

      {/* 18-Preset Brand Picker Modal for Isolated Browsers */}
      {presetsModalOpen && (
        <div className="modal-backdrop" onClick={() => setPresetsModalOpen(false)}>
          <div
            className="modal"
            style={{ width: 'min(820px, 94vw)', maxHeight: '86vh', overflowY: 'auto' }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="card-header" style={{ marginBottom: 4 }}>
              <div>
                <h3 className="card-title">
                  <Sparkles size={16} color="var(--emerald)" />
                  {bi('从常用场景一键创建隔离工作空间', 'Create Isolated Workspace from Presets')}
                </h3>
                <div className="muted" style={{ marginTop: 2 }}>
                  {bi('先选择要绑定的固定住宅 IP，再点击任意场景立即建好隔离窗口。', 'Choose the target Fixed IP line below and click any preset to add.')}
                </div>
              </div>
              <div className="row-actions" style={{ minWidth: 0, maxWidth: '100%' }}>
                <span className="muted">{bi('绑定专线：', 'Line:')}</span>
                <select
                  className="select"
                  style={{ width: 'auto', minWidth: 0, maxWidth: '100%', padding: '5px 10px', fontSize: 12.5 }}
                  value={effectiveQuickLine}
                  onChange={(e) => setQuickLineId(e.target.value)}
                >
                  {activeLines.map((l) => (
                    <option key={l.id} value={l.id}>
                      :{masked ? '••••' : l.localPort} · {maskFreeTextIpsAndPorts(l.name, masked)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              <div className="segmented" role="group">
                <button type="button" aria-pressed={presetCat === 'all'} onClick={() => setPresetCat('all')}>
                  {bi(`全部 (${WORKSPACE_PRESETS.length})`, `All (${WORKSPACE_PRESETS.length})`)}
                </button>
                {PRESET_CATEGORIES.map((cat) => (
                  <button
                    key={cat.id}
                    type="button"
                    aria-pressed={presetCat === cat.id}
                    onClick={() => setPresetCat(cat.id)}
                  >
                    {bi(cat.zh, cat.en)}
                  </button>
                ))}
              </div>
              <div style={{ position: 'relative', minWidth: 170, maxWidth: 220, flex: '1 1 180px' }}>
                <Search
                  size={12}
                  style={{ position: 'absolute', left: 9, top: '50%', transform: 'translateY(-50%)', color: 'var(--gh-fg-muted)' }}
                />
                <input
                  className="input"
                  style={{ paddingLeft: 28, height: 28, fontSize: 12 }}
                  value={presetSearch}
                  onChange={(e) => setPresetSearch(e.target.value)}
                  placeholder={bi(`搜索 ${WORKSPACE_PRESETS.length} 款场景…`, `Search ${WORKSPACE_PRESETS.length} presets…`)}
                />
              </div>
            </div>

            <div className="preset-grid">
              <div
                className="preset-card"
                style={{ borderStyle: 'dashed', background: 'var(--gh-subtle)' }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                  <span
                    className="mono-badge"
                    style={{ width: 32, height: 32, borderRadius: 9, background: 'var(--gh-accent-subtle)', color: 'var(--gh-accent)' }}
                  >
                    <Plus size={16} />
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 700, fontSize: 13 }}>
                      {bi('自定义空白隔离空间', 'Custom Blank Workspace')}
                    </div>
                    <div className="muted" style={{ fontSize: 11.5 }}>
                      {bi('自由指定网址、浏览器、CLI 或桌面程序', 'Any URL, browser, CLI, or desktop app')}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => {
                    setPresetsModalOpen(false)
                    handleOpenCustom()
                  }}
                >
                  <Plus size={12} />
                  {bi('创建', 'New')}
                </button>
              </div>
              {filteredPresets.map((preset) => (
                <div key={preset.id} className="preset-card">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                    <BrandIcon presetId={preset.id} size={18} />
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 700, fontSize: 13 }}>{bi(preset.nameZh, preset.nameEn)}</div>
                      <div className="muted" style={{ fontSize: 11.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {bi(preset.descZh, preset.descEn)}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy !== null || !effectiveQuickLine}
                    onClick={() => void handleQuickAddPreset(preset)}
                  >
                    <Plus size={12} />
                    {bi('添加', 'Add')}
                  </button>
                </div>
              ))}
            </div>

            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-sm" onClick={() => setPresetsModalOpen(false)}>
                {bi('关闭', 'Close')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Custom / Edit Workspace Modal */}
      {open && (
        <div className="modal-backdrop" onClick={() => setOpen(false)}>
          <div className="modal" style={{ maxHeight: '88vh', overflowY: 'auto' }} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>
              {editingWs
                ? bi(`编辑工作空间 · ${editingWs.name}`, `Edit Workspace · ${editingWs.name}`)
                : bi('配置隔离工作空间', 'Configure Isolated Workspace')}
            </h3>
            <div className="field">
              <label>{bi('空间名称', 'Workspace Name')}</label>
              <input
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={bi('例如：美国独立站运营 / 项目专属终端', 'e.g. US Store / Project Terminal')}
              />
            </div>

            <div className="field-row">
              <div className="field">
                <label>{bi('类型', 'Type')}</label>
                <select className="select" value={kind} onChange={(e) => setKind(e.target.value as WorkspaceKind)}>
                  <option value="browser">{bi('独立浏览器工作空间', 'Isolated Browser Profile')}</option>
                  <option value="terminal">{bi('AI / 开发者专属终端', 'AI / Dev Terminal')}</option>
                  <option value="app">{bi('桌面应用启动器 (Cursor 等)', 'Desktop App Launcher')}</option>
                </select>
              </div>
              <div className="field">
                <label>{bi('绑定固定专线', 'Fixed IP Line')}</label>
                <select className="select" value={lineId} onChange={(e) => setLineId(e.target.value)}>
                  {activeLines.length === 0 ? (
                    <option value="">{bi('无可用在用专线', 'No active line')}</option>
                  ) : (
                    activeLines.map((l) => (
                      <option key={l.id} value={l.id}>
                        :{masked ? '••••' : l.localPort} · {maskFreeTextIpsAndPorts(l.name, masked)}
                      </option>
                    ))
                  )}
                </select>
              </div>
            </div>

            {kind === 'browser' &&
              (browserLinePeers.get(lineId) ?? []).some((w) => w.id !== editingWs?.id) && (
                <div
                  style={{
                    background: 'var(--amber-soft)',
                    color: 'var(--amber)',
                    border: '1px solid color-mix(in srgb, var(--amber) 40%, var(--border))',
                    borderRadius: 8,
                    padding: '7px 10px',
                    fontSize: 12,
                    display: 'flex',
                    alignItems: 'center',
                    gap: 6,
                  }}
                >
                  <AlertTriangle size={14} />
                  <span>
                    {bi(
                      `防串号提示：该专线已绑定「${(browserLinePeers.get(lineId) ?? []).filter((w) => w.id !== editingWs?.id).map((w) => maskFreeTextIpsAndPorts(w.name, masked)).join('、')}」，若用于多店铺/同平台多账号建议选用其他独立固定专线。`,
                      'Anti-mixup notice: another browser workspace already uses this line. Use separate lines for multi-account isolation.',
                    )}
                  </span>
                </div>
              )}

            {kind === 'browser' && (
              <>
                <div className="field">
                  <label>{bi('选择浏览器内核', 'Browser Engine')}</label>
                  <select className="select" value={browser} onChange={(e) => setBrowser(e.target.value as BrowserKind)}>
                    {browsers.length > 0 ? (
                      browsers.map((b) => (
                        <option key={b.kind} value={b.kind}>
                          {b.kind === 'cloakBrowser'
                            ? bi('CloakBrowser（开源隐身 Chromium 内核）', 'CloakBrowser (Open-Source Stealth Chromium)')
                            : b.kind === 'camoufox'
                              ? bi('Camoufox（开源反检测 Firefox 内核）', 'Camoufox (Open-Source Anti-Detect)')
                              : b.name}
                        </option>
                      ))
                    ) : (
                      <>
                        <option value="chrome">Google Chrome</option>
                        <option value="edge">Microsoft Edge</option>
                        <option value="brave">Brave</option>
                        <option value="firefox">Firefox</option>
                      </>
                    )}
                    {browsers.length > 0 &&
                      browser !== 'custom' &&
                      browser !== 'cloakBrowser' &&
                      browser !== 'camoufox' &&
                      !browsers.some((b) => b.kind === browser) && (
                        <option value={browser}>
                          {bi(`${browser}（当前机器未检测到安装）`, `${browser} (not detected on this machine)`)}
                        </option>
                      )}
                    {!browsers.some((b) => b.kind === 'cloakBrowser') && (
                      <option value="cloakBrowser">{bi('CloakBrowser（开源隐身 Chromium 内核）', 'CloakBrowser (Open-Source Stealth Chromium)')}</option>
                    )}
                    {!browsers.some((b) => b.kind === 'camoufox') && (
                      <option value="camoufox">{bi('Camoufox（开源反检测 Firefox 内核）', 'Camoufox (Open-Source Anti-Detect)')}</option>
                    )}
                    <option value="custom">{bi('自定义浏览器可执行路径 (.exe)', 'Custom Browser Executable')}</option>
                  </select>
                </div>
                {browser === 'custom' && (
                  <div className="field">
                    <label>{bi('自定义浏览器可执行文件路径', 'Custom Browser Executable Path')}</label>
                    <input
                      className="input mono"
                      value={customBrowserPath}
                      onChange={(e) => setCustomBrowserPath(e.target.value)}
                      placeholder={bi(
                        'C:\\Users\\...\\camoufox\\camoufox.exe 或其他 Chromium/Gecko 路径',
                        'C:\\Users\\...\\camoufox\\camoufox.exe or Chromium/Gecko binary path',
                      )}
                    />
                  </div>
                )}
                <div className="field">
                  <label>{bi('启动默认打开网址（每行一个，可选）', 'Startup URLs (one per line)')}</label>
                  <textarea className="textarea" style={{ minHeight: 72 }} value={urlsText} onChange={(e) => setUrlsText(e.target.value)} />
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
                    <input type="checkbox" checked={blockWebrtcLeak} onChange={(e) => setBlockWebrtcLeak(e.target.checked)} />
                    <span>{bi('防止网页读取本机真实 IP（WebRTC 保护）', 'Block WebRTC real-IP leak (disable non-proxied UDP)')}</span>
                  </label>
                  <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
                    <input type="checkbox" checked={disableQuic} onChange={(e) => setDisableQuic(e.target.checked)} />
                    <span>{bi('禁用 HTTP/3 QUIC 强制走 TCP 代理（防 UDP 泄漏）', 'Disable HTTP/3 QUIC to prevent UDP bypass')}</span>
                  </label>
                  <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
                    <input type="checkbox" checked={alignTimezoneLang} onChange={(e) => setAlignTimezoneLang(e.target.checked)} />
                    <span>{bi('按固定出口所在地自动对齐浏览器时区与语言', 'Auto-align browser timezone & language with exit IP')}</span>
                  </label>
                  {!isGeckoBrowser(browser, customBrowserPath) ? (
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                      <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
                        <input
                          type="checkbox"
                          checked={cdpEnabled}
                          onChange={(e) => {
                            const next = e.target.checked
                            setCdpEnabled(next)
                            if (next) {
                              const currentPort = Number(cdpPort.trim())
                              const hasConflict = config.workspaces.some(
                                (w) =>
                                  w.id !== (editingWs?.id ?? '') &&
                                  w.cdpEnabled &&
                                  w.cdpPort === currentPort,
                              )
                              if (hasConflict || !currentPort) {
                                setCdpPort(String(pickNextFreeCdpPort(editingWs?.id)))
                              }
                            }
                          }}
                        />
                        <span>{bi('开放本机 AI / Playwright 接管口 (CDP 127.0.0.1)', 'Enable loopback AI/Playwright CDP port (127.0.0.1)')}</span>
                      </label>
                      {cdpEnabled && (
                        <input
                          type="number"
                          className="input mono"
                          style={{ width: 92, padding: '3px 7px', minHeight: 26, fontSize: 12 }}
                          value={cdpPort}
                          min={1024}
                          max={65535}
                          onChange={(e) => setCdpPort(e.target.value)}
                          onBlur={() => {
                            const n = Number(cdpPort.trim())
                            if (!Number.isInteger(n) || n < 1024 || n > 65535) {
                              setCdpPort(String(pickNextFreeCdpPort(editingWs?.id)))
                            }
                          }}
                        />
                      )}
                    </div>
                  ) : (
                    <div className="muted" style={{ fontSize: 11.5 }}>
                      {bi(
                        '提示：CDP (connectOverCDP) 仅适用于 Chrome / Edge / Brave 内核；Camoufox / Firefox 请直接使用 Playwright Firefox 协议或桌面隔离窗口。',
                        'Note: Chromium CDP applies to Chrome / Edge / Brave; Camoufox / Firefox use Gecko profile isolation.',
                      )}
                    </div>
                  )}
                </div>
              </>
            )}

            {kind !== 'browser' && (
              <div className="field">
                <label>{bi('项目文件夹路径（填写后可一键生成 .anchor-ip.yaml）', 'Project Directory (supports .anchor-ip.yaml)')}</label>
                <input className="input" value={projectDir} onChange={(e) => setProjectDir(e.target.value)} placeholder="D:\Projects\my-ai-app" />
              </div>
            )}

            {(kind === 'app' || kind === 'terminal') && (
              <div className="field">
                <label>
                  {kind === 'terminal'
                    ? bi('CLI 启动命令或路径（留空时按预置自动使用）', 'CLI Command or Path (uses preset default if blank)')
                    : bi('应用可执行路径或命令（Cursor 留空时自动检测常见安装路径）', 'App Executable / Command (Cursor auto-detected if blank)')}
                </label>
                <input
                  className="input"
                  value={appCommand}
                  onChange={(e) => setAppCommand(e.target.value)}
                  placeholder={
                    kind === 'terminal'
                      ? 'codex / opencode / pi / claude'
                      : 'C:\\Users\\...\\Programs\\cursor\\Cursor.exe'
                  }
                />
              </div>
            )}

            <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
              <input type="checkbox" checked={preflightCheck} onChange={(e) => setPreflightCheck(e.target.checked)} />
              <span>{bi('开启启动前出口核验（若专线漂移或拦截，阻止启动）', 'Pre-flight exit verification before launch')}</span>
            </label>

            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn" onClick={() => setOpen(false)}>
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={
                  !name.trim() ||
                  !lineId ||
                  (kind === 'browser' && browser === 'custom' && !customBrowserPath.trim())
                }
                onClick={() => void handleSubmitModal()}
              >
                {editingWs ? bi('保存修改', 'Save Changes') : bi('保存工作空间', 'Save Workspace')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Shareable Rule Pack Export / Import Modal */}
      {rulePackModal && (
        <div className="modal-backdrop" onClick={() => setRulePackModal(null)}>
          <div className="modal" style={{ width: 'min(520px, 92vw)' }} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>
              {rulePackModal === 'export'
                ? bi('导出可分享分流规则包 (.anchor-rules.json)', 'Export Shareable Rule Pack')
                : bi('导入分流规则包 (.anchor-rules.json)', 'Import Shareable Rule Pack')}
            </h3>
            {rulePackModal === 'export' ? (
              <>
                <div className="muted" style={{ fontSize: 12 }}>
                  {bi(
                    '仅导出当前已勾选的域名、桌面软件文件名与省流排除列表；绝不含任何代理 IP、端口、账号密码或 Webhook 凭据，可放心分享给同事或社群。',
                    'Exports only domains, app executable names, and bypass list — zero IPs, ports, or credentials.',
                  )}
                </div>
                <div className="field">
                  <label>{bi('规则包名称', 'Rule Pack Name')}</label>
                  <input className="input" value={packName} onChange={(e) => setPackName(e.target.value)} />
                </div>
                <div className="field">
                  <label>{bi('说明（可选）', 'Description (optional)')}</label>
                  <input
                    className="input"
                    value={packDesc}
                    onChange={(e) => setPackDesc(e.target.value)}
                    placeholder={bi('例如：AI 开发 + 美区跨境店铺必备分流集', 'e.g. AI + US E-Commerce starter rules')}
                  />
                </div>
                <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
                  <button type="button" className="btn btn-sm" onClick={() => setRulePackModal(null)}>
                    {bi('取消', 'Cancel')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => {
                      void onExportRulePack(packName, packDesc)
                        .then(() => setRulePackModal(null))
                        .catch(() => {})
                    }}
                  >
                    <Download size={12} />
                    {bi('生成并下载规则包', 'Download Rule Pack')}
                  </button>
                </div>
              </>
            ) : (
              <>
                <div className="muted" style={{ fontSize: 12 }}>
                  {bi(
                    '将导入的域名与桌面软件规则自动绑定到上方已选中的固定专线，并合并省流排除域名。',
                    'Imports domains and desktop app rules onto the currently selected Fixed IP line.',
                  )}
                </div>
                <input
                  type="file"
                  accept=".json,.anchor-rules.json"
                  onChange={(e) => {
                    const file = e.target.files?.[0]
                    if (!file) return
                    void file.text().then((t) => setPackImportJson(t)).catch((err) => onNotify?.('error', String(err)))
                  }}
                />
                <textarea
                  className="textarea mono"
                  style={{ minHeight: 110, fontSize: 11.5 }}
                  value={packImportJson}
                  onChange={(e) => setPackImportJson(e.target.value)}
                  placeholder='{"format":"anchorip-rule-pack","version":1,...}'
                />
                <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
                  <button type="button" className="btn btn-sm" onClick={() => setRulePackModal(null)}>
                    {bi('取消', 'Cancel')}
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={!packImportJson.trim() || !effectivePacLine}
                    onClick={() => {
                      void onImportRulePack(packImportJson, effectivePacLine)
                        .then(() => {
                          setPackImportJson('')
                          setRulePackModal(null)
                        })
                        .catch(() => {})
                    }}
                  >
                    <Upload size={12} />
                    {bi('立即导入并生效', 'Import & Apply')}
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* Export Single Encrypted Workspace Bundle Modal */}
      {wsExportTarget && (
        <div className="modal-backdrop" onClick={() => setWsExportTarget(null)}>
          <div className="modal" style={{ width: 'min(480px, 92vw)' }} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>
              {bi(`导出加密环境包 · ${wsExportTarget.name}`, `Export Encrypted Bundle · ${wsExportTarget.name}`)}
            </h3>
            <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
              {bi(
                '将使用 AES-256-GCM 加密打包该隔离浏览器的配置与核心 Cookie/会话文件（自动剥离缓存目录），导出前请先完全关闭该隔离浏览器窗口。注：Camoufox / Firefox 导出的加密包跨不同电脑可直接恢复登录 Cookie；Windows 下 Chrome / Edge 的 Cookie 受当前 Windows 账户 DPAPI 保护（适合本机重装/备份恢复，跨不同电脑免登迁移推荐选用 Camoufox / Firefox 内核）。',
                'Packs workspace settings + Cookie/session files with AES-256-GCM (close browser first). Note: Camoufox/Firefox cookies transfer directly across PCs; Windows Chrome/Edge cookies are bound to the local Windows user DPAPI key.',
              )}
            </div>
            <div className="field">
              <label>{bi('设置加密口令（至少 6 位）', 'Encryption Passphrase (min 6 chars)')}</label>
              <input
                type="password"
                className="input"
                value={wsBundlePass}
                onChange={(e) => setWsBundlePass(e.target.value)}
                placeholder="••••••••"
              />
            </div>
            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-sm" onClick={() => setWsExportTarget(null)}>
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={wsBundlePass.trim().length < 6}
                onClick={() => {
                  const target = wsExportTarget
                  const pass = wsBundlePass
                  void onExportWorkspaceBundle(target.id, pass, target.name)
                    .then(() => {
                      setWsBundlePass('')
                      setWsExportTarget(null)
                    })
                    .catch(() => {})
                }}
              >
                <Lock size={12} />
                {bi('加密并下载 (.anchorws.json)', 'Encrypt & Download')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Import Single Encrypted Workspace Bundle Modal */}
      {wsImportOpen && (
        <div className="modal-backdrop" onClick={() => setWsImportOpen(false)}>
          <div className="modal" style={{ width: 'min(520px, 92vw)' }} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>
              {bi('导入加密环境包 (.anchorws.json)', 'Import Encrypted Workspace Bundle')}
            </h3>
            <div className="field">
              <label>{bi('导入后绑定到哪条固定专线', 'Bind Imported Workspace to Line')}</label>
              <select
                className="select"
                value={effectiveWsImportLine}
                onChange={(e) => setWsImportLineId(e.target.value)}
              >
                {activeLines.map((l) => (
                  <option key={l.id} value={l.id}>
                    :{masked ? '••••' : l.localPort} · {maskFreeTextIpsAndPorts(l.name, masked)}
                  </option>
                ))}
              </select>
            </div>
            <div className="field">
              <label>{bi('选择 .anchorws.json 文件（或粘贴内容）', 'Choose .anchorws.json File (or Paste)')}</label>
              <input
                type="file"
                accept=".json,.anchorws.json"
                onChange={(e) => {
                  const file = e.target.files?.[0]
                  if (!file) return
                  void file.text().then((t) => setWsImportJson(t)).catch((err) => onNotify?.('error', String(err)))
                }}
              />
              <textarea
                className="textarea mono"
                style={{ minHeight: 86, fontSize: 11.5 }}
                value={wsImportJson}
                onChange={(e) => setWsImportJson(e.target.value)}
                placeholder='{"format":"anchorip-workspace-bundle","version":1,...}'
              />
            </div>
            <div className="field">
              <label>{bi('解密口令', 'Decryption Passphrase')}</label>
              <input
                type="password"
                className="input"
                value={wsImportPass}
                onChange={(e) => setWsImportPass(e.target.value)}
                placeholder="••••••••"
              />
            </div>
            <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-sm" onClick={() => setWsImportOpen(false)}>
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!wsImportJson.trim() || wsImportPass.trim().length < 6 || !effectiveWsImportLine}
                onClick={() => {
                  void onImportWorkspaceBundle(
                    wsImportJson,
                    wsImportPass,
                    effectiveWsImportLine,
                  )
                    .then(() => {
                      setWsImportJson('')
                      setWsImportPass('')
                      setWsImportOpen(false)
                    })
                    .catch(() => {})
                }}
              >
                <Upload size={12} />
                {bi('解密并恢复工作空间', 'Decrypt & Import')}
              </button>
            </div>
          </div>
        </div>
      )}
      {/* Local Real-Time Presets JSON Override Editor Modal */}
      {localEditorOpen && (
        <div className="modal-backdrop" onClick={() => setLocalEditorOpen(false)}>
          <div className="modal" style={{ width: 'min(620px, 94vw)' }} onClick={(e) => e.stopPropagation()}>
            <h3 style={{ margin: 0 }}>
              {bi('本地实时规则覆盖编辑器 (routing_presets.local.json)', 'Local Real-Time Preset Overrides')}
            </h3>
            <div className="muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
              {bi(
                '修改保存后立即叠加到内置与云端规则库之上（优先级最高），支持为现有套件（如 site-claude）追加域名/IPv4 CIDR，或新增自定义套件。',
                'Saved overrides layer immediately on top of built-in and remote presets. Add new domains/IPv4 CIDRs to existing IDs (e.g. site-claude) or add new bundles.',
              )}
              {localPresets?.path && (
                <div className="mono" style={{ marginTop: 4, fontSize: 11 }}>
                  {localPresets.path}
                </div>
              )}
            </div>
            <textarea
              className="textarea mono"
              style={{ minHeight: 240, fontSize: 11.5 }}
              value={localEditorText}
              onChange={(e) => setLocalEditorText(e.target.value)}
            />
            {localEditorError && (
              <div className="pill pill-error" style={{ alignSelf: 'flex-start' }}>
                {localEditorError}
              </div>
            )}
            <div className="row-actions" style={{ justifyContent: 'space-between' }}>
              {onOpenLocalPresetsFile ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void onOpenLocalPresetsFile()}
                >
                  <FolderOpen size={12} />
                  {bi('在系统编辑器中打开文件', 'Open File in OS Editor')}
                </button>
              ) : (
                <span />
              )}
              <div className="row-actions">
                <button type="button" className="btn btn-sm" onClick={() => setLocalEditorOpen(false)}>
                  {bi('取消', 'Cancel')}
                </button>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={busy !== null}
                  onClick={() => void handleSaveLocalEditor()}
                >
                  {bi('保存并立即热生效', 'Save & Hot-Apply')}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
      <RuleRecorderModal
        open={recorderOpen}
        config={config}
        initialConnections={state.connections}
        defaultLineId={effectivePacLine}
        masked={masked}
        bi={bi}
        onClose={() => setRecorderOpen(false)}
        onApplyPacRules={onBatchUpsertPacRules}
        onAddBypassDomains={
          onBatchAddBypassDomains ??
          (async (domains) => {
            for (const d of domains) {
              await onAddBypassDomain(d)
            }
          })
        }
        onSyncLineWhitelist={onSyncLineWhitelist}
        onCopyText={onCopyText}
      />
      <SnapshotModal
        workspace={snapshotTarget}
        isRunning={Boolean(snapshotTarget && workspaceRuntime?.[snapshotTarget.id]?.activePid)}
        bi={bi}
        onClose={() => setSnapshotTarget(null)}
        onNotify={onNotify}
        onRestored={onRefreshState}
      />
      <CookieBridgeModal
        workspace={cookieTarget}
        masked={masked}
        bi={bi}
        onClose={() => setCookieTarget(null)}
        onCopyText={onCopyText}
        onNotify={onNotify}
      />
      <AgentSnippetModal
        workspace={agentSnippetTarget}
        line={
          agentSnippetTarget
            ? config.lines.find((l) => l.id === agentSnippetTarget.lineId)
            : undefined
        }
        masked={masked}
        bi={bi}
        onClose={() => setAgentSnippetTarget(null)}
        onCopyText={onCopyText}
      />

      {/* Visual Custom Site-Group Modal */}
      {customGroupModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget) setCustomGroupModalOpen(false)
          }}
        >
          <div className="modal" style={{ maxWidth: 480, width: '92vw' }}>
            <div className="modal-header">
              <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8, fontSize: 15 }}>
                <Sparkles size={15} color="var(--gh-accent)" />
                {editingCustomGroupId
                  ? bi('编辑自定义网站组', 'Edit Custom Site Group')
                  : bi('新建自定义网站 / 域名组', 'New Custom Site Group')}
              </h3>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => setCustomGroupModalOpen(false)}
                aria-label="Close"
              >
                <X size={14} />
              </button>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {cgError && (
                <div className="gh-callout gh-callout-warn" style={{ fontSize: 12 }}>
                  {cgError}
                </div>
              )}
              <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1.4fr) minmax(0, 1fr)', gap: 10 }}>
                <div className="field" style={{ minWidth: 0 }}>
                  <label>{bi('分组名称', 'Group Name')}</label>
                  <input
                    className="input"
                    value={cgName}
                    onChange={(e) => setCgName(e.target.value)}
                    placeholder={bi('如：公司后台 / MySaaS', 'e.g. Internal SaaS')}
                  />
                </div>
                <div className="field" style={{ minWidth: 0 }}>
                  <label>{bi('所属分类', 'Category')}</label>
                  <select
                    className="select"
                    value={cgCategory}
                    onChange={(e) => setCgCategory(e.target.value as SitePresetCategory)}
                  >
                    {SITE_PRESET_CATEGORIES.map((c) => (
                      <option key={c.id} value={c.id}>
                        {bi(c.zh, c.en)}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="field" style={{ minWidth: 0 }}>
                <label>{bi('域名 / IP / CIDR（每行或逗号分隔）', 'Domains / IPs / CIDRs (newline or comma separated)')}</label>
                <textarea
                  className="input mono"
                  rows={4}
                  style={{ fontSize: 12, resize: 'vertical' }}
                  value={cgDomainsText}
                  onChange={(e) => setCgDomainsText(e.target.value)}
                  placeholder={'api.example.com\napp.example.com\n203.0.113.0/24'}
                />
              </div>
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={cgBindNow}
                  onChange={(e) => setCgBindNow(e.target.checked)}
                />
                <span>
                  {bi(
                    '保存后立即绑定到当前选中的固定 IP 专线',
                    'Immediately bind these domains to the selected fixed line',
                  )}
                </span>
              </label>
            </div>
            <div className="modal-footer" style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setCustomGroupModalOpen(false)}
              >
                {bi('取消', 'Cancel')}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={cgSaving}
                onClick={() => void handleSaveCustomGroup()}
              >
                {cgSaving ? bi('保存中…', 'Saving…') : bi('保存网站组', 'Save Group')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
