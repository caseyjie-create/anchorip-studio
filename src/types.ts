export type ProxyProtocol = 'http' | 'socks5'
export type ChainMode = 'direct' | 'upstreamChain' | 'jumpChain'
export type ProtectionMode = 'alertOnly' | 'regionLock' | 'exactIpLock'
export type DomainGuardMode = 'off' | 'blacklist' | 'strictWhitelist'
export type LineGateState = 'active' | 'pausedByLock' | 'pausedManual' | 'stopped' | 'verifying'
export type WorkspaceKind = 'browser' | 'terminal' | 'app'
export type BrowserKind = 'chrome' | 'edge' | 'brave' | 'firefox' | 'camoufox' | 'custom'

export interface LineDomainGuard {
  mode: DomainGuardMode
  rules: string[]
  blockHeavyUpdates: boolean
}

export interface CycleTrafficSummary {
  cycleKey: string
  cycleStartDate: string
  accumulatedBytes: number
  limitBytes?: number | null
  daysElapsed: number
  estimatedDaysRemaining?: number | null
}

export interface SyncDirSettings {
  enabled: boolean
  folderPath: string
  passphrase?: string | null
  autoPush: boolean
  autoPullOnStartup: boolean
  lastSyncedHash?: string | null
  lastSyncedAt?: string | null
}

export interface ProxyEndpoint {
  protocol: ProxyProtocol
  host: string
  port: number
  username?: string | null
  password?: string | null
}

export interface FixedLineConfig {
  id: string
  name: string
  regionTag: string
  localPort: number
  enabled: boolean
  chainMode: ChainMode
  jump?: ProxyEndpoint | null
  exit: ProxyEndpoint
  lanShare: boolean
  lanUsername?: string | null
  lanPassword?: string | null
  manualPaused?: boolean
  quotaPaused?: boolean
  protectionMode: ProtectionMode
  lockedIp?: string | null
  lockedCountryCode?: string | null
  providerName?: string | null
  expiresAt?: string | null
  monthlyCostUsd?: number | null
  dailyTrafficLimitMb?: number | null
  pauseOnTrafficLimit?: boolean
  billingCycleLimitGb?: number | null
  billingCycleResetDay?: number | null
  pauseOnCycleLimit?: boolean
  tags?: string[]
  standby?: boolean
  domainGuard?: LineDomainGuard
  note: string
}

export interface UpstreamSettings {
  autoDetect: boolean
  primary?: ProxyEndpoint | null
  backup?: ProxyEndpoint | null
  alertOnRegionChange: boolean
  expectedCountryCode?: string | null
}

export interface WorkspaceConfig {
  id: string
  name: string
  kind: WorkspaceKind
  lineId: string
  presetId?: string | null
  category?: string | null
  browser?: BrowserKind | null
  startupUrls: string[]
  projectDir?: string | null
  appCommand?: string | null
  preflightCheck: boolean
  blockWebrtcLeak: boolean
  alignTimezoneLang: boolean
  cdpEnabled?: boolean
  cdpPort?: number | null
  customBrowserPath?: string | null
  createdAt: string
}

export interface RuntimePaths {
  mcpServerPath?: string | null
  cliBinPath?: string | null
  secretStorageMode: string
}

export interface WorkspaceRuntimeInfo {
  workspaceId: string
  profileExists: boolean
  profileSizeBytes: number
  profileDir?: string | null
  effectiveTimezone?: string | null
  effectiveLang?: string | null
  activePid?: number | null
  gatewayHits?: number
  bypassLeaks?: number
  receiptState?: 'verified_traffic' | 'waiting_traffic' | 'bypass_alert' | 'not_running' | string
}

export interface BypassSocketLeak {
  protocol: string
  remoteAddr: string
  remotePort: number
  kind: 'direct_public' | 'other_local_proxy' | string
}

export interface ProcessBypassAudit {
  targetId?: string | null
  label: string
  source: 'workspace' | 'app_route' | string
  pid: number
  matchedPids?: number[]
  processName: string
  lineId: string
  lineName: string
  expectedPort: number
  viaGatewayCount: number
  directBypassCount: number
  leaks: BypassSocketLeak[]
  status: 'verified_zero_bypass' | 'bypass_detected' | 'idle_no_sockets' | string
  auditedAt: string
}

export interface PacRule {
  id: string
  domain: string
  lineId: string
  enabled: boolean
  note: string
}

export type AlertChannelKind =
  | 'feishu'
  | 'dingtalk'
  | 'wecom'
  | 'telegram'
  | 'discord'
  | 'slack'
  | 'bark'
  | 'genericWebhook'

export interface AlertSettings {
  enabled: boolean
  channel: AlertChannelKind
  webhookUrl: string
  telegramChatId?: string
  useUpstreamFallback?: boolean
  onLockPause: boolean
  onUpstreamDown: boolean
  onUpstreamDrift: boolean
  onExpirySoon: boolean
  quietHoursEnabled?: boolean
  quietStartHour?: number
  quietEndHour?: number
  quietAllowLockPause?: boolean
  dailyDigestEnabled?: boolean
  dailyDigestHour?: number
}

export interface AppRouteBinding {
  id: string
  appName: string
  executableName: string
  lineId: string
  includeChildren: boolean
  enabled: boolean
}

export interface WindowMetrics {
  sampleCount: number
  okCount: number
  uptimePct?: number | null
  avgLatencyMs?: number | null
  incidentCount: number
  driftCount: number
  longestOutageSecs: number
  observedSecs: number
}

export interface LineHealthSummary {
  lineId: string
  h24: WindowMetrics
  d7: WindowMetrics
  d30: WindowMetrics
  consecutiveFailures: number
  lastSampleAt?: string | null
}

export interface AppRouterStatus {
  addonInstalled: boolean
  addonDir: string
  configPath: string
  activeRules: number
}

export interface StudioConfig {
  version: number
  language: string
  theme: string
  guardEnabled: boolean
  guardIntervalSecs: number
  sentinelIntervalSecs?: number
  minimizeToTray: boolean
  launchAtLogin: boolean
  startMinimized: boolean
  reprobeOnWake: boolean
  telemetryEnabled?: boolean
  bypassHeavyDomains?: boolean
  bypassDomains?: string[]
  domainGuardEnabled?: boolean
  ruleSuggestionsEnabled?: boolean
  syncDir?: SyncDirSettings
  proxycheckApiKey?: string | null
  ipqsApiKey?: string | null
  upstream: UpstreamSettings
  alerts: AlertSettings
  lines: FixedLineConfig[]
  workspaces: WorkspaceConfig[]
  pacRules: PacRule[]
  appRoutes: AppRouteBinding[]
  localApiPort: number
  apiToken: string
}

export interface DetectedOsProxy {
  enabled: boolean
  endpoint?: ProxyEndpoint | null
  raw?: string | null
  source: string
}

export interface UpstreamHealth {
  detectedOsProxy: DetectedOsProxy
  effectivePrimary?: ProxyEndpoint | null
  effectiveBackup?: ProxyEndpoint | null
  activeSlot?: string | null
  reachable: boolean
  exitIp?: string | null
  country?: string | null
  countryCode?: string | null
  city?: string | null
  latencyMs?: number | null
  regionDrifted: boolean
  previousCountryCode?: string | null
  checkedAt: string
  error?: string | null
}

export interface ProbeReport {
  lineId: string
  ok: boolean
  exitIp?: string | null
  secondaryIp?: string | null
  dualSourceMatch: boolean
  witnessCount?: number
  witnessIps?: string[]
  rotationDetected?: boolean
  sentinelCheckedAt?: string | null
  latencyMs?: number | null
  country?: string | null
  countryCode?: string | null
  city?: string | null
  timezone?: string | null
  asn?: string | null
  asnType?: string | null
  org?: string | null
  companyType?: string | null
  isDualIsp?: boolean | null
  isDatacenter?: boolean | null
  isProxy?: boolean | null
  isVpn?: boolean | null
  isTor?: boolean | null
  isAbuser?: boolean | null
  degradedRiskSignals: boolean
  score: number
  grade: string
  verdict: string
  intelProvider?: string | null
  fraudScore?: number | null
  secondaryIntelSource?: string | null
  lockTriggered: boolean
  lockMessage?: string | null
  probedAt: string
  error?: string | null
}

export interface SiteCheckResult {
  id: string
  name: string
  url: string
  category: string
  status: 'reachable' | 'challenge' | 'blocked' | 'unreachable' | string
  httpStatus?: number | null
  latencyMs?: number | null
  detail: string
  checkedAt: string
}

export interface GuardEvent {
  id: string
  ts: string
  lineId?: string | null
  lineName: string
  kind: string
  severity: 'ok' | 'warn' | 'error' | string
  message: string
  detail?: string | null
}

export interface LineRuntimeSnapshot {
  lineId: string
  lineName: string
  localPort: number
  listening: boolean
  gateState: LineGateState
  pauseReason?: string | null
  activeConnections: number
  totalConnections: number
  blockedConnections: number
  bytesUp: number
  bytesDown: number
  activeUpstream?: string | null
  lastError?: string | null
}

export interface ConnectionRecord {
  id: string
  lineId: string
  lineName: string
  targetHost: string
  targetPort: number
  inboundProtocol: string
  clientPid?: number | null
  clientProcess?: string | null
  bytesUp: number
  bytesDown: number
  startedAt: string
  closedAt?: string | null
  active: boolean
  viaUpstream?: string | null
  error?: string | null
}

export interface InstalledBrowser {
  kind: BrowserKind
  name: string
  executable: string
}

export interface StarPromptConfig {
  enabled: boolean
  repoUrl: string
  minActiveSecs: number
  intervalDays: number
  title?: string | null
  titleEn?: string | null
}

export interface StarPromptStatus {
  shouldShow: boolean
  enabled: boolean
  repoUrl: string
  activeUsageSecs: number
  minActiveSecs: number
  intervalDays: number
  snoozedUntil?: string | null
  title?: string | null
  titleEn?: string | null
}

export interface HopMixCounts {
  direct: number
  twoHop: number
  threeHop: number
}

export interface FeatureUsageSummary {
  lineCount: number
  enabledLineCount: number
  workspaceCount: number
  pacRuleCount: number
  appRouteCount: number
  hopMix: HopMixCounts
  exactLockCount: number
  regionLockCount: number
  lanShareCount: number
  guardEnabled: boolean
  launchAtLogin: boolean
  webhookAlertsEnabled: boolean
}

export interface L2TelemetryPayload {
  schemaVersion: number
  deviceHash: string
  installCohortDate: string
  appVersion: string
  buildChannel: 'official' | 'community' | string
  os: string
  arch: string
  uiLang: string
  uiTheme: string
  activeUsageHours: number
  totalDriftBlocks: number
  features: FeatureUsageSummary
  exitCountries: Record<string, number>
  providerMix: Record<string, number>
  partnerClicks: Record<string, number>
}

export interface DashboardState {
  appVersion?: string
  config: StudioConfig
  snapshots: LineRuntimeSnapshot[]
  upstreamHealth?: UpstreamHealth | null
  probes: Record<string, ProbeReport>
  siteProbes: Record<string, SiteCheckResult[]>
  healthSummaries: Record<string, LineHealthSummary>
  workspaceRuntime: Record<string, WorkspaceRuntimeInfo>
  appRouterStatus?: AppRouterStatus | null
  lanIp?: string | null
  runtimePaths: RuntimePaths
  events: GuardEvent[]
  connections: ConnectionRecord[]
  browsers: InstalledBrowser[]
  starPrompt?: StarPromptStatus | null
  dailyTrafficBytes?: Record<string, number>
  cycleTrafficByLine?: Record<string, CycleTrafficSummary>
  bypassAudits?: ProcessBypassAudit[]
}

export interface AssociationRiskCheck {
  hasRisk: boolean
  riskLevel: 'none' | 'medium' | 'high' | string
  conflictWorkspaceName?: string | null
  conflictMinutesAgo?: number | null
  conflictExitIp?: string | null
  message: string
  suggestedLineId?: string | null
  suggestedLineName?: string | null
}

export interface CommunityQualityMetrics {
  uptimePct?: number | null
  avgLatencyMs?: number | null
  aiPassPct?: number | null
  sampleDays?: number | null
}

export interface CatalogBanner {
  id: string
  placement?: 'top' | 'bottom' | string
  categoryId?: string | null
  tone?: 'green' | 'blue' | 'amber' | 'neutral' | string
  badge?: string | null
  badgeEn?: string | null
  title: string
  titleEn?: string | null
  description?: string
  descriptionEn?: string | null
  ctaText?: string | null
  ctaTextEn?: string | null
  url?: string | null
  order?: number | null
  hidden?: boolean
}

export interface ProviderItem {
  id: string
  name: string
  nameEn?: string | null
  order?: number | null
  hidden?: boolean
  highlight?: 'green' | 'blue' | 'amber' | 'none' | string | null
  badge?: string | null
  badgeEn?: string | null
  positionTag: string
  positionTagEn?: string | null
  promoBadge?: string | null
  promoBadgeEn?: string | null
  price: string
  priceEn?: string | null
  summary: string
  summaryEn?: string | null
  highlights: string[]
  highlightsEn?: string[]
  tags: string[]
  tagsEn?: string[]
  payments: string[]
  paymentsEn?: string[]
  ctaText: string
  ctaTextEn?: string | null
  url: string
  communityMetrics?: CommunityQualityMetrics | null
}

export interface ProviderCategory {
  id: string
  title: string
  titleEn?: string | null
  tabLabel?: string | null
  tabLabelEn?: string | null
  subtitle: string
  subtitleEn?: string | null
  badge?: string | null
  badgeEn?: string | null
  order?: number | null
  visibleCount?: number | null
  hidden?: boolean
  providers: ProviderItem[]
}

export interface LatestReleaseInfo {
  version: string
  url: string
  downloadUrl?: string | null
  macosDownloadUrl?: string | null
  macosIntelDownloadUrl?: string | null
  sha256?: string | null
  macosSha256?: string | null
  macosIntelSha256?: string | null
  mandatory?: boolean
  notes?: string | null
  notesEn?: string | null
  publishedAt?: string | null
}

export interface ScenarioAdvisorItem {
  id: string
  label: string
  labelEn?: string | null
  regions: string
  regionsEn?: string | null
  protocolTip: string
  protocolTipEn?: string | null
  pitfall: string
  pitfallEn?: string | null
  recommendedIds?: string[]
}

export interface AntidetectStatus {
  adspowerOnline: boolean
  adspowerPort: number
  bitbrowserOnline: boolean
  bitbrowserPort: number
  hubstudioOnline?: boolean
  hubstudioPort?: number
  moreloginOnline?: boolean
  moreloginPort?: number
}

export interface AntidetectAuditedProfile {
  vendor: string
  profileId: string
  profileName: string
  proxyType: string
  proxyHost: string
  proxyPort: number
  boundAnchorLineId?: string | null
  boundAnchorLineName?: string | null
  effectiveExitIp?: string | null
  riskFlags: string[]
  rawProxyLabel: string
}

export interface AntidetectAuditReport {
  vendor: string
  totalProfiles: number
  protectedCount: number
  unprotectedCount: number
  collisionCount: number
  profiles: AntidetectAuditedProfile[]
  warnings: string[]
}

export interface AntidetectProfileBinding {
  profileId: string
  profileName: string
  lineId: string
  prevProxyType?: string | null
  prevProxyHost?: string | null
  prevProxyPort?: number | null
  prevRawProxyLabel?: string | null
}

export interface AntidetectUpdateResult {
  vendor: string
  updatedCount: number
  failedCount: number
  backupPath?: string | null
  details: string[]
}

export interface BatchVerifyCandidateResult {
  index: number
  rawProxy: string
  label: string
  redactedEndpoint: string
  report: ProbeReport
  subnet24?: string | null
  duplicateInBatch: boolean
  collidesWithPoolIp: boolean
  collidesWithPoolSubnet: boolean
  recommendedImport: boolean
}

export interface BatchVerifySummary {
  total: number
  passedCount: number
  recommendedCount: number
  failedCount: number
  collisionCount: number
  results: BatchVerifyCandidateResult[]
}

export interface PreverifiedBatchImportItem {
  rawProxy: string
  report: ProbeReport
}

export interface SyncActionResult {
  status: 'pushed' | 'pulled' | 'up_to_date' | 'conflict' | 'empty' | string
  contentHash?: string | null
  updatedAt?: string | null
  lineCount: number
  pacRuleCount: number
  message: string
  conflictBackupPath?: string | null
}

export interface McpInstallResult {
  target: string
  configPath: string
  backupPath?: string | null
  message: string
}

export interface AntidetectPushResult {
  vendor: string
  createdCount: number
  failedCount: number
  details: string[]
}

export interface DiagnosisStep {
  title: string
  ok: boolean
  detail: string
}

export interface LineDiagnosisReport {
  lineId: string
  rootCause: string
  summary: string
  suggestedChainMode?: ChainMode | null
  steps: DiagnosisStep[]
}

export interface RouteVerifyResult {
  targetHost: string
  pacMatched: boolean
  matchedRuleDomain?: string | null
  bypassed?: boolean
  matchedBypassDomain?: string | null
  lineId?: string | null
  lineName?: string | null
  localPort?: number | null
  gateState: string
  expectedExitIp?: string | null
  observedExitIp?: string | null
  matchesExpectedExit: boolean
  witnessConsistent?: boolean
  probeAgeSecs?: number | null
  recentGatewayHits60s?: number
  recentProcesses?: string[]
  bypassLeakCount?: number
  bypassSummary?: string
  targetReachable: boolean
  targetHttpStatus?: number | null
  latencyMs?: number | null
  verdict: string
}

export interface LanFirewallStatus {
  platform: string
  ruleDetected: boolean
  allowCommand: string
}

export interface SiteRoutingPresetPatch {
  id: string
  category?: string | null
  nameZh?: string | null
  nameEn?: string | null
  descZh?: string | null
  descEn?: string | null
  iconId?: string | null
  badgeBg?: string | null
  badgeFg?: string | null
  shortCode?: string | null
  domains?: string[]
  hidden?: boolean
}

export interface DesktopAppPresetPatch {
  id: string
  category?: string | null
  nameZh?: string | null
  nameEn?: string | null
  executableName?: string | null
  descZh?: string | null
  descEn?: string | null
  includeChildren?: boolean | null
  badgeBg?: string | null
  badgeFg?: string | null
  shortCode?: string | null
  hidden?: boolean
}

export interface RemoteRoutingPresets {
  version?: string | null
  updatedAt?: string | null
  sitePresets?: SiteRoutingPresetPatch[]
  appPresets?: DesktopAppPresetPatch[]
  heavyBypassDomains?: string[]
}

export interface LocalRoutingPresetsResponse {
  path: string
  exists: boolean
  presets?: RemoteRoutingPresets | null
}

export interface ProviderCatalog {
  version: string
  updatedAt?: string | null
  ttlSecs?: number | null
  disclosure: string
  disclosureEn?: string | null
  starPrompt?: StarPromptConfig | null
  latestRelease?: LatestReleaseInfo | null
  scenarios?: ScenarioAdvisorItem[]
  routingPresets?: RemoteRoutingPresets | null
  banners?: CatalogBanner[]
  categories: ProviderCategory[]
}
