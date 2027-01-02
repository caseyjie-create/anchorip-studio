export type ProxyProtocol = 'http' | 'socks5'
export type ChainMode = 'direct' | 'upstreamChain' | 'jumpChain'
export type ProtectionMode = 'alertOnly' | 'regionLock' | 'exactIpLock'
export type DomainGuardMode = 'off' | 'blacklist' | 'strictWhitelist'
export type SmartFallbackMode = 'upstreamOrDirect' | 'failClosedBlock'
export type SshAuthMethod = 'password' | 'privateKey'
export type LineGateState = 'active' | 'pausedByLock' | 'pausedManual' | 'stopped' | 'verifying'
export type WorkspaceKind = 'browser' | 'terminal' | 'app'
export type BrowserKind =
  | 'chrome'
  | 'edge'
  | 'brave'
  | 'firefox'
  | 'camoufox'
  | 'cloakBrowser'
  | 'custom'

export interface McpControlSettings {
  allowBrowserOrchestration: boolean
  allowedWorkspaceIds: string[]
  defaultBudgetMb: number
  defaultTtlMins: number
  requirePreflightPass?: boolean
}

export interface SceneRoutine {
  id: string
  name: string
  icon: string
  workspaceIds: string[]
  staggerSecs: number
  preflightAllLines: boolean
  closeAction: 'pause_non_bg' | 'keep_lines' | string
}

export interface WorkspaceSnapshotMeta {
  id: string
  workspaceId: string
  label: string
  autoCreated: boolean
  fileCount: number
  payloadBytes: number
  createdAt: string
}

export interface CookieDomainHealth {
  domain: string
  totalCookies: number
  expiringSoon: number
  expired: number
  earliestExpiry?: string | null
  status: 'healthy' | 'expiring_soon' | 'expired' | 'session_only' | string
}

export interface CookieExportResult {
  format: string
  cookieCount: number
  content: string
  health: CookieDomainHealth[]
}

export interface CookieImportResult {
  importedCount: number
  skippedCount: number
  message: string
}

export type AgentLeaseState =
  | 'active'
  | 'waitingHuman'
  | 'resumed'
  | 'budgetExceeded'
  | 'expired'
  | 'released'

export interface AgentLeaseRecord {
  leaseId: string
  workspaceId: string
  workspaceName: string
  lineId: string
  lineName: string
  leaseProxyPort: number
  cdpPort: number
  cdpUrl: string
  pid?: number | null
  purpose: string
  budgetBytes: number
  usedBytes: number
  allowedDomains: string[]
  state: AgentLeaseState
  handoffReason?: string | null
  exitCountry?: string | null
  timezone?: string | null
  createdAt: string
  expiresAt: string
}

export interface SshJumpConfig {
  host: string
  port: number
  username: string
  authMethod: SshAuthMethod
  secret?: string | null
  keyPath?: string | null
  keyPassphrase?: string | null
  viaLocalProxy: boolean
  expectedHostFingerprint?: string | null
}

export interface SshJumpStatus {
  lineId: string
  host: string
  port: number
  connected: boolean
  bridgePort: number
  viaUpstream?: string | null
  lastError?: string | null
  connectedAt?: string | null
}

export interface SshJumpTestResult {
  ok: boolean
  host: string
  port: number
  latencyMs: number
  viaUpstream?: string | null
  message: string
}

export interface SmartRouterSettings {
  enabled: boolean
  listenPort: number
  fallbackMode: SmartFallbackMode
  allowWslDockerBridge: boolean
  lanShare: boolean
  lanUsername?: string | null
  lanPassword?: string | null
  bypassDomesticDirect?: boolean
  tunBypassDirect?: boolean
  directDomains?: string[]
}

export interface SmartRouterSnapshot {
  enabled: boolean
  listening: boolean
  listenPort: number
  fallbackMode: SmartFallbackMode
  allowWslDockerBridge: boolean
  lanShare: boolean
  activeConnections: number
  totalConnections: number
  routedToLineCount: number
  routedToFallbackCount: number
  routedToDirectCount?: number
  blockedCount: number
  wslSubnets: string[]
  lastError?: string | null
}

export interface WslBridgeSnippet {
  port: number
  enabled: boolean
  listening: boolean
  allowWslDockerBridge: boolean
  wslSubnets: string[]
  lanIp?: string | null
  loopbackHttp: string
  loopbackSocks5: string
  wslBash: string
  powershell: string
  dockerEnv: string
}

export interface HopTimingSegment {
  role: string
  label: string
  connectMs: number
  handshakeMs: number
  totalMs: number
}

export interface StreamStabilityReport {
  mode: 'sse' | 'keepalive_fallback' | string
  targetFrames: number
  receivedFrames: number
  durationMs: number
  maxGapMs: number
  droppedEarly: boolean
  stable: boolean
  verdict: string
  error?: string | null
}

export interface LineBenchmarkReport {
  lineId: string
  lineName: string
  targetHost: string
  segments: HopTimingSegment[]
  targetTtfbMs?: number | null
  totalWaterfallMs: number
  bottleneckRole?: string | null
  bottleneckAdvice: string
  samplesMs: number[]
  p50Ms?: number | null
  p95Ms?: number | null
  jitterMs?: number | null
  lossPct: number
  stream: StreamStabilityReport
  testedAt: string
}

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

export interface StickySessionConfig {
  enabled: boolean
  templateUsername: string
  ttlMins: number
  targetMinGrade: string
  maxRollAttempts: number
  currentSessionId?: string | null
  startedAt?: string | null
}

export interface DetectedStickyTemplate {
  templateUsername: string
  currentSessionId?: string | null
  matchedPattern: string
}

export interface StickyAttemptRecord {
  attempt: number
  sessionId: string
  ok: boolean
  exitIp?: string | null
  countryCode?: string | null
  asn?: string | null
  score: number
  grade: string
  collisionReason?: string | null
  radarWarning?: string | null
  accepted: boolean
  reason: string
}

export interface StickyRollResult {
  lineId: string
  matched: boolean
  cancelled: boolean
  appliedSessionId?: string | null
  appliedExitIp?: string | null
  appliedGrade?: string | null
  attempts: StickyAttemptRecord[]
  summary: string
}

export interface StickyCountdownInfo {
  lineId: string
  enabled: boolean
  ttlMins: number
  remainingSecs: number
  expiringSoon: boolean
  expired: boolean
  currentSessionId?: string | null
}

export interface AsnRadarReport {
  asn: string
  status: 'ok' | 'insufficient_samples' | 'unavailable' | string
  samples: number
  dualIspPct?: number | null
  aGradePct?: number | null
  claudePassPct?: number | null
  chatgptPassPct?: number | null
  amazonPassPct?: number | null
  tiktokPassPct?: number | null
  stripePassPct?: number | null
  ssePassPct?: number | null
  riskLevel: 'good' | 'caution' | 'avoid' | 'unknown' | string
  warning?: string | null
}

export interface ProviderRadarItem {
  providerBucket: string
  samples: number
  aGradePct: number
  dualIspPct: number
  claudePassPct?: number | null
  amazonPassPct?: number | null
}

export interface LineRoiAuditItem {
  lineId: string
  lineName: string
  providerName?: string | null
  standby: boolean
  enabled: boolean
  ageDays: number
  bytes30d: number
  uptime30dPct?: number | null
  monthlyCostUsd?: number | null
  costPerGbUsd?: number | null
  isZombie: boolean
  recommendation: string
  reason: string
}

export interface PortfolioRoiSummary {
  totalMonthlyCostUsd: number
  zombieCount: number
  zombieMonthlyWasteUsd: number
  items: LineRoiAuditItem[]
  computedAt: string
}

export interface RemotePanelSettings {
  enabled: boolean
  listenPort: number
  signingSecret?: string | null
}

export interface RemotePanelPairInfo {
  enabled: boolean
  listening: boolean
  listenPort: number
  lanIp?: string | null
  pairUrl?: string | null
  expiresAt?: string | null
}

export interface SmartRouteRule {
  pattern: string
  lineId: string
  isTempOverride?: boolean
  expiresAt?: string | null
}

export interface DeepDoctorReport {
  smartRouterListening: boolean
  smartRouterPort: number
  wslBridgeEnabled: boolean
  wslSubnets: string[]
  activeLineCount: number
  pausedLineCount: number
  bypassLeakProcessCount: number
  envIssues: Array<{ severity: string; title: string; detail: string }>
  checkedAt: string
}

export interface FixedLineConfig {
  id: string
  name: string
  regionTag: string
  localPort: number
  enabled: boolean
  chainMode: ChainMode
  jump?: ProxyEndpoint | null
  sshJump?: SshJumpConfig | null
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
  stickySession?: StickySessionConfig | null
  autoFailoverStandby?: boolean
  failoverConsecutiveThreshold?: number
  createdAt?: string | null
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
  disableQuic?: boolean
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
  presetId?: string | null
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

export interface HealthTimelineSlot {
  ts: string
  status: 'ok' | 'drifted' | 'down' | string
  latencyMs?: number | null
}

export interface LineHealthSummary {
  lineId: string
  h24: WindowMetrics
  d7: WindowMetrics
  d30: WindowMetrics
  consecutiveFailures: number
  lastSampleAt?: string | null
  recentSlots?: HealthTimelineSlot[]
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
  smartRouter?: SmartRouterSettings
  aiClientPaths?: Record<string, string>
  customAiClients?: CustomAiClientConfig[]
  mcpControl?: McpControlSettings
  scenes?: SceneRoutine[]
  remotePanel?: RemotePanelSettings
  panicHotkey?: string | null
  extensionEverConnected?: boolean
  pairedExtensionBrowsers?: string[]
  roiBaselineAt?: string | null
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
  directOnline?: boolean
  directCountryCode?: string | null
  directLatencyMs?: number | null
  probeSource?: string | null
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
  region?: string | null
  unlockTier?: 'full' | 'originals_only' | 'challenged' | 'blocked' | string | null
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
  upBps?: number
  downBps?: number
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
  smartRouterEnabled?: boolean
  extensionPaired?: boolean
  customAiClientCount?: number
  directDomainCount?: number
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
  providerQuality?: Record<
    string,
    { avgScore: number; avgLatencyMs: number; sampleLines: number }
  >
  partnerClicks: Record<string, number>
}

export interface TrafficLedgerEntry {
  key: string
  label: string
  bytesUp: number
  bytesDown: number
  totalBytes: number
  connections: number
}

export interface TrafficPeriodView {
  periodKey: string
  bytesUp: number
  bytesDown: number
  totalBytes: number
  totalConnections: number
  blockedCount: number
  topDomains: TrafficLedgerEntry[]
  topProcesses: TrafficLedgerEntry[]
  byLine: TrafficLedgerEntry[]
}

export interface TrafficLedgerSnapshot {
  daily: TrafficPeriodView
  monthly: TrafficPeriodView
  prevMonthlyByLine?: Record<string, number>
  updatedAt: string
}

export type AiClientCategory = 'ide' | 'desktopApp' | 'financeApp' | 'cliAgent'
export type AiLaunchStrategy =
  | 'electronChromium'
  | 'nativeEnvOnly'
  | 'tauriWebview'
  | 'jvmIde'
  | 'terminalCli'

export type IdeProxyConfigKind =
  | { kind: 'none' }
  | { kind: 'vscodeSettingsJson'; folder: string }
  | { kind: 'zedSettingsJson' }
  | { kind: 'customJsonKey'; settingsPath: string; jsonKey: string }

export interface CustomAiClientConfig {
  id: string
  name: string
  category: AiClientCategory
  executablePath: string
  processNames: string[]
  launchStrategy: AiLaunchStrategy
  workingDir?: string | null
  extraArgs: string[]
  associatedDomains: string[]
  singleInstanceCheck: boolean
  ideProxyKind: IdeProxyConfigKind
  enabled: boolean
}

export interface InspectedExecutableInfo {
  inputPath: string
  resolvedExecutable: string
  displayName: string
  processNames: string[]
  detectedStrategy: AiLaunchStrategy
  exists: boolean
}

export interface RunningProcessCandidate {
  pid: number
  processName: string
}

export interface RunningAppRadarItem {
  appId: string
  displayName: string
  category: 'ai_client' | 'ide' | 'cli_agent' | 'finance' | 'browser' | 'desktop_app' | string
  rootPid: number
  processCount: number
  viaAnchorCount: number
  bypassCount: number
  domesticDirectCount?: number
  isCustom?: boolean
  canLaunchFixedIp?: boolean
  anchorPorts: number[]
  status: 'routed' | 'partial_routed' | 'bypassing' | 'running_idle' | string
}

export interface InstalledAiApp {
  appId: string
  name: string
  executable: string
  displayPath: string
  supportsIdeSettings: boolean
  ideProxyConfigured: boolean
  ideProxyValue?: string | null
  category?: AiClientCategory
  launchStrategy?: AiLaunchStrategy
  detected?: boolean
  isCustom?: boolean
  isPathOverridden?: boolean
  processNames?: string[]
  associatedDomains?: string[]
  extraArgs?: string[]
  workingDir?: string | null
  sandboxHint?: string | null
  ideProxyKind?: IdeProxyConfigKind
  singleInstanceCheck?: boolean
}

export interface ExtensionStatusSummary {
  everConnected: boolean
  online: boolean
  connectedBrowsers: string[]
}

export interface PendingExtensionPairingPrompt {
  requestId: string
  browser: string
  confirmCode: string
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
  trafficLedger?: TrafficLedgerSnapshot | null
  bypassAudits?: ProcessBypassAudit[]
  smartRouterStatus?: SmartRouterSnapshot | null
  sshJumpStatuses?: SshJumpStatus[]
  agentLeases?: AgentLeaseRecord[]
  roiSummary?: PortfolioRoiSummary | null
  stickyCountdowns?: StickyCountdownInfo[]
  remotePanelListening?: boolean
  tempRoutes?: SmartRouteRule[]
  runningAppRadar?: RunningAppRadarItem[]
  installedAiApps?: InstalledAiApp[]
  extensionStatus?: ExtensionStatusSummary | null
  pendingPairings?: PendingExtensionPairingPrompt[]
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

export interface HopDiagnosticStage {
  id: 'local_port' | 'upstream_hop' | 'jump_vps' | 'exit_purity' | string
  title: string
  titleEn: string
  status: 'ok' | 'warning' | 'failed' | 'skipped' | string
  latencyMs?: number | null
  detail: string
  detailEn: string
}

export interface LineDiagnosisReport {
  lineId: string
  rootCause: string
  summary: string
  suggestedChainMode?: ChainMode | null
  steps: DiagnosisStep[]
  stages?: HopDiagnosticStage[]
}

export interface DualStackCheckResult {
  lineId: string
  ipv4Ok: boolean
  ipv4Exit?: string | null
  ipv4LatencyMs?: number | null
  ipv4MatchesLock?: boolean | null
  ipv6Reachable: boolean
  ipv6Exit?: string | null
  ipv6LatencyMs?: number | null
  verdictLevel: 'ok' | 'warn' | 'error' | string
  summary: string
  summaryEn: string
  checkedAt: string
}

export type VpsAuthMethod = 'password' | 'privateKey'

export interface VpsDeployRequest {
  host: string
  sshPort: number
  username: string
  authMethod: VpsAuthMethod
  secret: string
  keyPassphrase?: string | null
  socksPort: number
  viaLocalProxy: boolean
  expectedHostFingerprint?: string | null
}

export interface VpsDeployLogEvent {
  stage: number
  totalStages: number
  status: string
  line: string
  finished: boolean
  error?: string | null
}

export interface VpsDeployResult {
  host: string
  port: number
  username: string
  password: string
  protocol: ProxyProtocol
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
