import {
  CalendarClock,
  ChevronDown,
  ChevronUp,
  Compass,
  ExternalLink,
  Megaphone,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { openExternal, queryProviderRadar, recordPartnerClick } from '../api'
import type {
  CatalogBanner,
  DashboardState,
  ProviderCatalog,
  ProviderCategory,
  ProviderItem,
  ProviderRadarItem,
  ScenarioAdvisorItem,
} from '../types'

const DEFAULT_VISIBLE_PER_CATEGORY = 2

const FALLBACK_SCENARIOS: ScenarioAdvisorItem[] = [
  {
    id: 'ai-dev',
    label: 'Claude / ChatGPT / Cursor 防封号',
    labelEn: 'Claude / ChatGPT / Cursor Anti-Ban',
    regions: '首选美西（俄勒冈 / 洛杉矶）或新加坡原生双 ISP 静态住宅',
    regionsEn: 'US West (Oregon / Los Angeles) or Singapore native Dual-ISP static residential',
    protocolTip: '购买「SOCKS5 + 带账号密码」套餐 → 直接选「常规两跳」，免买跳板 VPS',
    protocolTipEn: 'Pick SOCKS5 with username/password -> use 2-Hop mode without buying a Jump VPS',
    pitfall: '避开万人共用的廉价机房广播 IP，买完先在「固定 IP 池 → 新购 IP 验货」确认 A/A+ 级且 Claude 直通',
    pitfallEn: 'Avoid shared datacenter IPs; run Pre-Test IP purity & Claude reachability check first',
    recommendedIds: ['ipdeep', 'cliproxy'],
  },
  {
    id: 'tiktok-shop',
    label: 'TikTok 美区 / 东南亚小店与直播',
    labelEn: 'TikTok Shop US / SEA & Live',
    regions: '按站点 1:1 匹配（美区选洛杉矶/达拉斯本土运营商，东南亚选新加坡/马来/泰国原生 ISP）',
    regionsEn: 'Match target market 1:1 (US local ISP for US Shop; SG/MY/TH native ISP for SEA)',
    protocolTip: '一店一独立静态 IP + 开启「精确 IP 防漂移锁定」，手机养号在详情页开「手机局域网扫码共享」',
    protocolTipEn: '1 dedicated static IP per store + Exact IP Lock; use Mobile QR LAN Share for phones',
    pitfall: '多店铺严禁混用同一个 /24 C 段 IP（固定 IP 池会自动标黄预警同 C 段碰撞）',
    pitfallEn: 'Keep multiple stores on distinct /24 subnets (Pool auto-warns on /24 overlap)',
    recommendedIds: ['ipdeep', 'ipfoxy'],
  },
  {
    id: 'ecommerce-pay',
    label: 'Amazon 卖家 / Stripe / PayPal 收款',
    labelEn: 'Amazon Seller / Stripe / PayPal',
    regions: '与注册主体/账单州严格一致（如美区选对应州或邻近静态住宅，英区选伦敦原生 ISP）',
    regionsEn: 'Align strictly with account billing country/state (e.g. US state or London native ISP)',
    protocolTip: '搭配本软件「独立隔离浏览器」锁定 WebRTC 与出口时区语言，全年固定同一 IP 不跳变',
    protocolTipEn: 'Launch via Isolated Workspace Browser with WebRTC lock & timezone alignment',
    pitfall: '切勿频繁换登录 IP；在账本填好到期日，提前 7 天自动提醒续费保号',
    pitfallEn: 'Never rotate login IPs arbitrarily; set expiry date in Ledger for 7-day alerts',
    recommendedIds: ['ipdeep', 'marsproxies'],
  },
  {
    id: 'matrix-antidetect',
    label: '10+ 账号矩阵（搭配指纹浏览器）',
    labelEn: '10+ Multi-Account Antidetect Matrix',
    regions: '按分组批量采购不同网段静态 ISP，批量导入自动分配 :18101 ~ :18150 连续本地端口',
    regionsEn: 'Batch-import static ISPs across distinct subnets into sequential :18101+ local ports',
    protocolTip: '用「固定 IP 池 → 指纹浏览器 / 端口池」一键推送到 AdsPower / 比特浏览器，底层防漂移由 AnchorIP 兜底',
    protocolTipEn: 'Push local port pool to AdsPower / BitBrowser in 1 click with Fail-Closed drift lock underneath',
    pitfall: '指纹浏览器只隔离硬件指纹，不防代理偷偷换 IP；把 AnchorIP 放在底层才能物理阻断漂移串号',
    pitfallEn: 'Antidetect browsers do not block silent proxy IP rotation — AnchorIP enforces physical Kill-Switch',
    recommendedIds: ['ipdeep', 'cliproxy', 'adspower'],
  },
]

function isSafeHttpsUrl(url?: string | null): boolean {
  if (!url) return false
  const clean = url.trim()
  return clean.startsWith('https://') && clean.length > 8 && !/\s/.test(clean)
}

function isManagedShortlink(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl.trim())
    return u.hostname === 'api.anchor-ip.cc' && u.pathname.startsWith('/go/')
  } catch {
    return false
  }
}

function withPromoAttribution(rawUrl: string, pos: string): string {
  try {
    const u = new URL(rawUrl.trim())
    if (u.hostname === 'api.anchor-ip.cc' && u.pathname.startsWith('/go/')) {
      if (!u.searchParams.has('src')) u.searchParams.set('src', 'studio_app')
      if (!u.searchParams.has('pos')) u.searchParams.set('pos', pos)
      return u.toString()
    }
  } catch {
    // Keep original URL
  }
  return rawUrl.trim()
}

function computeLocalDaysLeft(expiresAt?: string | null): number | null {
  if (!expiresAt) return null
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(expiresAt.trim())
  if (!m) return null
  const targetMidnight = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])).getTime()
  const now = new Date()
  const todayMidnight = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime()
  return Math.round((targetMidnight - todayMidnight) / 86_400_000)
}

function resolveHighlight(
  cat: ProviderCategory,
  item: ProviderItem,
  index: number,
): 'green' | 'blue' | 'amber' | 'none' {
  const raw = item.highlight?.trim().toLowerCase()
  if (raw === 'green' || raw === 'blue' || raw === 'amber' || raw === 'none') {
    return raw
  }
  // Backward-compatible fallback when older remote JSON omits `highlight`
  if (cat.id === 'residential' && index < 2) return 'green'
  if ((cat.id === 'vps' || cat.id === 'fingerprint') && index < 2) return 'blue'
  return 'none'
}

export function ProvidersView({
  state,
  catalog,
  bi,
  masked = false,
  onRefreshCatalog,
  onGoLines,
}: {
  state: DashboardState
  catalog: ProviderCatalog | null
  bi: (zh: string, en: string) => string
  masked?: boolean
  onRefreshCatalog: () => void
  onGoLines: (lineId?: string) => void
}) {
  const isEn = state.config.language === 'en'
  const [tab, setTab] = useState<string>('all')
  const [expandedCats, setExpandedCats] = useState<Record<string, boolean>>({})
  const [advisorOpen, setAdvisorOpen] = useState<boolean>(false)
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>('ai-dev')
  const [providerRadar, setProviderRadar] = useState<Record<string, ProviderRadarItem>>({})

  useEffect(() => {
    void queryProviderRadar()
      .then((items) => {
        const map: Record<string, ProviderRadarItem> = {}
        for (const it of items) map[it.providerBucket.toLowerCase()] = it
        setProviderRadar(map)
      })
      .catch(() => {})
  }, [])

  // Strictly obey remote catalog ordering (explicit `order` field, then exact JSON array order).
  // Zero hardcoded category or provider order overrides so remote hot-updates work freely!
  const allCategories = useMemo(() => {
    const rawCats = (catalog?.categories ?? []).filter((c) => !c.hidden && c.providers.length > 0)
    return rawCats
      .map((c, cIdx) => ({
        cIdx,
        cat: {
          ...c,
          providers: c.providers
            .filter((p) => !p.hidden && isSafeHttpsUrl(p.url))
            .map((p, pIdx) => ({ pIdx, p }))
            .sort(
              (a, b) =>
                (a.p.order ?? Number.MAX_SAFE_INTEGER) - (b.p.order ?? Number.MAX_SAFE_INTEGER) ||
                a.pIdx - b.pIdx,
            )
            .map((x) => x.p),
        },
      }))
      .filter((x) => x.cat.providers.length > 0)
      .sort(
        (a, b) =>
          (a.cat.order ?? Number.MAX_SAFE_INTEGER) - (b.cat.order ?? Number.MAX_SAFE_INTEGER) ||
          a.cIdx - b.cIdx,
      )
      .map((x) => x.cat)
  }, [catalog])

  // If a remote hot-update hides/removes the currently active category tab, gracefully fall back to `all`
  useEffect(() => {
    if (tab !== 'all' && tab !== 'assets' && !allCategories.some((c) => c.id === tab)) {
      setTab('all')
    }
  }, [tab, allCategories])

  const visibleCategories = useMemo(() => {
    if (tab === 'all') return allCategories
    if (tab === 'assets') return []
    return allCategories.filter((c) => c.id === tab)
  }, [allCategories, tab])

  const activeBanners = useMemo(() => {
    const list = (catalog?.banners ?? [])
      .filter((b) => !b.hidden)
      .filter((b) => {
        const scope = b.categoryId?.trim() || 'all'
        if (tab === 'assets') return scope === 'assets'
        if (tab === 'all') return scope === 'all'
        return scope === 'all' || scope === tab
      })
      .map((b, idx) => ({ idx, b }))
      .sort(
        (a, b) =>
          (a.b.order ?? Number.MAX_SAFE_INTEGER) - (b.b.order ?? Number.MAX_SAFE_INTEGER) ||
          a.idx - b.idx,
      )
      .map((x) => x.b)
    return {
      top: list.filter((b) => (b.placement ?? 'top') !== 'bottom'),
      bottom: list.filter((b) => b.placement === 'bottom'),
    }
  }, [catalog, tab])

  const assetLedger = useMemo(() => {
    return state.config.lines.map((l) => ({
      line: l,
      daysLeft: computeLocalDaysLeft(l.expiresAt),
    }))
  }, [state.config.lines])

  const totalMonthlyUsd = useMemo(
    () => state.config.lines.reduce((sum, l) => sum + (l.monthlyCostUsd ?? 0), 0),
    [state.config.lines],
  )

  const scenarios = useMemo(
    () =>
      catalog?.scenarios && catalog.scenarios.length > 0
        ? catalog.scenarios
        : FALLBACK_SCENARIOS,
    [catalog?.scenarios],
  )

  const activeScenario = useMemo(
    () => scenarios.find((s) => s.id === selectedScenarioId) ?? null,
    [scenarios, selectedScenarioId],
  )

  const providerLookup = useMemo(() => {
    const map = new Map<string, ProviderItem>()
    for (const c of allCategories) {
      for (const p of c.providers) {
        map.set(p.id.toLowerCase(), p)
      }
    }
    return map
  }, [allCategories])

  // Local observed quality per provider (from user's own verified lines), used gracefully when
  // remote `communityMetrics` has not been published yet in resources.json.
  const localProviderMetrics = useMemo(() => {
    const agg = new Map<
      string,
      { uptimeSum: number; uptimeCnt: number; latSum: number; latCnt: number; scoreSum: number; scoreCnt: number }
    >()
    for (const line of state.config.lines) {
      const key = (line.providerName ?? '').trim().toLowerCase()
      if (!key) continue
      const probe = state.probes[line.id]
      const health = state.healthSummaries?.[line.id]
      const cur = agg.get(key) ?? {
        uptimeSum: 0,
        uptimeCnt: 0,
        latSum: 0,
        latCnt: 0,
        scoreSum: 0,
        scoreCnt: 0,
      }
      if (health?.d7?.uptimePct != null) {
        cur.uptimeSum += health.d7.uptimePct
        cur.uptimeCnt += 1
      } else if (health?.h24?.uptimePct != null) {
        cur.uptimeSum += health.h24.uptimePct
        cur.uptimeCnt += 1
      }
      if (probe?.ok) {
        if (probe.latencyMs != null) {
          cur.latSum += probe.latencyMs
          cur.latCnt += 1
        }
        cur.scoreSum += probe.score
        cur.scoreCnt += 1
      }
      agg.set(key, cur)
    }
    return agg
  }, [state.config.lines, state.probes, state.healthSummaries])

  const toggleCategoryExpand = (catId: string) => {
    setExpandedCats((prev) => ({ ...prev, [catId]: !prev[catId] }))
  }

  const pickText = (zh?: string | null, en?: string | null) =>
    isEn && en && en.trim() ? en : zh ?? ''

  const pickList = (zh?: string[], en?: string[]) =>
    isEn && en && en.length > 0 ? en : zh ?? []

  const renderBanner = (b: CatalogBanner) => {
    const tone =
      b.tone === 'green' || b.tone === 'blue' || b.tone === 'amber' ? b.tone : 'neutral'
    const badge = pickText(b.badge, b.badgeEn)
    const title = pickText(b.title, b.titleEn)
    const desc = pickText(b.description, b.descriptionEn)
    const cta = pickText(b.ctaText, b.ctaTextEn) || bi('查看详情', 'Learn More')

    return (
      <section key={b.id} className={`promo-banner tone-${tone}`}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 3, minWidth: 0, flex: 1 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
            <Megaphone
              size={14}
              color={
                tone === 'green'
                  ? 'var(--gh-success-fg)'
                  : tone === 'blue'
                    ? 'var(--gh-accent)'
                    : tone === 'amber'
                      ? 'var(--gh-warn-fg)'
                      : 'var(--gh-fg-muted)'
              }
            />
            {badge && (
              <span
                className={`pill ${
                  tone === 'green'
                    ? 'pill-ok'
                    : tone === 'blue'
                      ? 'pill-info'
                      : tone === 'amber'
                        ? 'pill-warn'
                        : ''
                }`}
              >
                {badge}
              </span>
            )}
            <strong style={{ fontSize: 13.5, color: 'var(--gh-fg)' }}>{title}</strong>
          </div>
          {desc && (
            <div className="muted" style={{ fontSize: 12 }}>
              {desc}
            </div>
          )}
        </div>
        {isSafeHttpsUrl(b.url) && (
          <button
            type="button"
            className={tone === 'green' ? 'btn btn-primary btn-sm' : 'btn btn-sm'}
            onClick={() => {
              if (!isManagedShortlink(b.url!)) {
                void recordPartnerClick(`banner:${b.id}`)
              }
              void openExternal(withPromoAttribution(b.url!, 'banner'))
            }}
          >
            {cta}
            <ExternalLink size={11} />
          </button>
        )}
      </section>
    )
  }

  const roiByLineId = useMemo(() => {
    const map = new Map<string, NonNullable<DashboardState['roiSummary']>['items'][number]>()
    for (const item of state.roiSummary?.items ?? []) {
      map.set(item.lineId, item)
    }
    return map
  }, [state.roiSummary])

  const expiringSoonCount = useMemo(
    () => assetLedger.filter((x) => x.daysLeft != null && x.daysLeft <= 7).length,
    [assetLedger],
  )

  const renderLedgerBox = () => {
    const roi = state.roiSummary
    const displayMonthlyUsd = roi ? roi.totalMonthlyCostUsd : totalMonthlyUsd
    return (
      <section className="gh-box">
        <div className="gh-box-header">
          <h3 className="gh-box-title">
            <CalendarClock size={14} color="var(--gh-accent)" />
            {bi('到期与 ROI 资产账本', 'Asset Expiry & ROI Ledger')}
            <span className="gh-counter">{assetLedger.length}</span>
          </h3>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <span className="pill mono">
              {bi('月总支出', 'Monthly')}: ${displayMonthlyUsd.toFixed(2)}
            </span>
            {expiringSoonCount > 0 && (
              <span className="pill pill-warn">
                {bi(`${expiringSoonCount} 条 7 天内临期`, `${expiringSoonCount} expiring ≤7d`)}
              </span>
            )}
            {roi && roi.items.length > 0 && (
              roi.zombieCount > 0 ? (
                <span className="pill pill-error">
                  <Sparkles size={11} />
                  {bi(
                    `${roi.zombieCount} 条僵尸闲置（可省 $${roi.zombieMonthlyWasteUsd.toFixed(2)}/月）`,
                    `${roi.zombieCount} zombie ($${roi.zombieMonthlyWasteUsd.toFixed(2)}/mo)`,
                  )}
                </span>
              ) : (
                <span className="pill pill-ok">
                  <Sparkles size={11} />
                  {bi('零僵尸浪费', 'Zero Zombie Waste')}
                </span>
              )
            )}
          </div>
        </div>

        {assetLedger.length === 0 ? (
          <div className="gh-box-body">
            <div className="empty-state">
              {bi(
                '添加专线时填写服务商、到期日和月度成本，即可在此集中跟踪续费提醒、真实流量单价与僵尸闲置告警。',
                'Fill in provider, expiry date, and monthly cost on your lines to track renewals, $/GB unit cost, and idle zombie alerts here.',
              )}
            </div>
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="table">
              <thead>
                <tr>
                  <th>{bi('专线 / 服务商', 'Line / Provider')}</th>
                  <th>{bi('到期倒计时', 'Expiry')}</th>
                  <th>{bi('本月流量 / 30d 可用率', '30d Traffic / Uptime')}</th>
                  <th>{bi('月成本 / $/GB', 'Cost / $/GB')}</th>
                  <th>{bi('ROI 诊断建议', 'ROI Diagnosis')}</th>
                  <th style={{ width: 120 }}>{bi('管理', 'Action')}</th>
                </tr>
              </thead>
              <tbody>
                {assetLedger.map(({ line, daysLeft }) => {
                  const item = roiByLineId.get(line.id)
                  const trafficLabel = item
                    ? item.bytes30d >= 1024 * 1024 * 1024
                      ? `${(item.bytes30d / (1024 * 1024 * 1024)).toFixed(2)} GB`
                      : `${(item.bytes30d / (1024 * 1024)).toFixed(1)} MB`
                    : '—'
                  return (
                    <tr key={line.id}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <strong>{line.name}</strong>
                          {line.standby || !line.localPort ? (
                            <span className="pill pill-info" style={{ fontSize: 10.5, padding: '0 6px' }}>
                              {bi('热备', 'Standby')}
                            </span>
                          ) : (
                            <span className="mono muted" style={{ fontSize: 11.5 }}>
                              :{masked ? '••••' : line.localPort}
                            </span>
                          )}
                        </div>
                        {line.providerName && (
                          <div className="muted" style={{ fontSize: 11, marginTop: 1 }}>
                            {line.providerName}
                          </div>
                        )}
                      </td>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          {daysLeft == null ? (
                            <span className="muted">—</span>
                          ) : daysLeft < 0 ? (
                            <span className="pill pill-error">{bi('已过期', 'Expired')}</span>
                          ) : daysLeft === 0 ? (
                            <span className="pill pill-error">{bi('今日到期', 'Due Today')}</span>
                          ) : daysLeft <= 7 ? (
                            <span className="pill pill-warn">{bi(`剩 ${daysLeft} 天`, `${daysLeft}d left`)}</span>
                          ) : (
                            <span className="pill pill-ok">{bi(`剩 ${daysLeft} 天`, `${daysLeft}d left`)}</span>
                          )}
                        </div>
                        {line.expiresAt && (
                          <div className="mono muted" style={{ fontSize: 11, marginTop: 1 }}>
                            {line.expiresAt}
                          </div>
                        )}
                      </td>
                      <td className="mono">
                        <div>{trafficLabel}</div>
                        <div className="muted" style={{ fontSize: 11 }}>
                          {item?.uptime30dPct != null
                            ? `${bi('可用率', 'Uptime')} ${item.uptime30dPct.toFixed(1)}%`
                            : '—'}
                        </div>
                      </td>
                      <td className="mono">
                        <div>
                          {line.monthlyCostUsd != null ? `$${line.monthlyCostUsd.toFixed(2)}` : '—'}
                        </div>
                        <div className="muted" style={{ fontSize: 11 }}>
                          {item?.costPerGbUsd != null ? `$${item.costPerGbUsd.toFixed(2)}/GB` : '—'}
                        </div>
                      </td>
                      <td>
                        {item ? (
                          <span
                            className={`pill ${
                              item.isZombie
                                ? 'pill-error'
                                : item.recommendation === 'low_uptime'
                                  ? 'pill-warn'
                                  : item.recommendation === 'high_value'
                                    ? 'pill-ok'
                                    : ''
                            }`}
                          >
                            {(() => {
                              switch (item.recommendation) {
                                case 'standby':
                                  return bi(item.reason, 'Standby pool hot-spare (excluded from idle waste)')
                                case 'new_line':
                                  return bi(
                                    item.reason,
                                    `Active ${item.ageDays}d — observing (<14d exempt from zombie flagging)`,
                                  )
                                case 'zombie_release':
                                  return bi(
                                    item.reason,
                                    `Active ${item.ageDays}d with 0 B traffic — consider retiring to save ${item.monthlyCostUsd != null ? `$${item.monthlyCostUsd.toFixed(2)}/mo` : 'monthly cost'}`,
                                  )
                                case 'low_uptime':
                                  return bi(
                                    item.reason,
                                    `30d uptime ${(item.uptime30dPct ?? 0).toFixed(1)}% (<95%) — check with provider or swap IP`,
                                  )
                                case 'high_value':
                                  return bi(item.reason, 'High-activity & stable core line — keep renewing')
                                default:
                                  return bi(item.reason, 'Healthy utilization')
                              }
                            })()}
                          </span>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onGoLines(line.id)}
                        >
                          {bi('管理 / 换 IP →', 'Manage →')}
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
    )
  }

  return (
    <div className="stack">
      {/* Dynamic GitHub UnderlineNav (100% driven by remote catalog categories!) */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          flexWrap: 'wrap',
          borderBottom: '1px solid var(--gh-border)',
        }}
      >
        <div className="gh-underline-nav" role="tablist" style={{ borderBottom: 'none' }}>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'all'}
            className={`gh-underline-tab ${tab === 'all' ? 'active' : ''}`}
            onClick={() => setTab('all')}
          >
            <span>{bi('全部目录', 'All')}</span>
          </button>

          {allCategories.map((cat) => (
            <button
              key={cat.id}
              type="button"
              role="tab"
              aria-selected={tab === cat.id}
              className={`gh-underline-tab ${tab === cat.id ? 'active' : ''}`}
              onClick={() => setTab(cat.id)}
            >
              <span>{pickText(cat.tabLabel || cat.title, cat.tabLabelEn || cat.titleEn)}</span>
              <span className="gh-counter">{cat.providers.length}</span>
            </button>
          ))}

          <button
            type="button"
            role="tab"
            aria-selected={tab === 'assets'}
            className={`gh-underline-tab ${tab === 'assets' ? 'active' : ''}`}
            onClick={() => setTab('assets')}
          >
            <span>{bi('已购到期账本', 'Expiry Ledger')}</span>
            <span className="gh-counter">{assetLedger.length}</span>
          </button>
        </div>

        <button
          type="button"
          className="btn btn-sm"
          style={{ marginBottom: 6 }}
          onClick={onRefreshCatalog}
          title={bi('立即向云端拉取最新服务商与推广编排', 'Force sync latest remote catalog now')}
        >
          <RefreshCw size={12} />
          {bi('刷新目录', 'Refresh')}
        </button>
      </div>

      {/* Subtle Disclosure & Live Hot-Reload Version Strip */}
      <div
        className="muted"
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          flexWrap: 'wrap',
          fontSize: 12,
          padding: '7px 12px',
          borderRadius: 6,
          background: 'var(--gh-subtle)',
          border: '1px solid var(--gh-border-muted)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0 }}>
          <ShieldCheck size={14} color="var(--gh-success-fg)" style={{ flexShrink: 0 }} />
          <span>
            {pickText(catalog?.disclosure, catalog?.disclosureEn) ||
              bi(
                '仅收录合规静态住宅 IP、指纹浏览器与独立跳板资源；推广标识与实际五项检测结果严格分离。',
                'Compliant static residential IP, antidetect browser, and VPS directory. Partner tags stay strictly separate from live probe metrics.',
              )}
          </span>
        </div>
        {catalog?.version && (
          <span className="mono" style={{ fontSize: 11, whiteSpace: 'nowrap', opacity: 0.8 }}>
            {bi(`云端热更 · v${catalog.version}`, `Live Sync · v${catalog.version}`)}
          </span>
        )}
      </div>

      {/* Top Dynamic Remote Promotion Banners */}
      {activeBanners.top.map(renderBanner)}

      {/* 10-Second IP Buyer Scenario Advisor — Collapsed to 1-Line Bar by Default */}
      {tab !== 'assets' && scenarios.length > 0 && (
        <section className="gh-box">
          <div
            className="gh-box-header"
            style={{ cursor: 'pointer', borderBottom: advisorOpen ? undefined : 'none' }}
            onClick={() => setAdvisorOpen((v) => !v)}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <Compass size={14} color="var(--gh-accent)" />
              <h3 className="gh-box-title">
                {bi('选 IP 参谋 · 不知道买哪种固定 IP？', 'IP Buyer Advisor · Not sure which IP to buy?')}
              </h3>
              {!advisorOpen && (
                <span className="muted" style={{ fontSize: 11.5 }}>
                  {bi('AI 编程 / TikTok 小店 / Amazon 收款 / 多账号矩阵 10 秒匹配', 'Match AI dev, TikTok Shop, Amazon & multi-account matrix in 10s')}
                </span>
              )}
            </div>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={(e) => {
                e.stopPropagation()
                setAdvisorOpen((v) => !v)
              }}
            >
              {advisorOpen ? bi('收起参谋', 'Collapse') : bi('展开选型参谋', 'Expand Advisor')}
              {advisorOpen ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
            </button>
          </div>
          {advisorOpen && (
            <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {scenarios.map((sc) => {
                  const active = activeScenario?.id === sc.id
                  return (
                    <button
                      key={sc.id}
                      type="button"
                      className={`btn btn-sm ${active ? 'btn-accent' : ''}`}
                      onClick={() => setSelectedScenarioId(sc.id)}
                    >
                      {pickText(sc.label, sc.labelEn)}
                    </button>
                  )
                })}
              </div>

              {activeScenario && (
                <div
                  style={{
                    background: 'var(--gh-subtle)',
                    border: '1px solid var(--gh-border-muted)',
                    borderRadius: 9,
                    padding: '11px 13px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 7,
                    fontSize: 12,
                  }}
                >
                  <div>
                    <strong>{bi('• 推荐地区与类型：', '• Recommended Region & Type: ')}</strong>
                    <span>{pickText(activeScenario.regions, activeScenario.regionsEn)}</span>
                  </div>
                  <div>
                    <strong>{bi('• 协议与连接建议：', '• Protocol & Mode Tip: ')}</strong>
                    <span>{pickText(activeScenario.protocolTip, activeScenario.protocolTipEn)}</span>
                  </div>
                  <div>
                    <strong>{bi('• 新手避坑提醒：', '• Pitfall to Avoid: ')}</strong>
                    <span className="muted">{pickText(activeScenario.pitfall, activeScenario.pitfallEn)}</span>
                  </div>
                  {(activeScenario.recommendedIds?.length ?? 0) > 0 && (
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 8,
                        flexWrap: 'wrap',
                        paddingTop: 5,
                        borderTop: '1px solid var(--gh-border-muted)',
                      }}
                    >
                      <span className="muted" style={{ fontSize: 11.5, fontWeight: 600 }}>
                        {bi('适配该场景的服务商直达：', 'Best matches for this scenario:')}
                      </span>
                      {(activeScenario.recommendedIds ?? []).map((id) => {
                        const item = providerLookup.get(id.toLowerCase())
                        if (!item) return null
                        return (
                          <button
                            key={item.id}
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() => {
                              if (!isManagedShortlink(item.url)) {
                                void recordPartnerClick(`advisor:${activeScenario.id}:${item.id}`)
                              }
                              void openExternal(withPromoAttribution(item.url, 'advisor'))
                            }}
                          >
                            {pickText(item.name, item.nameEn)} ({pickText(item.price, item.priceEn)})
                            <ExternalLink size={11} />
                          </button>
                        )
                      })}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {tab === 'assets' ? (
        <div className="stack" style={{ gap: 12 }}>
          {renderLedgerBox()}
        </div>
      ) : (
        <>
          {visibleCategories.map((cat) => {
            const limit =
              cat.visibleCount === 0
                ? cat.providers.length
                : (cat.visibleCount ?? DEFAULT_VISIBLE_PER_CATEGORY)
            const isExpanded = Boolean(expandedCats[cat.id])
            const hasFoldable = cat.providers.length > limit
            const shownProviders =
              hasFoldable && !isExpanded ? cat.providers.slice(0, limit) : cat.providers
            const hiddenCount = Math.max(0, cat.providers.length - limit)
            const catTitle = pickText(cat.title, cat.titleEn)
            const catSubtitle = pickText(cat.subtitle, cat.subtitleEn)
            const catBadge = pickText(cat.badge, cat.badgeEn)

            return (
              <section key={cat.id} className="gh-box">
                <div className="gh-box-header">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <h3 className="gh-box-title">{catTitle}</h3>
                    {catBadge && <span className="gh-label gh-label-ok">{catBadge}</span>}
                    {catSubtitle && (
                      <span className="muted" style={{ fontSize: 11.5 }}>
                        {catSubtitle}
                      </span>
                    )}
                  </div>
                  <span className="gh-counter">{cat.providers.length}</span>
                </div>

                <div>
                  {shownProviders.map((p, idx) => {
                    const highlight = resolveHighlight(cat, p, idx)
                    const rowClass =
                      highlight === 'green'
                        ? 'provider-row pick-green'
                        : highlight === 'blue'
                          ? 'provider-row pick-blue'
                          : highlight === 'amber'
                            ? 'provider-row pick-amber'
                            : 'provider-row'

                    const explicitBadge = pickText(p.badge, p.badgeEn)
                    const pickBadge =
                      explicitBadge ||
                      (highlight !== 'none'
                        ? idx === 0 && highlight === 'green'
                          ? bi('重点推荐', 'Top Pick')
                          : bi('推荐', 'Pick')
                        : '')
                    const promoBadge = pickText(p.promoBadge, p.promoBadgeEn)
                    const showPromoBadge =
                      Boolean(promoBadge) && promoBadge !== pickBadge
                    const posTag = pickText(p.positionTag, p.positionTagEn)
                    const name = pickText(p.name, p.nameEn)
                    const price = pickText(p.price, p.priceEn)
                    const summary = pickText(p.summary, p.summaryEn)
                    const highlights = pickList(p.highlights, p.highlightsEn)
                    const tags = pickList(p.tags, p.tagsEn)
                    const payments = pickList(p.payments, p.paymentsEn)
                    const cta = pickText(p.ctaText, p.ctaTextEn) || bi('查看服务', 'Visit')
                    const liveRadar = providerRadar[p.id.toLowerCase()]

                    return (
                      <article key={p.id} className={rowClass}>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 5, minWidth: 0 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
                            <strong style={{ fontSize: 14.5, color: 'var(--gh-fg)' }}>{name}</strong>
                            {liveRadar && (
                              <span
                                className="pill pill-ok mono"
                                title={bi(
                                  `近30天全网匿名实测 ${liveRadar.samples} 样本`,
                                  `30d global anonymous radar (${liveRadar.samples} samples)`,
                                )}
                              >
                                {bi(
                                  `口碑 A级 ${liveRadar.aGradePct}%${liveRadar.claudePassPct != null ? ` · Claude ${liveRadar.claudePassPct}%` : ''}`,
                                  `Radar ${liveRadar.aGradePct}% A${liveRadar.claudePassPct != null ? ` · Claude ${liveRadar.claudePassPct}%` : ''}`,
                                )}
                              </span>
                            )}
                            {pickBadge && (
                              <span
                                className="pick-badge"
                                style={
                                  highlight === 'blue'
                                    ? { background: 'var(--gh-accent)' }
                                    : highlight === 'amber'
                                      ? { background: 'var(--gh-warn-fg)' }
                                      : undefined
                                }
                              >
                                <Sparkles size={10} style={{ verticalAlign: -1, marginRight: 3 }} />
                                {pickBadge}
                              </span>
                            )}
                            {showPromoBadge && <span className="pill pill-warn">{promoBadge}</span>}
                            {(posTag || tags.length > 0) && (
                              <span className="muted" style={{ fontSize: 11.5 }}>
                                {[posTag, ...tags.slice(0, 2)].filter(Boolean).join(' · ')}
                              </span>
                            )}
                          </div>
                          {summary && (
                            <div className="muted" style={{ fontSize: 12 }}>
                              {summary}
                            </div>
                          )}
                          {(highlights.length > 0 || payments.length > 0) && (
                            <div className="muted" style={{ fontSize: 11.5 }}>
                              {[...highlights, payments.length > 0 ? `${bi('支持', 'Pay')}: ${payments.join(' / ')}` : '']
                                .filter(Boolean)
                                .join(' · ')}
                            </div>
                          )}
                          {(() => {
                            const cm = p.communityMetrics
                            const hasCommunity = Boolean(
                              cm &&
                                (cm.uptimePct != null ||
                                  cm.avgLatencyMs != null ||
                                  cm.aiPassPct != null),
                            )
                            const local =
                              localProviderMetrics.get(p.id.toLowerCase()) ??
                              localProviderMetrics.get(p.name.trim().toLowerCase())
                            const hasLocal = Boolean(
                              !hasCommunity &&
                                local &&
                                (local.uptimeCnt > 0 || local.latCnt > 0 || local.scoreCnt > 0),
                            )
                            if (!hasCommunity && !hasLocal) return null

                            const uptimeVal = hasCommunity
                              ? cm?.uptimePct
                              : local && local.uptimeCnt > 0
                                ? local.uptimeSum / local.uptimeCnt
                                : null
                            const latVal = hasCommunity
                              ? cm?.avgLatencyMs
                              : local && local.latCnt > 0
                                ? Math.round(local.latSum / local.latCnt)
                                : null
                            const scoreVal =
                              !hasCommunity && local && local.scoreCnt > 0
                                ? Math.round(local.scoreSum / local.scoreCnt)
                                : null

                            return (
                              <div
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: 8,
                                  flexWrap: 'wrap',
                                  marginTop: 2,
                                  padding: '3px 8px',
                                  borderRadius: 5,
                                  background: 'var(--gh-subtle)',
                                  border: '1px solid var(--gh-border-muted)',
                                  fontSize: 11,
                                  width: 'fit-content',
                                }}
                                title={
                                  hasCommunity
                                    ? bi(
                                        '基于全网脱敏匿名检测样本自动汇总的客观运行指标（与推广标识严格分离）',
                                        'Aggregated from anonymous real-world probe telemetry (strictly separated from partner tags)',
                                      )
                                    : bi(
                                        '基于你本机专线实测累计的客观运行指标；云端全网质量榜上线后将自动展示全网汇总数据',
                                        'Aggregated from your locally verified lines; upgrades automatically when community quality metrics publish',
                                      )
                                }
                              >
                                <span style={{ fontWeight: 600, color: 'var(--gh-success-fg)' }}>
                                  {hasCommunity
                                    ? bi(
                                        `近 ${cm?.sampleDays ?? 7} 天全网实测`,
                                        `${cm?.sampleDays ?? 7}d Live Index`,
                                      )
                                    : bi('本机实测口碑', 'Local Observed')}
                                </span>
                                {uptimeVal != null && (
                                  <span className="mono">
                                    {bi('在线率', 'Uptime')} {uptimeVal.toFixed(1)}%
                                  </span>
                                )}
                                {latVal != null && (
                                  <span className="mono">
                                    {bi('均延', 'Avg')} {latVal}ms
                                  </span>
                                )}
                                {hasCommunity && cm?.aiPassPct != null && (
                                  <span className="mono">
                                    {bi('AI 直通', 'AI Pass')} {cm.aiPassPct.toFixed(1)}%
                                  </span>
                                )}
                                {scoreVal != null && (
                                  <span className="mono">
                                    {bi('纯净均分', 'Purity')} {scoreVal}
                                  </span>
                                )}
                              </div>
                            )
                          })()}
                        </div>

                        <div
                          style={{
                            display: 'flex',
                            flexDirection: 'column',
                            alignItems: 'flex-end',
                            gap: 8,
                          }}
                        >
                          <strong style={{ fontSize: 13, textAlign: 'right', color: 'var(--gh-fg)' }}>
                            {price}
                          </strong>
                          <button
                            type="button"
                            className={highlight === 'green' ? 'btn btn-primary btn-sm' : 'btn btn-sm'}
                            style={{ width: '100%' }}
                            onClick={() => {
                              if (!isManagedShortlink(p.url)) {
                                void recordPartnerClick(p.id)
                              }
                              void openExternal(withPromoAttribution(p.url, 'providers'))
                            }}
                          >
                            {cta}
                            <ExternalLink size={11} />
                          </button>
                        </div>
                      </article>
                    )
                  })}
                </div>

                {hasFoldable && (
                  <button
                    type="button"
                    className="provider-fold-btn"
                    aria-expanded={isExpanded}
                    onClick={() => toggleCategoryExpand(cat.id)}
                  >
                    {isExpanded ? (
                      <>
                        <ChevronUp size={13} />
                        <span>{bi(`收起其余 ${hiddenCount} 家`, `Collapse ${hiddenCount} more`)}</span>
                      </>
                    ) : (
                      <>
                        <ChevronDown size={13} />
                        <span>
                          {bi(
                            `展开其余 ${hiddenCount} 家推荐（共 ${cat.providers.length} 家）`,
                            `Show ${hiddenCount} more (${cat.providers.length} total)`,
                          )}
                        </span>
                      </>
                    )}
                  </button>
                )}
              </section>
            )
          })}

          {/* Bottom Dynamic Remote Promotion Banners */}
          {activeBanners.bottom.map(renderBanner)}

          {tab === 'all' && renderLedgerBox()}
        </>
      )}
    </div>
  )
}
