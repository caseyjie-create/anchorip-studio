import { Anchor, Globe, Laptop, Radio, ShieldAlert } from 'lucide-react'
import { memo, useId } from 'react'
import { WORLD_LAND_PATH } from '../assets/world-land'
import type { GeoPlace } from '../data/geo-places'

export interface MapArcItem {
  id: string
  label: string
  shortLabel: string
  port: number
  from?: GeoPlace
  to?: GeoPlace
  status: 'ok' | 'warn' | 'bad' | 'idle'
  selected: boolean
}

const VIEW_W = 880
const VIEW_H = 310
const SCALE = 2.02
const ORIGIN_X = 280.3
const ORIGIN_Y = 176

function projectPoint(place: GeoPlace): { x: number; y: number } {
  // Wrap Americas longitudes (+360) so Asia-Pacific -> US trans-Pacific routes flow cleanly left-to-right
  const lon = place.lon < -30 ? place.lon + 360 : place.lon
  const x = ORIGIN_X + (lon - 75) * SCALE
  const y = ORIGIN_Y - place.lat * SCALE
  return {
    x: Math.max(28, Math.min(VIEW_W - 28, x)),
    y: Math.max(24, Math.min(VIEW_H - 24, y)),
  }
}

function buildArcPath(a: { x: number; y: number }, b: { x: number; y: number }): string {
  const dist = Math.hypot(b.x - a.x, b.y - a.y)
  const lift = Math.min(104, Math.max(28, dist * 0.27))
  const cx = (a.x + b.x) / 2
  const cy = Math.min(a.y, b.y) - lift
  return `M ${a.x.toFixed(1)} ${a.y.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${b.x.toFixed(1)} ${b.y.toFixed(1)}`
}

function statusStrokeColor(status: MapArcItem['status']): string {
  switch (status) {
    case 'ok':
      return 'var(--map-arc-end)'
    case 'warn':
      return 'var(--gh-warn-fg)'
    case 'bad':
      return 'var(--gh-danger-fg)'
    default:
      return 'var(--map-arc-start)'
  }
}

export const GlobalRouteMap = memo(function GlobalRouteMap({
  routes,
  onSelect,
  masked = false,
  isEn = false,
  emptyHint,
}: {
  routes: readonly MapArcItem[]
  onSelect?: (id: string) => void
  masked?: boolean
  isEn?: boolean
  emptyHint?: string
}) {
  const rawId = useId()
  const mapId = rawId.replaceAll(':', '')

  // Render non-selected routes underneath so the active route always sits cleanly on top
  const ordered = [...routes].sort((a, b) => Number(a.selected) - Number(b.selected))
  const activeRoute = routes.find((r) => r.selected)
  const activeStartPt = activeRoute?.from ? projectPoint(activeRoute.from) : undefined

  return (
    <svg
      viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
      preserveAspectRatio="xMidYMid slice"
      className="radar-svg"
      role="img"
      aria-label={isEn ? 'Global Fixed IP Route Map' : '全球固定 IP 航线图'}
    >
      <defs>
        <pattern id={`${mapId}-dots`} width="5.4" height="5.4" patternUnits="userSpaceOnUse">
          <circle cx="2.7" cy="2.7" r="1.35" fill="var(--map-dot)" />
        </pattern>
        <path id={`${mapId}-land`} d={WORLD_LAND_PATH} fillRule="evenodd" />
        <clipPath id={`${mapId}-clip`}>
          {[-360, 0, 360].map((shift) => (
            <use
              key={shift}
              href={`#${mapId}-land`}
              transform={`translate(${ORIGIN_X + (shift - 75) * SCALE} ${ORIGIN_Y}) scale(${SCALE})`}
            />
          ))}
        </clipPath>
        <linearGradient id={`${mapId}-active-arc`} x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="var(--map-arc-start)" />
          <stop offset="100%" stopColor="var(--map-arc-end)" />
        </linearGradient>
        <filter id={`${mapId}-glow`} x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="2.6" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {/* Maritime Radar Lat/Lon Grid */}
      <g fill="none" stroke="var(--map-grid)" strokeWidth="0.75" strokeDasharray="3 5">
        <line x1="0" y1="62" x2={VIEW_W} y2="62" />
        <line x1="0" y1="124" x2={VIEW_W} y2="124" />
        <line x1="0" y1="186" x2={VIEW_W} y2="186" />
        <line x1="0" y1="248" x2={VIEW_W} y2="248" />
        <line x1="176" y1="0" x2="176" y2={VIEW_H} />
        <line x1="352" y1="0" x2="352" y2={VIEW_H} />
        <line x1="528" y1="0" x2="528" y2={VIEW_H} />
        <line x1="704" y1="0" x2="704" y2={VIEW_H} />
      </g>

      {/* Dotted World Continents */}
      <rect width={VIEW_W} height={VIEW_H} fill={`url(#${mapId}-dots)`} clipPath={`url(#${mapId}-clip)`} />

      {/* Plotted Flight Arcs */}
      {ordered.map((item) => {
        const start = item.from ? projectPoint(item.from) : undefined
        const end = item.to ? projectPoint(item.to) : undefined
        const dist = start && end ? Math.hypot(end.x - start.x, end.y - start.y) : 999
        const samePlace = dist < 16
        const tightPair = dist >= 16 && dist < 130
        const arcPath = start && end && !samePlace ? buildArcPath(start, end) : undefined
        const endColor = statusStrokeColor(item.status)
        const active = item.selected
        const fromBase = item.from ? (isEn ? item.from.nameEn : item.from.nameZh) : ''
        const fromLabel = item.from
          ? item.from.countryCode === 'CN'
            ? fromBase
            : `${fromBase}${isEn ? ' Hop' : '中转'}`
          : ''
        const toCity = item.to ? (isEn ? item.to.nameEn : item.to.nameZh) : item.shortLabel
        const portSuffix = masked ? '' : ` :${item.port}`
        const fromOffset = tightPair ? 'translate(-22 -18)' : 'translate(0 20)'
        const toOffset = tightPair ? 'translate(22 22)' : `translate(0 ${active ? 22 : 19})`

        return (
          <g
            key={item.id}
            style={{ cursor: onSelect ? 'pointer' : 'default' }}
            onClick={() => onSelect?.(item.id)}
          >
            {arcPath && (
              <>
                <path
                  d={arcPath}
                  fill="none"
                  stroke={
                    active
                      ? item.status === 'bad'
                        ? 'var(--gh-danger-fg)'
                        : `url(#${mapId}-active-arc)`
                      : 'var(--map-arc-idle)'
                  }
                  strokeWidth={active ? 2.8 : 1.4}
                  strokeLinecap="round"
                  strokeDasharray={active && item.status !== 'bad' ? undefined : '4 5'}
                  opacity={active ? 0.96 : 0.44}
                  filter={active ? `url(#${mapId}-glow)` : undefined}
                />
                {active && item.status !== 'bad' && (
                  <circle r="4" fill={endColor} filter={`url(#${mapId}-glow)`}>
                    <animateMotion dur="2.8s" repeatCount="indefinite" path={arcPath} />
                  </circle>
                )}
              </>
            )}

            {/* Transit / Origin Beacon */}
            {start && item.from && !samePlace && (
              <g transform={`translate(${start.x.toFixed(1)} ${start.y.toFixed(1)})`}>
                <circle
                  r={active ? 9 : 5.5}
                  fill="var(--map-arc-start)"
                  opacity={active ? 0.18 : 0.11}
                />
                <circle
                  r={active ? 4.5 : 3.2}
                  fill="var(--map-arc-start)"
                  stroke="var(--map-beacon-ring)"
                  strokeWidth={1.8}
                />
                {active && (
                  <g transform={fromOffset}>
                    <rect
                      x="-44"
                      y="-10"
                      width="88"
                      height="19"
                      rx="5"
                      fill="var(--map-pill-bg)"
                      stroke="var(--map-pill-border)"
                      strokeWidth="1"
                    />
                    <text
                      y="3"
                      textAnchor="middle"
                      fontSize="10.5"
                      fontWeight="600"
                      fill="var(--map-pill-fg)"
                    >
                      {fromLabel.slice(0, 12)}
                    </text>
                  </g>
                )}
              </g>
            )}

            {/* Residential Fixed Exit Beacon */}
            {end && (
              <g transform={`translate(${end.x.toFixed(1)} ${end.y.toFixed(1)})`}>
                {active && (
                  <circle r="16" fill={endColor} opacity="0.22">
                    <animate attributeName="r" values="9;19;9" dur="2.4s" repeatCount="indefinite" />
                    <animate attributeName="opacity" values="0.34;0.06;0.34" dur="2.4s" repeatCount="indefinite" />
                  </circle>
                )}
                <circle
                  r={active ? 5.6 : 4.2}
                  fill={endColor}
                  stroke="#ffffff"
                  strokeWidth={1.8}
                />
                {active ||
                !activeStartPt ||
                Math.hypot(end.x - activeStartPt.x, end.y - activeStartPt.y) >= 32 ? (
                  <g transform={toOffset}>
                    <rect
                      x={active ? -58 : -46}
                      y="-10"
                      width={active ? 116 : 92}
                      height="20"
                      rx="5"
                      fill="var(--map-pill-bg)"
                      stroke={active ? endColor : 'var(--map-pill-border)'}
                      strokeWidth={active ? 1.25 : 1}
                    />
                    <text
                      y="3.5"
                      textAnchor="middle"
                      fontSize={active ? '11' : '10'}
                      fontWeight={active ? '700' : '600'}
                      fill="var(--map-pill-fg)"
                    >
                      {`${toCity.slice(0, 8)}${portSuffix}`}
                    </text>
                  </g>
                ) : null}
              </g>
            )}
          </g>
        )
      })}

      {ordered.length === 0 && emptyHint && (
        <g transform={`translate(${VIEW_W / 2} ${VIEW_H / 2})`}>
          <rect
            x="-180"
            y="-18"
            width="360"
            height="36"
            rx="8"
            fill="var(--map-pill-bg)"
            stroke="var(--map-pill-border)"
            strokeWidth="1"
          />
          <text y="4" textAnchor="middle" fontSize="12" fontWeight="600" fill="var(--map-pill-fg)">
            {emptyHint}
          </text>
        </g>
      )}
    </svg>
  )
})

export function PurityScoreRing({
  score,
  grade,
  degraded = false,
  isEn = false,
}: {
  score?: number
  grade?: string
  degraded?: boolean
  isEn?: boolean
}) {
  const hasScore = typeof score === 'number' && Boolean(grade)
  const pct = hasScore ? Math.max(0, Math.min(100, score)) : 0
  const radius = 23
  const circumference = 2 * Math.PI * radius
  const dashOffset = circumference * (1 - pct / 100)
  const color = !hasScore
    ? 'var(--gh-fg-subtle)'
    : degraded
      ? 'var(--gh-fg-muted)'
      : grade === 'A+' || grade === 'A'
        ? 'var(--gh-success-fg)'
        : grade === 'B'
          ? 'var(--gh-accent)'
          : grade === 'C'
            ? 'var(--gh-warn-fg)'
            : 'var(--gh-danger-fg)'

  return (
    <div style={{ position: 'relative', width: 58, height: 58, flexShrink: 0 }}>
      <svg width="58" height="58" viewBox="0 0 58 58">
        <circle
          cx="29"
          cy="29"
          r={radius}
          fill="none"
          stroke="var(--gh-border-muted)"
          strokeWidth="4.5"
        />
        {hasScore && (
          <circle
            cx="29"
            cy="29"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth="4.5"
            strokeLinecap="round"
            strokeDasharray={circumference.toFixed(1)}
            strokeDashoffset={dashOffset.toFixed(1)}
            transform="rotate(-90 29 29)"
          />
        )}
      </svg>
      <div
        style={{
          position: 'absolute',
          inset: 0,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
        }}
      >
        <strong style={{ fontSize: hasScore ? 15 : 12, lineHeight: 1, color }}>
          {hasScore ? grade : isEn ? 'N/A' : '待测'}
        </strong>
        {hasScore && (
          <span className="muted mono" style={{ fontSize: 10, marginTop: 1 }}>
            {score}
            {isEn ? 'pt' : '分'}
          </span>
        )}
      </div>
    </div>
  )
}

export function RouteHopTrack({
  localPort,
  midLabel,
  midValue,
  destLabel,
  destValue,
  blocked = false,
  midOnline = true,
  exitVerified = false,
  masked = false,
}: {
  localPort: number
  midLabel: string
  midValue: string
  destLabel: string
  destValue: string
  blocked?: boolean
  midOnline?: boolean
  exitVerified?: boolean
  masked?: boolean
}) {
  return (
    <div className="hop-track">
      <div className="hop-node">
        <div className="hop-circle accent">
          <Laptop size={12} />
        </div>
        <span className="muted" style={{ fontSize: 10.5 }}>
          {masked ? 'Port' : '127.0.0.1'}
        </span>
        <strong className="mono" style={{ fontSize: 11.5 }}>
          :{masked ? '••••' : localPort}
        </strong>
      </div>
      <div className="hop-node">
        <div className={`hop-circle ${blocked ? 'danger' : midOnline ? '' : 'warn'}`}>
          {blocked ? <ShieldAlert size={12} /> : <Radio size={12} />}
        </div>
        <span className="muted" style={{ fontSize: 10.5 }}>
          {midLabel}
        </span>
        <strong style={{ fontSize: 11.5, maxWidth: 96, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {midValue}
        </strong>
      </div>
      <div className="hop-node">
        <div className={`hop-circle ${blocked ? 'danger' : exitVerified ? 'ok' : ''}`}>
          {exitVerified ? <Anchor size={12} /> : <Globe size={12} />}
        </div>
        <span className="muted" style={{ fontSize: 10.5 }}>
          {destLabel}
        </span>
        <strong style={{ fontSize: 11.5, maxWidth: 96, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {destValue}
        </strong>
      </div>
    </div>
  )
}
