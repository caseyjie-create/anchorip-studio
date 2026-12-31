import { Anchor, Globe, Laptop, Radio, ShieldAlert } from 'lucide-react'
import { memo, useId } from 'react'
import { WORLD_LAND_PATH } from '../assets/world-land'
import type { GeoPlace } from '../data/geo-places'

export interface MapArcItem {
  id: string
  label: string
  port: number
  from?: GeoPlace
  to?: GeoPlace
  status: 'ok' | 'warn' | 'bad' | 'idle'
  selected: boolean
}

const VIEW_W = 880
const VIEW_H = 310
const SCALE = 2.32
const ORIGIN_X = VIEW_W / 2 - 75 * SCALE
const ORIGIN_Y = 186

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
  const cy = Math.max(6, Math.min(a.y, b.y) - lift)
  return `M ${a.x.toFixed(1)} ${a.y.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${b.x.toFixed(1)} ${b.y.toFixed(1)}`
}

type Point = { x: number; y: number }
type Label = Point & { width: number; text: string }

function overlaps(a: Label, b: Label) {
  return Math.abs(a.x - b.x) < (a.width + b.width) / 2 + 6 && Math.abs(a.y - b.y) < 36
}

function coversPoint(label: Label, point?: Point) {
  return point && Math.abs(point.x - label.x) < label.width / 2 + 10 && Math.abs(point.y - label.y) < 25
}

function labelAt(point: Point, text: string, above: boolean): Label {
  const width = 24 + [...text].reduce((n, char) => n + (char.charCodeAt(0) > 127 ? 17 : 10), 0)
  const edge = width / 2 + 6
  return {
    x: Math.max(edge, Math.min(VIEW_W - edge, point.x)),
    y: point.y + (point.y > VIEW_H - 50 || (above && point.y >= 50) ? -32 : 32),
    width,
    text,
  }
}

function mapLabel(box: Label, stroke: string, active: boolean) {
  return (
    <g transform={`translate(${box.x} ${box.y})`}>
      <rect x={-box.width / 2} y="-15" width={box.width} height="30" rx="7"
        fill="var(--map-pill-bg)" stroke={stroke} strokeWidth={active ? 1.5 : 1} />
      <text y="5.5" textAnchor="middle" fontSize={active ? 17 : 15} fontWeight={active ? 700 : 600}
        fill="var(--map-pill-fg)">{box.text}</text>
    </g>
  )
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
  const city = (p: GeoPlace) => isEn ? p.nameEn : p.nameZh
  const destination = (p: GeoPlace, port: number) => city(p) + (masked ? '' : ` :${port}`)
  // Reserve both selected labels first. Omit overlapping passive labels, keeping their clickable beacons.
  const labels: Label[] = []
  const startPoint = activeRoute?.from && projectPoint(activeRoute.from)
  const endPoint = activeRoute?.to && projectPoint(activeRoute.to)
  const sameEndpoints = startPoint && endPoint && Math.hypot(startPoint.x - endPoint.x, startPoint.y - endPoint.y) < 16
  const close = startPoint && endPoint && Math.abs(startPoint.x - endPoint.x) < 210
  const endAbove = !!(close && startPoint.y > endPoint.y)
  function placeSelected(point: Point, text: string, above: boolean) {
    const preferred = labelAt(point, text, above)
    const opposite = labelAt(point, text, !above)
    const offset = preferred.width / 2 + 16
    const candidates = [
      preferred, opposite,
      { ...preferred, x: point.x + offset, y: point.y },
      { ...preferred, x: point.x - offset, y: point.y },
      { ...preferred, x: point.x + offset },
      { ...preferred, x: point.x - offset },
      { ...opposite, x: point.x + offset },
      { ...opposite, x: point.x - offset },
    ].filter(candidate =>
      candidate.x >= candidate.width / 2 + 6 && candidate.x <= VIEW_W - candidate.width / 2 - 6 &&
      !coversPoint(candidate, startPoint) && !coversPoint(candidate, endPoint) &&
      !labels.some(label => overlaps(candidate, label)),
    )
    const box = candidates.find(candidate =>
      !routes.some(({ to }) => to && coversPoint(candidate, projectPoint(to))),
    ) ?? candidates[0] ?? preferred
    labels.push(box)
    return box
  }
  const toLabel = activeRoute?.to && endPoint &&
    placeSelected(endPoint, destination(activeRoute.to, activeRoute.port), endAbove)
  const fromLabel = !sameEndpoints && startPoint && activeRoute?.from && endPoint &&
    placeSelected(startPoint, city(activeRoute.from) + (activeRoute.from.countryCode === 'CN' ? '' : isEn ? ' Hop' : '中转'), !!close && !endAbove)

  return (
    <svg
      viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
      preserveAspectRatio="xMidYMid meet"
      className="radar-svg"
      role="img"
      aria-label={isEn ? 'Global Fixed IP Route Map' : '全球固定 IP 航线图'}
    >
      <defs>
        <pattern id={`${mapId}-dots`} width="5.4" height="5.4" patternUnits="userSpaceOnUse">
          <circle cx="2.7" cy="2.7" r="1.65" fill="var(--map-dot)" />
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
        const arcPath = start && end && !samePlace ? buildArcPath(start, end) : undefined
        const endColor = statusStrokeColor(item.status)
        const active = item.selected
        if (!end || !item.to) return null
        const label = active && toLabel ? toLabel : labelAt(end, destination(item.to, item.port), false)
        const hidesBeacon = coversPoint(label, startPoint) || coversPoint(label, endPoint)
        const visible = active || (!hidesBeacon && !labels.some(other => overlaps(label, other)))
        if (visible && !active) labels.push(label)

        return (
          <g
            key={item.id}
            style={{ cursor: onSelect ? 'pointer' : 'default' }}
            onClick={() => onSelect?.(item.id)}
          >
            <title>{label.text}</title>
            {arcPath && (
              <>
                <path
                  d={arcPath}
                  fill="none"
                  stroke={
                    active
                      ? item.status === 'ok' ? `url(#${mapId}-active-arc)` : endColor
                      : 'var(--map-arc-idle)'
                  }
                  strokeWidth={active ? 2.8 : 1.4}
                  strokeLinecap="round"
                  strokeDasharray={active && item.status !== 'bad' ? undefined : '4 5'}
                  opacity={active ? 0.96 : 0.44}
                  filter={active ? `url(#${mapId}-glow)` : undefined}
                />
                {active && item.status === 'ok' && (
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
              </g>
            )}
            {active && fromLabel && !samePlace && mapLabel(fromLabel, 'var(--map-pill-border)', true)}

            {/* Residential Fixed Exit Beacon */}
            <g transform={`translate(${end.x.toFixed(1)} ${end.y.toFixed(1)})`}>
              {active && item.status === 'ok' && (
                <circle r="16" fill={endColor} opacity="0.22">
                  <animate attributeName="r" values="9;19;9" dur="2.4s" repeatCount="indefinite" />
                  <animate attributeName="opacity" values="0.34;0.06;0.34" dur="2.4s" repeatCount="indefinite" />
                </circle>
              )}
              <circle r={active ? 6.5 : 4.5} fill={endColor} stroke="#ffffff" strokeWidth="1.8" />
            </g>
            {visible && mapLabel(label, active ? endColor : 'var(--map-pill-border)', active)}
          </g>
        )
      })}

      {ordered.length === 0 && emptyHint && (
        <text x={VIEW_W / 2} y={VIEW_H / 2} textAnchor="middle" fontSize="18" fontWeight="600"
          fill="var(--map-pill-fg)">{emptyHint}</text>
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
