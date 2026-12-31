import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileWarning,
  Globe,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { checkLineIpFamilies, openExternal } from '../api'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from '../data/geo-places'
import type {
  DualStackCheckResult,
  LineHealthSummary,
  ProbeReport,
  SiteCheckResult,
} from '../types'
import { PurityScoreRing } from './GlobalRouteMap'

function maskIpAddress(ip: string): string {
  const clean = ip.trim()
  if (clean.includes(':')) {
    const parts = clean.split(':')
    if (parts.length >= 4) return `${parts[0]}:${parts[1]}:****:****`
    return '****:****'
  }
  const parts = clean.split('.')
  if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`
  return '***.***.*.*'
}

export function formatProbeVerdict(
  report: Pick<
    ProbeReport,
    | 'verdict'
    | 'grade'
    | 'ok'
    | 'dualSourceMatch'
    | 'lockTriggered'
    | 'isDualIsp'
    | 'isDatacenter'
    | 'rotationDetected'
    | 'degradedRiskSignals'
    | 'isProxy'
    | 'isVpn'
  >,
  bi: (zh: string, en: string) => string,
): string {
  if (report.ok && !report.rotationDetected && !report.lockTriggered && !report.dualSourceMatch) {
    return bi('出口可达，尚未完成多源一致性核验', 'Exit reachable. Multiple-source confirmation pending.')
  }
  if (bi('zh', 'en') !== 'en') return report.verdict
  if (report.rotationDetected) {
    return 'Rotating / dynamic exit detected — avoid sensitive accounts'
  }
  if (report.degradedRiskSignals) {
    return 'Exit reachable (ISP/fraud fields degraded — re-probe recommended)'
  }
  if (report.isDualIsp) {
    return 'Dual-ISP native residential IP — ideal for AI & e-commerce'
  }
  if (report.isDatacenter) {
    return 'Datacenter / cloud hosting IP — avoid high-trust accounts'
  }
  if (report.grade === 'A+' || report.grade === 'A') {
    return 'Clean static residential IP — verified for daily & high-trust workflows'
  }
  if (report.grade === 'B' || report.grade === 'B+') {
    return 'Usable ISP exit with minor risk flags — verify target service first'
  }
  return 'Elevated proxy/risk signals detected — consider swapping exit IP'
}

interface FiveCheckItem {
  label: string
  status: 'ok' | 'warn' | 'bad' | 'unknown'
  detail: string
}

function buildFiveChecks(
  report: ProbeReport,
  bi: (zh: string, en: string) => string,
  masked = false,
): FiveCheckItem[] {
  const residential: FiveCheckItem =
    report.isDatacenter === true
      ? {
          label: bi('1. 真住宅家宽还是机房', '1. Residential vs Datacenter'),
          status: 'bad',
          detail: bi('识别为机房 / 云服务器 IP', 'Datacenter / Hosting ASN'),
        }
      : report.isDualIsp === true
        ? {
            label: bi('1. 真住宅家宽还是机房', '1. Residential vs Datacenter'),
            status: 'ok',
            detail: bi('双 ISP 真家庭宽带住宅 IP', 'Dual-ISP Native Residential'),
          }
        : report.isDatacenter === false
          ? {
              label: bi('1. 真住宅家宽还是机房', '1. Residential vs Datacenter'),
              status: 'ok',
              detail:
                [report.asnType, report.companyType].filter(Boolean).join(' / ') ||
                bi('非机房运营商宽带', 'Non-datacenter ISP'),
            }
          : {
              label: bi('1. 真住宅家宽还是机房', '1. Residential vs Datacenter'),
              status: 'unknown',
              detail: bi('上游未返回运营商类型', 'ASN type unavailable'),
            }

  const proxyVpn: FiveCheckItem =
    report.isProxy === true || report.isVpn === true
      ? {
          label: bi('2. 有无代理 / VPN 标记', '2. Proxy / VPN Flags'),
          status: 'bad',
          detail: [
            report.isProxy ? bi('已标 Proxy', 'Proxy Flagged') : '',
            report.isVpn ? bi('已标 VPN', 'VPN Flagged') : '',
          ]
            .filter(Boolean)
            .join(' · '),
        }
      : report.isProxy === false && report.isVpn === false
        ? {
            label: bi('2. 有无代理 / VPN 标记', '2. Proxy / VPN Flags'),
            status: 'ok',
            detail: bi('干净，无公开代理 / VPN 标记', 'Clean (No Proxy/VPN Flags)'),
          }
        : {
            label: bi('2. 有无代理 / VPN 标记', '2. Proxy / VPN Flags'),
            status: 'unknown',
            detail: bi('部分风控字段未返回', 'Fields unavailable'),
          }

  const abuseTor: FiveCheckItem =
    report.isTor === true || report.isAbuser === true
      ? {
          label: bi('3. 有无滥用 / 黑名单记录', '3. Abuse / Blacklist Check'),
          status: 'bad',
          detail: [
            report.isTor ? 'Tor' : '',
            report.isAbuser ? bi('历史滥用标记', 'Abuser Flagged') : '',
          ]
            .filter(Boolean)
            .join(' · '),
        }
      : report.isTor === false && report.isAbuser === false
        ? {
            label: bi('3. 有无滥用 / 黑名单记录', '3. Abuse / Blacklist Check'),
            status: 'ok',
            detail: bi('未命中黑名单与滥用记录', 'Not in Abuse or Tor Lists'),
          }
        : {
            label: bi('3. 有无滥用 / 黑名单记录', '3. Abuse / Blacklist Check'),
            status: 'unknown',
            detail: bi('部分风控字段未返回', 'Fields unavailable'),
          }

  const dualSource: FiveCheckItem = report.rotationDetected
    ? {
        label: bi('4. 三源防伪装 + 双建连防轮换', '4. 3-Witness Anti-Rotation Check'),
        status: 'bad',
        detail: bi(
          `检测到多个不同出口 IP（${(report.witnessIps ?? []).map((x) => maskIpDisplay(x, masked)).join(' / ')}），疑似伪静态/短周期轮换代理！`,
          `Multiple exit IPs seen (${(report.witnessIps ?? []).map((x) => maskIpDisplay(x, masked)).join(' / ')}) — rotating proxy!`,
        ),
      }
    : report.dualSourceMatch
      ? {
          label: bi('4. 三源防伪装 + 双建连防轮换', '4. 3-Witness Anti-Rotation Check'),
          status: 'ok',
          detail:
            (report.witnessCount ?? 2) >= 3
              ? bi('三源独立见证（含自有边缘）+ 间隔双建连出口完全一致', '3 independent witnesses + fresh redial all agree')
              : bi('多源独立见证与双次建连看到的出口完全一致', 'Independent witnesses + fresh redial agree'),
        }
      : {
          label: bi('4. 三源防伪装 + 双建连防轮换', '4. 3-Witness Anti-Rotation Check'),
          status: 'warn',
          detail: report.secondaryIp
            ? bi(
                `次源返回 ${maskIpDisplay(report.secondaryIp, masked)}`,
                `Secondary saw ${maskIpDisplay(report.secondaryIp, masked)}`,
              )
            : bi('仅单源响应，建议复测', 'Single source response only'),
        }

  const localTz = Intl.DateTimeFormat().resolvedOptions().timeZone
  const tzMatch: FiveCheckItem = report.timezone
    ? report.timezone === localTz
      ? {
          label: bi('5. 出口时区是否匹配', '5. Timezone Alignment'),
          status: 'ok',
          detail: `${report.timezone}`,
        }
      : {
          label: bi('5. 出口时区是否匹配', '5. Timezone Alignment'),
          status: 'warn',
          detail: bi(
            `出口 ${report.timezone} ≠ 本机 ${localTz}（用隔离浏览器会自动对齐）`,
            `Exit ${report.timezone} ≠ Host ${localTz}`,
          ),
        }
    : {
        label: bi('5. 出口时区是否匹配', '5. Timezone Alignment'),
        status: 'unknown',
        detail: bi('未返回出口时区', 'Timezone unavailable'),
      }

  return [residential, proxyVpn, abuseTor, dualSource, tzMatch]
}

function gradeBadgeColor(report: ProbeReport) {
  if (report.degradedRiskSignals) return '#64748b'
  if (report.grade === 'A+' || report.grade === 'A') return '#059669'
  if (report.grade === 'B') return '#0284c7'
  if (report.grade === 'C') return '#d97706'
  return '#dc2626'
}

function siteStatusLabel(status: string, bi: (zh: string, en: string) => string) {
  if (status === 'reachable') return bi('直通', 'OK')
  if (status === 'challenge') return bi('人机验证', 'Challenge')
  if (status === 'blocked') return bi('风控拦截', 'Blocked')
  return bi('不可达', 'Failed')
}

function siteUnlockBadge(
  site: SiteCheckResult,
  bi: (zh: string, en: string) => string,
): string | null {
  if (site.unlockTier === 'originals_only') return bi('仅自制剧', 'Originals')
  if (site.unlockTier === 'region_blocked') return bi('地区受限', 'Geo-Block')
  if (site.unlockTier === 'full' && site.id === 'netflix') return bi('全量解锁', 'Full')
  return null
}

/** Renders a crisp redacted PNG acceptance report card on HTML5 Canvas (IP last 2 octets masked),
 *  automatically embedding the live Target Service Reachability Matrix when tested. */
async function renderAcceptancePng(
  report: ProbeReport,
  lineName: string,
  siteResults: SiteCheckResult[] | undefined,
  bi: (zh: string, en: string) => string,
): Promise<Blob> {
  // Always enforce masked=true for exported images so witness/secondary IPs never leak in plaintext.
  const checks = buildFiveChecks(report, bi, true)
  const hasSites = Boolean(siteResults && siteResults.length > 0)
  const width = 920
  const height = hasSites ? 566 : 470
  const canvas = document.createElement('canvas')
  canvas.width = width * 2
  canvas.height = height * 2
  const ctx = canvas.getContext('2d')!
  ctx.scale(2, 2)

  // Card background
  ctx.fillStyle = '#f8fafc'
  ctx.fillRect(0, 0, width, height)
  ctx.fillStyle = '#ffffff'
  ctx.strokeStyle = '#e2e8f0'
  ctx.lineWidth = 1.5
  ctx.beginPath()
  ctx.roundRect(18, 18, width - 36, height - 36, 16)
  ctx.fill()
  ctx.stroke()

  // Grade ring
  const ringColor = gradeBadgeColor(report)
  ctx.fillStyle = ringColor
  ctx.beginPath()
  ctx.arc(76, 80, 34, 0, Math.PI * 2)
  ctx.fill()
  ctx.fillStyle = '#ffffff'
  ctx.font = 'bold 22px "Segoe UI", sans-serif'
  ctx.textAlign = 'center'
  ctx.fillText(report.grade, 76, 78)
  ctx.font = '600 12px "Segoe UI", sans-serif'
  ctx.fillText(`${report.score}${bi('分', 'pt')}`, 76, 98)

  // Header text
  ctx.textAlign = 'left'
  ctx.fillStyle = '#0f172a'
  ctx.font = 'bold 19px "Segoe UI", sans-serif'
  ctx.fillText(
    bi('AnchorIP Studio · 住宅 IP 五项纯净度验收报告', 'AnchorIP Studio · Residential IP Purity Acceptance'),
    128,
    66,
  )
  ctx.fillStyle = '#475569'
  ctx.font = '13.5px "Segoe UI", sans-serif'
  const masked = report.exitIp ? maskIpAddress(report.exitIp) : '—'
  ctx.fillText(
    `${maskFreeTextIpsAndPorts(lineName, true)}  |  ${bi('脱敏出口', 'Masked Exit')}: ${masked}  |  ${[report.country, report.city, report.asn].filter(Boolean).join(' · ') || '—'}  |  ${report.latencyMs ?? 0}ms`,
    128,
    92,
  )
  ctx.fillStyle = ringColor
  ctx.font = 'bold 13.5px "Segoe UI", sans-serif'
  ctx.fillText(formatProbeVerdict(report, bi), 128, 114)

  // 5 check tiles (2 rows)
  const tileW = 272
  const tileH = 82
  checks.forEach((item, idx) => {
    const col = idx % 3
    const row = Math.floor(idx / 3)
    const x = 42 + col * (tileW + 14)
    const y = 148 + row * (tileH + 14)
    ctx.fillStyle = '#f8fafc'
    ctx.strokeStyle =
      item.status === 'ok'
        ? '#a7f3d0'
        : item.status === 'bad'
          ? '#fecdd3'
          : item.status === 'warn'
            ? '#fde68a'
            : '#e2e8f0'
    ctx.lineWidth = 1.2
    ctx.beginPath()
    ctx.roundRect(x, y, tileW, tileH, 10)
    ctx.fill()
    ctx.stroke()

    ctx.fillStyle =
      item.status === 'ok'
        ? '#059669'
        : item.status === 'bad'
          ? '#e11d48'
          : item.status === 'warn'
            ? '#d97706'
            : '#64748b'
    ctx.font = 'bold 13px "Segoe UI", sans-serif'
    const mark = item.status === 'ok' ? '✓ ' : item.status === 'bad' ? '✗ ' : '▲ '
    ctx.fillText(mark + item.label, x + 14, y + 30)

    ctx.fillStyle = '#334155'
    ctx.font = '12px "Segoe UI", sans-serif'
    ctx.fillText(item.detail.slice(0, 34), x + 14, y + 56)
  })

  // Optional Target Site Reachability Matrix embedded in PNG
  if (hasSites && siteResults) {
    const secY = 360
    ctx.fillStyle = '#0f172a'
    ctx.font = 'bold 13px "Segoe UI", sans-serif'
    ctx.fillText(
      bi('目标业务站真实直通实测（HTTPS 观测，零绕过）：', 'Target Service Reachability Matrix (Live HTTPS Check):'),
      42,
      secY,
    )

    const visible = siteResults.slice(0, 6)
    const chipW = 132
    const chipH = 54
    visible.forEach((site, idx) => {
      const x = 42 + idx * (chipW + 9)
      const y = secY + 14
      const ok = site.status === 'reachable'
      const warn = site.status === 'challenge'
      ctx.fillStyle = ok ? '#ecfdf5' : warn ? '#fffbeb' : '#fff1f2'
      ctx.strokeStyle = ok ? '#a7f3d0' : warn ? '#fde68a' : '#fecdd3'
      ctx.lineWidth = 1.1
      ctx.beginPath()
      ctx.roundRect(x, y, chipW, chipH, 8)
      ctx.fill()
      ctx.stroke()

      ctx.fillStyle = ok ? '#047857' : warn ? '#b45309' : '#be123c'
      ctx.font = 'bold 11.5px "Segoe UI", sans-serif'
      const mark = ok ? '✓ ' : warn ? '▲ ' : '✗ '
      ctx.fillText((mark + site.name).slice(0, 15), x + 9, y + 22)

      ctx.fillStyle = '#475569'
      ctx.font = '11px "Segoe UI", sans-serif'
      const tier = siteUnlockBadge(site, bi)
      const regionPart = site.region ? `[${site.region}] ` : ''
      const sub = `${regionPart}${tier ?? siteStatusLabel(site.status, bi)}${site.latencyMs != null ? ` · ${site.latencyMs}ms` : ''}`
      ctx.fillText(sub.slice(0, 19), x + 9, y + 42)
    })
  }

  // Footer
  ctx.fillStyle = '#64748b'
  ctx.font = '12px "Segoe UI", sans-serif'
  ctx.fillText(
    `${bi('检测源', 'Source')}: ${report.intelProvider ?? 'ipwho.is'}  ·  ${bi('检测时间', 'Checked')}: ${new Date(report.probedAt).toLocaleString()}  ·  ${bi('已自动遮挡 IP 后两段保护隐私', 'Last two octets masked for privacy')}  ·  anchor-ip.cc`,
    42,
    height - 36,
  )

  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob)
      else reject(new Error('Canvas export failed'))
    }, 'image/png')
  })
}

/** Renders a timestamped vendor refund/replacement evidence PNG combining 5-point risk flags,
 *  24h/7d/30d uptime/drift SLA metrics, secondary fraud score, and live target site blocks. */
async function renderRefundEvidencePng(
  report: ProbeReport,
  lineName: string,
  siteResults: SiteCheckResult[] | undefined,
  healthSummary: LineHealthSummary | undefined,
  providerName: string | null | undefined,
  bi: (zh: string, en: string) => string,
): Promise<Blob> {
  // Always enforce masked=true for exported evidence sheets regardless of UI privacy toggle.
  const checks = buildFiveChecks(report, bi, true)
  const width = 940
  const height = 650
  const canvas = document.createElement('canvas')
  canvas.width = width * 2
  canvas.height = height * 2
  const ctx = canvas.getContext('2d')!
  ctx.scale(2, 2)

  ctx.fillStyle = '#f8fafc'
  ctx.fillRect(0, 0, width, height)
  ctx.fillStyle = '#ffffff'
  ctx.strokeStyle = '#cbd5e1'
  ctx.lineWidth = 1.5
  ctx.beginPath()
  ctx.roundRect(18, 18, width - 36, height - 36, 14)
  ctx.fill()
  ctx.stroke()

  // Header band
  ctx.fillStyle = '#0f172a'
  ctx.beginPath()
  ctx.roundRect(18, 18, width - 36, 78, [14, 14, 0, 0])
  ctx.fill()

  ctx.fillStyle = '#ffffff'
  ctx.font = 'bold 18px "Segoe UI", sans-serif'
  ctx.textAlign = 'left'
  ctx.fillText(
    bi(
      'AnchorIP Studio · 静态住宅 IP 售后换货 / 退货举证单',
      'AnchorIP Studio · Residential IP Quality & Refund Evidence Sheet',
    ),
    40,
    52,
  )
  ctx.fillStyle = '#cbd5e1'
  ctx.font = '12.5px "Segoe UI", sans-serif'
  const maskedIp = report.exitIp ? maskIpAddress(report.exitIp) : '—'
  const metaParts = [
    `${bi('线路', 'Line')}: ${maskFreeTextIpsAndPorts(lineName, true)}`,
    providerName ? `${bi('服务商', 'Vendor')}: ${maskFreeTextIpsAndPorts(providerName, true)}` : null,
    `${bi('脱敏出口', 'Exit IP')}: ${maskedIp}`,
    report.asn ? `${report.asn} ${report.org ?? ''}`.trim() : null,
  ].filter(Boolean)
  ctx.fillText(metaParts.join('  |  ').slice(0, 108), 40, 77)

  // Summary strip: Purity + Fraud Score + Verdict
  const ringColor = gradeBadgeColor(report)
  ctx.fillStyle = '#f1f5f9'
  ctx.beginPath()
  ctx.roundRect(40, 112, width - 80, 56, 8)
  ctx.fill()

  ctx.fillStyle = ringColor
  ctx.font = 'bold 20px "Segoe UI", sans-serif'
  ctx.fillText(`${report.grade} (${report.score}${bi('分', 'pt')})`, 56, 147)

  ctx.fillStyle = '#0f172a'
  ctx.font = 'bold 13.5px "Segoe UI", sans-serif'
  const fraudPart =
    report.fraudScore != null
      ? `  ·  ${report.secondaryIntelSource ?? 'Fraud'}: ${report.fraudScore}/100`
      : ''
  ctx.fillText(
    `${formatProbeVerdict(report, bi)}  ·  ${[report.country, report.city].filter(Boolean).join(' / ') || '—'}  ·  ${report.latencyMs ?? 0}ms${fraudPart}`,
    168,
    145,
  )

  // Section 1: 5-Point Risk Findings
  ctx.fillStyle = '#0f172a'
  ctx.font = 'bold 13px "Segoe UI", sans-serif'
  ctx.fillText(bi('一、实时五项风控核验结果', '1. Live 5-Point Risk Findings'), 40, 194)

  checks.forEach((item, idx) => {
    const col = idx % 2
    const row = Math.floor(idx / 2)
    const x = 40 + col * 435
    const y = 206 + row * 40
    ctx.fillStyle = item.status === 'bad' ? '#fff1f2' : item.status === 'warn' ? '#fffbeb' : '#f8fafc'
    ctx.strokeStyle = item.status === 'bad' ? '#fecdd3' : item.status === 'warn' ? '#fde68a' : '#e2e8f0'
    ctx.lineWidth = 1
    ctx.beginPath()
    ctx.roundRect(x, y, 425, 32, 6)
    ctx.fill()
    ctx.stroke()

    ctx.fillStyle = item.status === 'bad' ? '#be123c' : item.status === 'warn' ? '#b45309' : '#047857'
    ctx.font = 'bold 11.5px "Segoe UI", sans-serif'
    const mark = item.status === 'ok' ? '✓' : item.status === 'bad' ? '✗' : '▲'
    ctx.fillText(`${mark} ${item.label}: ${item.detail}`.slice(0, 56), x + 10, y + 20)
  })

  // Section 2: 7x24 Stability & Drift SLA Table
  const slaY = 344
  ctx.fillStyle = '#0f172a'
  ctx.font = 'bold 13px "Segoe UI", sans-serif'
  ctx.fillText(
    bi('二、本机 7×24 连续观测稳定性与漂移记录（已自动排除电脑休眠空窗）', '2. Local 7x24 Uptime, Outages & Drift Telemetry (Sleep Gaps Excluded)'),
    40,
    slaY,
  )

  const rows: [string, LineHealthSummary['h24'] | undefined][] = [
    [bi('最近 24 小时', 'Last 24h'), healthSummary?.h24],
    [bi('最近 7 天', 'Last 7d'), healthSummary?.d7],
    [bi('最近 30 天', 'Last 30d'), healthSummary?.d30],
  ]
  ctx.fillStyle = '#f1f5f9'
  ctx.fillRect(40, slaY + 12, width - 80, 26)
  ctx.fillStyle = '#334155'
  ctx.font = 'bold 11.5px "Segoe UI", sans-serif'
  const cols = [52, 185, 305, 425, 550, 680, 795]
  const headers = [
    bi('时间窗口', 'Window'),
    bi('实测在线率', 'Uptime'),
    bi('平均延迟', 'Avg Latency'),
    bi('故障次数', 'Incidents'),
    bi('IP 漂移次数', 'Drifts'),
    bi('最长中断', 'Max Outage'),
    bi('有效样本', 'Samples'),
  ]
  headers.forEach((h, i) => ctx.fillText(h, cols[i], slaY + 29))

  rows.forEach(([label, m], idx) => {
    const ry = slaY + 38 + idx * 28
    ctx.strokeStyle = '#e2e8f0'
    ctx.beginPath()
    ctx.moveTo(40, ry + 24)
    ctx.lineTo(width - 40, ry + 24)
    ctx.stroke()

    ctx.fillStyle = '#0f172a'
    ctx.font = '12px "Segoe UI", sans-serif'
    ctx.fillText(label, cols[0], ry + 17)
    ctx.fillText(m?.uptimePct != null ? `${m.uptimePct.toFixed(1)}%` : '—', cols[1], ry + 17)
    ctx.fillText(m?.avgLatencyMs != null ? `${m.avgLatencyMs}ms` : '—', cols[2], ry + 17)
    ctx.fillText(m ? String(m.incidentCount) : '0', cols[3], ry + 17)
    ctx.fillStyle = (m?.driftCount ?? 0) > 0 ? '#be123c' : '#0f172a'
    ctx.fillText(m ? String(m.driftCount) : '0', cols[4], ry + 17)
    ctx.fillStyle = '#0f172a'
    ctx.fillText(m && m.longestOutageSecs > 0 ? `${Math.round(m.longestOutageSecs / 60)}m` : '0m', cols[5], ry + 17)
    ctx.fillText(m ? String(m.sampleCount) : '0', cols[6], ry + 17)
  })

  // Section 3: Target Platform Reachability
  const siteY = 486
  ctx.fillStyle = '#0f172a'
  ctx.font = 'bold 13px "Segoe UI", sans-serif'
  ctx.fillText(bi('三、核心目标业务站实测连通与风控状态', '3. Target Platform Reachability / Block Evidence'), 40, siteY)

  if (siteResults && siteResults.length > 0) {
    siteResults.slice(0, 6).forEach((s, idx) => {
      const x = 40 + idx * 144
      const y = siteY + 14
      const ok = s.status === 'reachable'
      const warn = s.status === 'challenge'
      ctx.fillStyle = ok ? '#ecfdf5' : warn ? '#fffbeb' : '#fff1f2'
      ctx.strokeStyle = ok ? '#a7f3d0' : warn ? '#fde68a' : '#fecdd3'
      ctx.beginPath()
      ctx.roundRect(x, y, 136, 56, 8)
      ctx.fill()
      ctx.stroke()

      ctx.fillStyle = ok ? '#047857' : warn ? '#b45309' : '#be123c'
      ctx.font = 'bold 11.5px "Segoe UI", sans-serif'
      ctx.fillText(`${ok ? '✓' : warn ? '▲' : '✗'} ${s.name}`.slice(0, 15), x + 9, y + 22)
      ctx.fillStyle = '#475569'
      ctx.font = '11px "Segoe UI", sans-serif'
      ctx.fillText(
        `${siteStatusLabel(s.status, bi)}${s.httpStatus ? ` (${s.httpStatus})` : ''}`.slice(0, 18),
        x + 9,
        y + 42,
      )
    })
  } else {
    ctx.fillStyle = '#64748b'
    ctx.font = '12px "Segoe UI", sans-serif'
    ctx.fillText(
      bi('（尚未运行目标站直通拨测；点击「一键直通拨测」后再次生成即可附带业务拦截证据）', '(Run Target Service Reachability first to embed live site block evidence here)'),
      40,
      siteY + 34,
    )
  }

  // Footer
  ctx.fillStyle = '#64748b'
  ctx.font = '11.5px "Segoe UI", sans-serif'
  ctx.fillText(
    `${bi('生成时间', 'Generated')}: ${new Date().toLocaleString()}  ·  ${bi('检测源', 'Intel')}: ${report.intelProvider ?? 'ipwho.is'}  ·  ${bi('已自动脱敏 IP 后两段，零敏感凭据', 'IP redacted, zero credentials')}  ·  AnchorIP Studio`,
    40,
    height - 34,
  )

  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob)
      else reject(new Error('Refund evidence canvas export failed'))
    }, 'image/png')
  })
}

export function PurityScorecard({
  report,
  lineId,
  lineName,
  providerName,
  healthSummary,
  bi,
  onNotify,
  siteResults,
  onRunSiteCheck,
  siteChecking = false,
  masked = false,
  embedded = false,
}: {
  report: ProbeReport
  lineId?: string
  lineName: string
  providerName?: string | null
  healthSummary?: LineHealthSummary
  bi: (zh: string, en: string) => string
  onNotify: (kind: 'ok' | 'error', text: string) => void
  siteResults?: SiteCheckResult[]
  onRunSiteCheck?: (suite: string, customUrl?: string) => void
  siteChecking?: boolean
  masked?: boolean
  embedded?: boolean
}) {
  const [exporting, setExporting] = useState(false)
  const [suite, setSuite] = useState('core')
  const [customSite, setCustomSite] = useState('')
  const [dualStack, setDualStack] = useState<DualStackCheckResult | null>(null)
  const [dualStackBusy, setDualStackBusy] = useState(false)
  const dualStackSeqRef = useRef(0)
  const checks = buildFiveChecks(report, bi, masked)
  const isEn = bi('zh', 'en') === 'en'
  const suiteLabels: Record<string, string> = {
    core: bi('核心 6 站（AI + 电商 + 金融）', 'Core 6 Sites'),
    ai: bi('AI 套件（Claude / ChatGPT / Gemini）', 'AI Suite'),
    social: bi('社媒矩阵（X / TikTok / IG / Reddit）', 'Social Matrix'),
    streaming: bi('流媒体与地区解锁（Netflix / YouTube / Disney+）', 'Streaming & Geo Unlock'),
    ecommerce: bi('跨境电商（Amazon / TikTok / Shopify）', 'E-Commerce'),
    finance: bi('金融收款（Stripe / PayPal / Wise）', 'Finance & Pay'),
    all_deep: bi('全量 22 站深度体检', 'Full 22-Site Deep Check'),
  }

  useEffect(() => {
    dualStackSeqRef.current += 1
    setDualStack(null)
    setDualStackBusy(false)
  }, [lineId, report.exitIp])

  const handleCheckDualStack = async () => {
    if (!lineId) return
    const seq = ++dualStackSeqRef.current
    setDualStackBusy(true)
    try {
      const res = await checkLineIpFamilies(lineId)
      if (seq === dualStackSeqRef.current) {
        setDualStack(res)
      }
    } catch (err) {
      if (seq === dualStackSeqRef.current) {
        onNotify('error', String(err))
      }
    } finally {
      if (seq === dualStackSeqRef.current) {
        setDualStackBusy(false)
      }
    }
  }

  const handleCopyImage = async () => {
    setExporting(true)
    try {
      const blob = await renderAcceptancePng(report, lineName, siteResults, bi)
      if ('ClipboardItem' in window && navigator.clipboard?.write) {
        await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })])
        onNotify('ok', bi('已复制脱敏五项验收体检图（自动隐藏 IP 后两段）', 'Copied redacted PNG acceptance card'))
      } else {
        throw new Error('clipboard_image_unsupported')
      }
    } catch {
      await handleDownloadPng()
    } finally {
      setExporting(false)
    }
  }

  const handleDownloadPng = async () => {
    setExporting(true)
    try {
      const blob = await renderAcceptancePng(report, lineName, siteResults, bi)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `AnchorIP-Acceptance-${report.grade}-${Date.now()}.png`
      a.click()
      URL.revokeObjectURL(url)
      onNotify('ok', bi('已保存脱敏 PNG 验收报告', 'Saved redacted PNG acceptance report'))
    } catch (err) {
      onNotify('error', String(err))
    } finally {
      setExporting(false)
    }
  }

  const handleDownloadRefundEvidence = async () => {
    setExporting(true)
    try {
      const blob = await renderRefundEvidencePng(
        report,
        lineName,
        siteResults,
        healthSummary,
        providerName,
        bi,
      )
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `AnchorIP-RefundEvidence-${report.grade}-${Date.now()}.png`
      a.click()
      URL.revokeObjectURL(url)
      onNotify(
        'ok',
        bi(
          '已生成带时间戳与 7×24 稳定性记录的售后举证图 (PNG)，可直接发给商家客服申请换 IP 或退款',
          'Saved timestamped vendor refund/swap evidence PNG',
        ),
      )
    } catch (err) {
      onNotify('error', String(err))
    } finally {
      setExporting(false)
    }
  }

  return (
    <div
      className={embedded ? undefined : 'purity-card'}
      style={embedded ? { padding: 0 } : undefined}
    >
      <div className="purity-head">
        <PurityScoreRing
          score={report.score}
          grade={report.grade}
          degraded={report.degradedRiskSignals}
          isEn={isEn}
        />

        <div style={{ flex: 1, minWidth: 180 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <strong style={{ fontSize: 13.5 }}>{formatProbeVerdict(report, bi)}</strong>
            {report.isDualIsp && <span className="pill pill-ok">{bi('双 ISP 真住宅', 'Dual-ISP')}</span>}
            {report.isDatacenter && <span className="pill pill-error">{bi('机房风险', 'Datacenter')}</span>}
            {report.fraudScore != null && (
              <span
                className={`pill mono ${
                  report.fraudScore <= 25
                    ? 'pill-ok'
                    : report.fraudScore <= 60
                      ? 'pill-warn'
                      : 'pill-error'
                }`}
                title={bi('来自你配置的第三方风控引擎实时复核分（越低越纯净）', 'Secondary fraud risk score (lower is cleaner)')}
              >
                {report.secondaryIntelSource ?? 'Fraud'}: {report.fraudScore}/100
              </span>
            )}
          </div>
          <div className="muted" style={{ marginTop: 4, display: 'flex', gap: 8, flexWrap: 'wrap', fontSize: 11.5 }}>
            <span className="mono">{maskIpDisplay(report.exitIp, masked)}</span>
            {report.country && <span>{[report.country, report.city].filter(Boolean).join(' · ')}</span>}
            {report.asn && <span className="mono">{report.asn}</span>}
            {report.latencyMs != null && <span className="mono">{report.latencyMs}ms</span>}
          </div>
        </div>
      </div>

      <div className="purity-grid">
        {checks.map((item) => (
          <div key={item.label} className={`purity-tile status-${item.status}`}>
            <div className="purity-tile-title">
              {item.status === 'ok' ? (
                <CheckCircle2 size={14} color="var(--emerald)" />
              ) : item.status === 'bad' ? (
                <ShieldAlert size={14} color="var(--rose)" />
              ) : item.status === 'warn' ? (
                <AlertTriangle size={14} color="var(--amber)" />
              ) : (
                <ShieldCheck size={14} color="var(--muted)" />
              )}
              <strong>{item.label}</strong>
            </div>
            <div className="muted" style={{ marginTop: 3 }}>{item.detail}</div>
          </div>
        ))}
      </div>

      {/* IPv4 / IPv6 Dual-Stack Exit & Leak Check */}
      {lineId && (
        <div
          style={{
            marginTop: 11,
            padding: '9px 11px',
            borderRadius: 9,
            border: '1px solid var(--gh-border-muted)',
            background: 'var(--gh-subtle)',
            display: 'flex',
            flexDirection: 'column',
            gap: 7,
          }}
        >
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              flexWrap: 'wrap',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, fontWeight: 650 }}>
              <Network size={13} color="var(--gh-accent)" />
              <span>
                {bi('IPv4 / IPv6 双栈出口防漏核验', 'IPv4 / IPv6 Dual-Stack Exit Check')}
              </span>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              disabled={dualStackBusy}
              onClick={() => void handleCheckDualStack()}
            >
              <RefreshCw size={11} />
              {dualStackBusy
                ? bi('核验双栈中…', 'Checking…')
                : dualStack
                  ? bi('重新核验双栈', 'Re-check')
                  : bi('检测 IPv4 / IPv6 出口', 'Check IPv4 / IPv6')}
            </button>
          </div>
          {dualStack && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 11.5 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <span className={`pill mono ${dualStack.ipv4Ok ? 'pill-ok' : 'pill-error'}`}>
                  IPv4:{' '}
                  {dualStack.ipv4Ok && dualStack.ipv4Exit
                    ? `${maskIpDisplay(dualStack.ipv4Exit, masked)}${
                        dualStack.ipv4LatencyMs != null ? ` · ${dualStack.ipv4LatencyMs}ms` : ''
                      }`
                    : bi('不可达', 'Unreachable')}
                </span>
                <span
                  style={{ maxWidth: '100%', whiteSpace: 'normal', overflowWrap: 'anywhere' }}
                  className={`pill mono ${
                    dualStack.ipv6Reachable ? 'pill-warn' : 'pill-ok'
                  }`}
                >
                  IPv6:{' '}
                  {dualStack.ipv6Reachable && dualStack.ipv6Exit
                    ? `${maskIpDisplay(dualStack.ipv6Exit, masked)}${
                        dualStack.ipv6LatencyMs != null ? ` · ${dualStack.ipv6LatencyMs}ms` : ''
                      }`
                    : bi('未透出 (单栈安全)', 'Disabled (Single-Stack Safe)')}
                </span>
              </div>
              <div
                style={{
                  color:
                    dualStack.verdictLevel === 'error'
                      ? 'var(--gh-danger-fg)'
                      : dualStack.verdictLevel === 'warn'
                        ? 'var(--gh-warn-fg)'
                        : 'var(--gh-fg-muted)',
                }}
              >
                {maskFreeTextIpsAndPorts(isEn ? dualStack.summaryEn : dualStack.summary, masked)}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Live Target Service Reachability Matrix */}
      {(onRunSiteCheck || (siteResults && siteResults.length > 0)) && (
        <div
          style={{
            marginTop: 12,
            paddingTop: 11,
            borderTop: '1px solid var(--border)',
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 700, fontSize: 12.5 }}>
              <Globe size={14} color="var(--accent)" />
              <span>{bi('目标业务站真实直通与流媒体解锁拨测', 'Target Service & Streaming Unlock Matrix')}</span>
            </div>
            {onRunSiteCheck && (
              <div className="row-actions" style={{ gap: 6, minWidth: 0, maxWidth: '100%' }}>
                <select
                  className="select"
                  style={{ width: 'auto', minWidth: 0, maxWidth: '100%', padding: '4px 8px', fontSize: 12 }}
                  value={suite}
                  title={suiteLabels[suite]}
                  onChange={(e) => setSuite(e.target.value)}
                >
                  {Object.entries(suiteLabels).map(([id, label]) => (
                    <option key={id} value={id}>{label}</option>
                  ))}
                </select>
                <input
                  className="input mono"
                  style={{ width: 150, maxWidth: '100%', padding: '4px 8px', fontSize: 12 }}
                  value={customSite}
                  onChange={(e) => setCustomSite(e.target.value)}
                  placeholder={bi('自定义域名(可选)', 'Custom domain')}
                />
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={siteChecking}
                  onClick={() => onRunSiteCheck(suite, customSite.trim() || undefined)}
                >
                  <RefreshCw size={12} />
                  {siteChecking ? bi('拨测中…', 'Probing…') : bi('一键直通拨测', 'Test Reachability')}
                </button>
              </div>
            )}
          </div>

          {siteResults && siteResults.length > 0 && (
            <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap' }}>
              {siteResults.map((s) => {
                const unlockLabel = siteUnlockBadge(s, bi)
                const canRetestSingle = Boolean(onRunSiteCheck && !s.id.startsWith('custom_'))
                return (
                  <button
                    key={s.id}
                    type="button"
                    disabled={siteChecking || !canRetestSingle}
                    onClick={() => {
                      if (canRetestSingle && onRunSiteCheck) {
                        onRunSiteCheck(`single:${s.id}`)
                      }
                    }}
                    title={
                      canRetestSingle
                        ? `${s.url} — ${s.detail} (${bi('点击单独重测此项', 'Click to re-test this site')})`
                        : `${s.url} — ${s.detail}`
                    }
                    className={`pill ${
                      s.status === 'reachable' && s.unlockTier !== 'originals_only'
                        ? 'pill-ok'
                        : s.status === 'challenge' || s.unlockTier === 'originals_only'
                          ? 'pill-warn'
                          : 'pill-error'
                    }`}
                    style={{
                      cursor: canRetestSingle && !siteChecking ? 'pointer' : 'default',
                      fontFamily: 'inherit',
                      maxWidth: '100%',
                      flexWrap: 'wrap',
                      whiteSpace: 'normal',
                      overflowWrap: 'anywhere',
                    }}
                  >
                    <strong>{s.name}</strong>
                    {s.region && <span className="mono">[{s.region}]</span>}
                    <span>{unlockLabel ?? siteStatusLabel(s.status, bi)}</span>
                    {s.latencyMs != null && <span className="mono">{s.latencyMs}ms</span>}
                  </button>
                )
              })}
            </div>
          )}
        </div>
      )}

      {report.exitIp && (
        <div
          style={{
            marginTop: 10,
            paddingTop: 9,
            borderTop: '1px dashed var(--border)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
            flexWrap: 'wrap',
          }}
        >
          <span className="muted" style={{ fontSize: 11.5 }}>
            {bi('多引擎第三方权威风控交叉复核：', 'Cross-check this IP on external fraud databases:')}
          </span>
          <div className="row-actions" style={{ gap: 6 }}>
            {[
              { label: 'Scamalytics', url: `https://scamalytics.com/ip/${encodeURIComponent(report.exitIp)}` },
              { label: 'Ping0.cc', url: `https://ping0.cc/ip/${encodeURIComponent(report.exitIp)}` },
              { label: 'Spur.us', url: `https://spur.us/context/${encodeURIComponent(report.exitIp)}` },
              { label: 'IPinfo', url: `https://ipinfo.io/${encodeURIComponent(report.exitIp)}` },
            ].map((ext) => (
              <button
                key={ext.label}
                type="button"
                className="btn btn-sm"
                style={{ height: 22, padding: '0 8px', fontSize: 11 }}
                onClick={() => void openExternal(ext.url)}
              >
                <span>{ext.label}</span>
                <ExternalLink size={10} />
              </button>
            ))}
          </div>
        </div>
      )}

      <div
        style={{
          marginTop: 12,
          paddingTop: 10,
          borderTop: '1px solid var(--gh-border-muted)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 8,
          flexWrap: 'wrap',
        }}
      >
        <div className="row-actions" style={{ gap: 6 }}>
          <button
            type="button"
            className="btn btn-sm"
            disabled={exporting}
            onClick={() => void handleCopyImage()}
          >
            <Copy size={12} />
            {bi('复制体检图', 'Copy PNG')}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={exporting}
            onClick={() => void handleDownloadPng()}
          >
            <Download size={12} />
            {bi('保存 PNG 验收单', 'Save PNG')}
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={exporting}
            onClick={() => void handleDownloadRefundEvidence()}
            title={bi('打包五项风控异常 + 24h/7d/30d 掉线漂移记录 + 目标站拦截证据，用于找商家换货退款', 'Generate vendor refund/swap evidence PNG with 7x24 SLA & risk evidence')}
          >
            <FileWarning size={12} />
            {bi('售后退货举证图', 'Refund Evidence PNG')}
          </button>
        </div>
        <span className="muted" style={{ fontSize: 11 }}>
          {bi('自动隐藏 IP 后两段', 'IP redacted')}
        </span>
      </div>
    </div>
  )
}
