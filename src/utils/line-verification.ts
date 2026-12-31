import type { FixedLineConfig, ProbeReport } from '../types'

function hasUsableExit(report?: ProbeReport | null): report is ProbeReport {
  return Boolean(report?.ok && report.exitIp?.trim() && !report.rotationDetected && !report.lockTriggered)
}

export function canInitializeBaseline(report?: ProbeReport | null): boolean {
  return hasUsableExit(report) && report.dualSourceMatch === true
}

// Match the gateway policy: one witness can confirm an existing lock, never initialize one.
export function meetsLineProtection(line: FixedLineConfig, report?: ProbeReport | null): boolean {
  if (!hasUsableExit(report)) return false
  if (line.protectionMode === 'alertOnly') return true
  const region = line.protectionMode === 'regionLock'
  const expected = (region ? line.lockedCountryCode : line.lockedIp)?.trim()
  const actual = (region ? report.countryCode : report.exitIp)?.trim()
  if (!actual) return false
  return expected
    ? expected.toLowerCase() === actual.toLowerCase()
    : report.dualSourceMatch === true
}
