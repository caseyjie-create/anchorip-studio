export function isMacDesktop(): boolean {
  if (typeof navigator === 'undefined') return false
  return /mac/i.test(navigator.platform || navigator.userAgent || '')
}

export function platformShortcutLabel(): string {
  return isMacDesktop() ? '⌘ K' : 'Ctrl K'
}

export function buildShellProxySnippet(
  port: number,
  target: 'posix' | 'powershell',
  label?: string,
): string {
  const safePort = Number.isFinite(port) && port > 0 ? Math.trunc(port) : 18100
  const comment = label ? `# ${label} (:${safePort})\n` : `# AnchorIP Studio (:${safePort})\n`
  if (target === 'powershell') {
    return `${comment}$env:HTTP_PROXY='http://127.0.0.1:${safePort}'; $env:HTTPS_PROXY='http://127.0.0.1:${safePort}'; $env:ALL_PROXY='socks5h://127.0.0.1:${safePort}'; $env:NO_PROXY='127.0.0.1,localhost'`
  }
  return `${comment}export HTTP_PROXY="http://127.0.0.1:${safePort}" HTTPS_PROXY="http://127.0.0.1:${safePort}" ALL_PROXY="socks5h://127.0.0.1:${safePort}" NO_PROXY="127.0.0.1,localhost"`
}
