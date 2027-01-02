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
  opts?: { tool?: string },
): string {
  const safePort = Number.isFinite(port) && port > 0 ? Math.trunc(port) : 18100
  const comment = label ? `# ${label} (:${safePort})\n` : `# AnchorIP Studio (:${safePort})\n`
  const isPi = opts?.tool === 'pi' || opts?.tool === 'pi-cli'
  if (target === 'powershell') {
    const piPart = isPi ? `; $env:PI_PROXY_URL='http://127.0.0.1:${safePort}'` : ''
    return `${comment}$env:HTTP_PROXY='http://127.0.0.1:${safePort}'; $env:HTTPS_PROXY='http://127.0.0.1:${safePort}'; $env:ALL_PROXY='socks5h://127.0.0.1:${safePort}'; $env:http_proxy='http://127.0.0.1:${safePort}'; $env:https_proxy='http://127.0.0.1:${safePort}'; $env:all_proxy='socks5h://127.0.0.1:${safePort}'; $env:NODE_USE_ENV_PROXY='1'; $env:NO_PROXY='127.0.0.1,localhost,::1,[::1]'; $env:no_proxy='127.0.0.1,localhost,::1,[::1]'${piPart}`
  }
  const piPart = isPi ? ` PI_PROXY_URL="http://127.0.0.1:${safePort}"` : ''
  return `${comment}export HTTP_PROXY="http://127.0.0.1:${safePort}" HTTPS_PROXY="http://127.0.0.1:${safePort}" ALL_PROXY="socks5h://127.0.0.1:${safePort}" http_proxy="http://127.0.0.1:${safePort}" https_proxy="http://127.0.0.1:${safePort}" all_proxy="socks5h://127.0.0.1:${safePort}" NODE_USE_ENV_PROXY=1 NO_PROXY="127.0.0.1,localhost,::1,[::1]" no_proxy="127.0.0.1,localhost,::1,[::1]"${piPart}`
}
