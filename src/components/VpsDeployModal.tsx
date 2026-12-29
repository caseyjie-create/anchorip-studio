import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Rocket,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { deployVpsJumpGost, subscribeVpsDeployLogs } from '../api'
import { maskFreeTextIpsAndPorts, maskIpDisplay } from '../data/geo-places'
import type { VpsAuthMethod, VpsDeployResult } from '../types'

interface HostKeyChallenge {
  mismatch: boolean
  host: string
  alg: string
  fingerprint: string
  expected?: string
}

function parseHostKeyChallenge(errText: string): HostKeyChallenge | null {
  const mismatchIdx = errText.indexOf('SSH_HOST_KEY_MISMATCH|')
  const verifyIdx = errText.indexOf('SSH_HOST_KEY_VERIFY_REQUIRED|')
  const startIdx = mismatchIdx >= 0 ? mismatchIdx : verifyIdx
  if (startIdx < 0) return null
  const isMismatch = mismatchIdx >= 0
  const fields: Record<string, string> = {}
  for (const part of errText.slice(startIdx).split('|')) {
    const idx = part.indexOf('=')
    if (idx > 0) {
      fields[part.slice(0, idx)] = part.slice(idx + 1)
    }
  }
  if (!fields.fingerprint || fields.expected?.startsWith('persist-failed:')) {
    return null
  }
  return {
    mismatch: isMismatch,
    host: fields.host ?? '',
    alg: fields.alg ?? 'ssh',
    fingerprint: fields.fingerprint,
    expected: fields.expected,
  }
}

export function VpsDeployModal({
  open,
  initialHost,
  initialSocksPort,
  upstreamReachable,
  masked = false,
  bi,
  onClose,
  onDeployed,
}: {
  open: boolean
  initialHost: string
  initialSocksPort: number
  upstreamReachable: boolean
  masked?: boolean
  bi: (zh: string, en: string) => string
  onClose: () => void
  onDeployed: (res: VpsDeployResult) => void
}) {
  const [host, setHost] = useState(initialHost)
  const [sshPort, setSshPort] = useState('22')
  const [username, setUsername] = useState('root')
  const [authMethod, setAuthMethod] = useState<VpsAuthMethod>('password')
  const [secret, setSecret] = useState('')
  const [keyPassphrase, setKeyPassphrase] = useState('')
  const [showSecret, setShowSecret] = useState(false)
  const [socksPort, setSocksPort] = useState(
    String(initialSocksPort >= 1024 ? initialSocksPort : 20880),
  )
  const [viaLocalProxy, setViaLocalProxy] = useState(upstreamReachable)

  const [deploying, setDeploying] = useState(false)
  const [deployed, setDeployed] = useState<VpsDeployResult | null>(null)
  const [stage, setStage] = useState(0)
  const [totalStages, setTotalStages] = useState(5)
  const [statusText, setStatusText] = useState('')
  const [logs, setLogs] = useState<string[]>([])
  const [deployError, setDeployError] = useState<string | null>(null)
  const [challenge, setChallenge] = useState<HostKeyChallenge | null>(null)
  const logBoxRef = useRef<HTMLPreElement | null>(null)
  const wasOpenRef = useRef<boolean>(false)

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false
      // Immediately scrub any SSH password / private key / passphrase from React state on close
      setSecret('')
      setKeyPassphrase('')
      setShowSecret(false)
      setLogs([])
      setStage(0)
      setStatusText('')
      setChallenge(null)
      setDeployError(null)
      setDeployed(null)
      return
    }
    if (wasOpenRef.current) return
    wasOpenRef.current = true
    setHost(initialHost)
    setSocksPort(String(initialSocksPort >= 1024 ? initialSocksPort : 20880))
    setViaLocalProxy(upstreamReachable)
    setDeployError(null)
    setChallenge(null)
    setDeployed(null)
    setLogs([])
    setStage(0)
    setStatusText('')
  }, [open, initialHost, initialSocksPort, upstreamReachable])

  useEffect(() => {
    if (!open) return
    let disposed = false
    let unlisten: (() => void) | undefined
    void subscribeVpsDeployLogs((ev) => {
      if (disposed) return
      setStage(ev.stage)
      setTotalStages(ev.totalStages || 5)
      setStatusText(ev.status)
      if (ev.line) {
        setLogs((prev) => [...prev, ev.line])
      }
      if (ev.error) {
        const ch = parseHostKeyChallenge(ev.error)
        if (ch) setChallenge(ch)
      }
    }).then((fn) => {
      if (disposed) {
        fn()
      } else {
        unlisten = fn
      }
    })
    return () => {
      disposed = true
      unlisten?.()
    }
  }, [open])

  useEffect(() => {
    if (logBoxRef.current) {
      logBoxRef.current.scrollTop = logBoxRef.current.scrollHeight
    }
  }, [logs])

  if (!open) return null

  const runDeploy = async (confirmedFingerprint?: string) => {
    const parsedSsh = Number(sshPort)
    const parsedSocks = Number(socksPort)
    if (!host.trim()) {
      setDeployError(bi('请输入跳板 VPS 的公网 IP 地址', 'Please enter your Jump VPS public IP'))
      return
    }
    if (!Number.isInteger(parsedSsh) || parsedSsh < 1 || parsedSsh > 65535) {
      setDeployError(bi('SSH 端口须为 1–65535 的整数', 'SSH port must be 1–65535'))
      return
    }
    if (!Number.isInteger(parsedSocks) || parsedSocks < 1024 || parsedSocks > 65535) {
      setDeployError(bi('目标跳板 SOCKS5 端口须在 1024–65535 之间', 'SOCKS5 port must be 1024–65535'))
      return
    }
    if (!secret.trim()) {
      setDeployError(
        bi('请输入 SSH 登录密码或粘贴 OpenSSH 私钥（部署完成后立即从内存销毁，绝不落盘）', 'SSH password or private key is required'),
      )
      return
    }

    setDeploying(true)
    setDeployError(null)
    setChallenge(null)
    if (!confirmedFingerprint) {
      setLogs([])
      setStage(1)
    }

    try {
      const res = await deployVpsJumpGost({
        host: host.trim(),
        sshPort: parsedSsh,
        username: username.trim() || 'root',
        authMethod,
        secret,
        keyPassphrase: keyPassphrase.trim() || null,
        socksPort: parsedSocks,
        viaLocalProxy,
        expectedHostFingerprint: confirmedFingerprint ?? null,
      })
      setSecret('')
      setKeyPassphrase('')
      setDeployed(res)
      onDeployed(res)
    } catch (err) {
      const msg = String(err)
      const ch = parseHostKeyChallenge(msg)
      if (ch) {
        setChallenge(ch)
      } else {
        setDeployError(msg)
      }
    } finally {
      setDeploying(false)
    }
  }

  return (
    <div
      className="gh-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={bi('一键 SSH 部署三跳标准 SOCKS5 跳板', '1-Click SSH Standard SOCKS5 Jump Deployer')}
      onClick={deploying ? undefined : onClose}
    >
      <div
        className="gh-modal"
        style={{ width: 'min(620px, 94vw)', maxHeight: '88vh' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="gh-modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Terminal size={15} color="var(--gh-accent)" />
            <strong style={{ fontSize: 14 }}>
              {bi(
                '一键 SSH 部署跳板机（标准 GOST v3 SOCKS5 · 零代码敲命令）',
                '1-Click SSH Jump-VPS Deployer (Standard GOST v3 SOCKS5)',
              )}
            </strong>
          </div>
          <button
            type="button"
            className="star-close-btn"
            disabled={deploying}
            onClick={onClose}
          >
            <X size={14} />
          </button>
        </div>

        <div className="gh-modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div className="gh-callout gh-callout-info" style={{ fontSize: 12 }}>
            {bi(
              '安全与合规承诺：仅在你的海外云服务器上自动安装官方 SHA-256 校验版 go-gost v3 标准账密认证 SOCKS5 服务（用于白名单型静态住宅 IP 固定入口）；先校验服务器 SSH 公钥指纹，SSH 密码/私钥用完立即在内存清零，绝不写入任何配置文件或上传。',
              'Installs SHA-256-verified official go-gost v3 standard authenticated SOCKS5 systemd service on your Linux VPS. Verifies SSH host fingerprint first and zeroizes SSH credentials in memory immediately after auth.',
            )}
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 100px 130px', gap: 8 }}>
            <div className="field">
              <label>{bi('跳板 VPS 公网 IP / 域名', 'VPS Public IP / Host')}</label>
              <input
                className="input mono"
                disabled={deploying}
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="198.51.100.25"
              />
            </div>
            <div className="field">
              <label>{bi('SSH 端口', 'SSH Port')}</label>
              <input
                className="input mono"
                disabled={deploying}
                value={sshPort}
                onChange={(e) => setSshPort(e.target.value)}
                placeholder="22"
              />
            </div>
            <div className="field">
              <label>{bi('SSH 用户名', 'SSH User')}</label>
              <input
                className="input mono"
                disabled={deploying}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="root"
              />
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '160px 1fr 130px', gap: 8 }}>
            <div className="field">
              <label>{bi('认证方式', 'Auth Method')}</label>
              <select
                className="select"
                disabled={deploying}
                value={authMethod}
                onChange={(e) => setAuthMethod(e.target.value as VpsAuthMethod)}
              >
                <option value="password">{bi('SSH 登录密码', 'SSH Password')}</option>
                <option value="privateKey">{bi('OpenSSH 私钥', 'SSH Private Key')}</option>
              </select>
            </div>

            {authMethod === 'password' ? (
              <div className="field">
                <label>{bi('SSH 密码（部署完即刻内存销毁）', 'SSH Password (Zeroized after deploy)')}</label>
                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    className="input mono"
                    disabled={deploying}
                    type={showSecret && !masked ? 'text' : 'password'}
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    placeholder="••••••••••••"
                  />
                  {!masked && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setShowSecret((v) => !v)}
                    >
                      {showSecret ? <EyeOff size={12} /> : <Eye size={12} />}
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <div className="field">
                <label>{bi('私钥口令 Passphrase（无则留空）', 'Key Passphrase (optional)')}</label>
                <input
                  className="input mono"
                  disabled={deploying}
                  type="password"
                  value={keyPassphrase}
                  onChange={(e) => setKeyPassphrase(e.target.value)}
                />
              </div>
            )}

            <div className="field">
              <label>{bi('生成跳板端口', 'SOCKS5 Port')}</label>
              <input
                className="input mono"
                disabled={deploying}
                value={socksPort}
                onChange={(e) => setSocksPort(e.target.value)}
                placeholder="20880"
              />
            </div>
          </div>

          {authMethod === 'privateKey' && (
            <div className="field">
              <label>{bi('粘贴 OpenSSH 私钥内容 (-----BEGIN OPENSSH PRIVATE KEY-----)', 'OpenSSH Private Key PEM')}</label>
              <textarea
                className="textarea mono"
                style={{ minHeight: 86, fontSize: 11.5 }}
                disabled={deploying}
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              />
            </div>
          )}

          <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, cursor: 'pointer' }}>
            <input
              type="checkbox"
              disabled={deploying}
              checked={viaLocalProxy}
              onChange={(e) => setViaLocalProxy(e.target.checked)}
            />
            <span>
              {bi(
                '优先经由本机前置上网通道连接 SSH（国内直连海外 22 端口不稳定时推荐开启；失败会自动尝试直连兜底）',
                'Tunnel SSH via local upstream gateway when available (auto-falls back to direct TCP)',
              )}
            </span>
          </label>

          {/* TOFU SSH Host Key Fingerprint Challenge Card */}
          {challenge && (
            <div
              className={`gh-callout ${challenge.mismatch ? 'gh-callout-danger' : 'gh-callout-warn'}`}
              style={{ display: 'flex', flexDirection: 'column', gap: 8 }}
            >
              <div style={{ fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
                {challenge.mismatch ? <ShieldAlert size={15} /> : <KeyRound size={15} />}
                {challenge.mismatch
                  ? bi('警告：服务器 SSH 公钥指纹发生变化！', 'Warning: Server SSH Host Key Changed!')
                  : bi('首次连接确认：请核对服务器 SSH 公钥指纹', 'First-Time SSH Host Key Verification')}
              </div>
              <div style={{ fontSize: 12 }}>
                {challenge.mismatch
                  ? bi(
                      `服务器 ${maskIpDisplay(challenge.host, masked)} 返回的公钥指纹与本机历史信任记录不一致（如你刚重装过该 VPS 系统属正常现象；否则请警惕中间人风险）。确认前未发送任何密码或私钥：`,
                      `Host ${maskIpDisplay(challenge.host, masked)} presented a different SSH key than previously pinned. Credentials have NOT been sent:`,
                    )
                  : bi(
                      `首次连接 ${maskIpDisplay(challenge.host, masked)}（算法 ${challenge.alg}），确认信任以下指纹后才开始发送 SSH 认证信息并自动完成部署：`,
                      `Verify ${maskIpDisplay(challenge.host, masked)} (${challenge.alg}) fingerprint to trust & continue deployment:`,
                    )}
              </div>
              {challenge.expected && (
                <div className="mono" style={{ fontSize: 11 }}>
                  {bi('原记录指纹：', 'Previous: ')}
                  {challenge.expected}
                </div>
              )}
              <div
                className="mono"
                style={{
                  fontSize: 11.5,
                  fontWeight: 650,
                  padding: '6px 9px',
                  borderRadius: 6,
                  background: 'var(--gh-canvas)',
                  border: '1px solid var(--gh-border)',
                  wordBreak: 'break-all',
                }}
              >
                {challenge.alg} · {challenge.fingerprint}
              </div>
              <div className="row-actions" style={{ justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={deploying}
                  onClick={() => void runDeploy(challenge.fingerprint)}
                >
                  <CheckCircle2 size={12} />
                  {challenge.mismatch
                    ? bi('我刚重装过系统，更新信任并继续部署', 'Trust New Host Key & Deploy')
                    : bi('信任此指纹并立即部署', 'Trust Fingerprint & Deploy')}
                </button>
              </div>
            </div>
          )}

          {deployError && !challenge && (
            <div className="gh-callout gh-callout-danger" style={{ fontSize: 12 }}>
              <AlertTriangle size={13} style={{ verticalAlign: -2, marginRight: 5 }} />
              {maskFreeTextIpsAndPorts(deployError, masked)}
            </div>
          )}

          {deployed && (
            <div className="gh-callout" style={{ borderColor: 'var(--gh-success-border)', background: 'var(--gh-success-tint)', fontSize: 12 }}>
              <CheckCircle2 size={14} color="var(--gh-success-fg)" style={{ verticalAlign: -2, marginRight: 6 }} />
              <strong>
                {bi(
                  `跳板部署成功并已自动填入下方三跳参数（${maskIpDisplay(deployed.host, masked)}:${masked ? '••••' : deployed.port} · 账号 ${deployed.username}）！别忘了把跳板 IP ${maskIpDisplay(deployed.host, masked)} 加入静态住宅商家后台白名单。`,
                  `Jump proxy deployed & auto-filled (${maskIpDisplay(deployed.host, masked)}:${masked ? '••••' : deployed.port})! Remember to add ${maskIpDisplay(deployed.host, masked)} to your residential IP provider's whitelist.`,
                )}
              </strong>
            </div>
          )}

          {(logs.length > 0 || deploying) && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5 }}>
                <span className="muted">{statusText || bi('准备部署…', 'Preparing…')}</span>
                <span className="mono muted">
                  {stage}/{totalStages}
                </span>
              </div>
              <div className="budget-bar-track">
                <div
                  className="budget-bar-fill"
                  style={{ width: `${Math.min(100, Math.round((stage / Math.max(1, totalStages)) * 100))}%` }}
                />
              </div>
              <pre
                ref={logBoxRef}
                className="mono"
                style={{
                  margin: 0,
                  padding: '9px 11px',
                  borderRadius: 8,
                  background: '#0b1220',
                  color: '#e2e8f0',
                  fontSize: 11,
                  lineHeight: 1.55,
                  maxHeight: 150,
                  overflowY: 'auto',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                }}
              >
                {maskFreeTextIpsAndPorts(logs.join('\n'), masked) || '...'}
              </pre>
            </div>
          )}
        </div>

        <div className="gh-modal-footer">
          <button type="button" className="btn btn-sm" disabled={deploying} onClick={onClose}>
            {deployed ? bi('完成并返回保存专线', 'Done') : bi('取消', 'Cancel')}
          </button>
          {!deployed && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={deploying}
              onClick={() => void runDeploy()}
            >
              <Rocket size={12} />
              {deploying ? bi('全自动部署中…', 'Deploying…') : bi('开始一键部署跳板', 'Deploy Jump Proxy')}
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
