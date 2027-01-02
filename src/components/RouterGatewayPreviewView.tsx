import {
  Clock,
  Cpu,
  Lock,
  Network,
  Router,
  ShieldCheck,
  Smartphone,
  Wifi,
} from 'lucide-react'

export function RouterGatewayPreviewView({
  bi,
  onGoLines,
}: {
  bi: (zh: string, en: string) => string
  onGoLines: () => void
}) {
  const features = [
    {
      icon: <Wifi size={16} color="var(--gh-accent)" />,
      title: bi('按 Wi-Fi / 设备固定住宅 IP', 'Per-SSID & Device Fixed IP'),
      desc: bi(
        '把手机、iPad、Apple TV 或主力电脑划分到专属 Wi-Fi / VLAN，零客户端配置即可全屋共享固定住宅出口。',
        'Bind phones, tablets, or laptops to a dedicated Wi-Fi SSID / VLAN with zero per-device proxy setup.',
      ),
    },
    {
      icon: <Lock size={16} color="var(--gh-success-fg)" />,
      title: bi('路由级 REJECT 物理防漏', 'Router-Level REJECT Kill-Switch'),
      desc: bi(
        '出口发生漂移或断联时，在网关防火墙层直接 REJECT 拦截，绝不降级直连暴露家庭真实宽带 IP。',
        'On exit drift or outage, the gateway firewall enforces immediate REJECT with zero fallback to your ISP IP.',
      ),
    },
    {
      icon: <Clock size={16} color="var(--gh-accent)" />,
      title: bi('笔记本合盖休眠依然 7×24 守护', '24/7 Through Laptop Sleep'),
      desc: bi(
        '独立无头 Rust 守护进程 anchor-gatewayd 常驻路由器或 NAS（< 15 MB 内存），电脑关机也不中断。',
        'Headless Rust daemon anchor-gatewayd stays alive on your router or NAS (< 15 MB RAM) while laptops sleep.',
      ),
    },
    {
      icon: <ShieldCheck size={16} color="var(--gh-success-fg)" />,
      title: bi('桌面端加密 TLS 一键交接', 'Encrypted TLS Desktop Handover'),
      desc: bi(
        '在桌面 AnchorIP Studio 一键把专线所有权安全交给路由器节点，双向确认、随时急停与无损交还。',
        'Explicitly hand off line ownership from Desktop to the router over pinned TLS with instant panic pause.',
      ),
    },
  ]

  return (
    <div className="stack" style={{ gap: 14, minWidth: 0 }}>
      <section className="gh-box" style={{ minWidth: 0 }}>
        <div className="gh-box-header" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <h3 className="gh-box-title">
              <Router size={15} color="var(--gh-accent)" />
              {bi('路由器与常驻家庭网关（anchor-gatewayd）', 'Router & Always-On Home Gateway (anchor-gatewayd)')}
            </h3>
            <span className="pill pill-info">{bi('v1.4 即将推出', 'Coming in v1.4')}</span>
          </div>
          <span className="gh-label">
            {bi('华硕 Merlin · OpenWrt · Linux NAS', 'ASUS Merlin · OpenWrt · Linux NAS')}
          </span>
        </div>

        <div className="gh-box-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div
            style={{
              padding: '14px 16px',
              borderRadius: 10,
              background: 'var(--gh-subtle)',
              border: '1px solid var(--gh-border)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
              flexWrap: 'wrap',
            }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4, flex: '1 1 280px', minWidth: 0 }}>
              <strong style={{ fontSize: 14 }}>
                {bi(
                  '把固定住宅 IP 护盾下沉到华硕路由器 / 软路由，手机和电脑合盖也能全天候防关联。',
                  'Move your fixed residential IP Kill-Switch onto your ASUS router, OpenWrt box, or Linux NAS.',
                )}
              </strong>
              <span className="muted" style={{ fontSize: 12, lineHeight: 1.55 }}>
                {bi(
                  'v1.4 延续零代理隧道内核净室铁律：只实现标准 RFC 1928 SOCKS5 / RFC 9110 HTTP CONNECT 本地链式转发，不含任何加密隧道协议或虚拟网卡驱动。目前正在进行 72 小时双架构稳定性与物理回滚验收。',
                  'Built on the same clean-room architecture (standard SOCKS5 / HTTP CONNECT chaining only, zero VPN cores). Currently undergoing 72-hour endurance and power-loss recovery validation.',
                )}
              </span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
              <span className="pill">
                <Cpu size={11} style={{ marginRight: 4 }} />
                x86_64 / ARM64
              </span>
              <span className="pill pill-ok">
                <Network size={11} style={{ marginRight: 4 }} />
                &lt; 15 MB RAM
              </span>
            </div>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
              gap: 10,
            }}
          >
            {features.map((f, idx) => (
              <div
                key={idx}
                style={{
                  padding: '13px 14px',
                  borderRadius: 10,
                  background: 'var(--gh-canvas)',
                  border: '1px solid var(--gh-border)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                  minWidth: 0,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  {f.icon}
                  <strong style={{ fontSize: 13 }}>{f.title}</strong>
                </div>
                <span className="muted" style={{ fontSize: 12, lineHeight: 1.55 }}>
                  {f.desc}
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Current v1.3.5 alternative */}
      <section className="gh-box" style={{ borderColor: 'var(--gh-success-border)' }}>
        <div className="gh-box-body" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flex: '1 1 260px', minWidth: 0 }}>
            <Smartphone size={18} color="var(--gh-success-fg)" style={{ flexShrink: 0 }} />
            <div style={{ minWidth: 0 }}>
              <div style={{ fontWeight: 700, fontSize: 13 }}>
                {bi('v1.3.5 现已可用：手机 / 平板局域网扫码共享', 'Available Today in v1.3.5: Mobile QR LAN Share')}
              </div>
              <div className="muted" style={{ fontSize: 12 }}>
                {bi(
                  '无需等待路由器版！现在就可以在「固定 IP 池」为任意专线开启带独立账密的局域网共享，手机扫码即可共用电脑的固定住宅 IP。',
                  'Share any desktop fixed IP line over your local Wi-Fi with per-line credentials and QR code right now.',
                )}
              </div>
            </div>
          </div>
          <button type="button" className="btn btn-emerald btn-sm" onClick={onGoLines}>
            {bi('前往固定 IP 池开启共享 →', 'Open Fixed IP Pool →')}
          </button>
        </div>
      </section>
    </div>
  )
}
