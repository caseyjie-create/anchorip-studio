import type { ReactNode } from 'react'
import type { BrowserKind, WorkspaceKind } from '../types'

export type PresetCategoryId = 'ai' | 'ecommerce' | 'social' | 'finance'

export interface WorkspacePreset {
  id: string
  category: PresetCategoryId
  nameZh: string
  nameEn: string
  descZh: string
  descEn: string
  kind: WorkspaceKind
  defaultBrowser?: BrowserKind
  startupUrls: string[]
  pacDomains: string[]
  brandBg: string
  brandFg: string
}

export const PRESET_CATEGORIES: { id: PresetCategoryId; zh: string; en: string }[] = [
  { id: 'ai', zh: 'AI 开发与工具', en: 'AI & Dev' },
  { id: 'ecommerce', zh: '跨境电商', en: 'E-Commerce' },
  { id: 'social', zh: '海外社媒', en: 'Social & Media' },
  { id: 'finance', zh: '金融与收款', en: 'Finance & Pay' },
]

export const WORKSPACE_PRESETS: WorkspacePreset[] = [
  // AI & Dev
  {
    id: 'claude-web',
    category: 'ai',
    nameZh: 'Claude 网页工作空间',
    nameEn: 'Claude Web',
    descZh: '独立浏览器隔离 Cookie 与美国住宅出口',
    descEn: 'Isolated browser for claude.ai',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://claude.ai'],
    pacDomains: ['claude.ai', 'anthropic.com'],
    brandBg: '#D97757',
    brandFg: '#FFFFFF',
  },
  {
    id: 'claude-code',
    category: 'ai',
    nameZh: 'Claude Code 终端',
    nameEn: 'Claude Code CLI',
    descZh: '自动注入固定 IP 环境变量，子进程 100% 继承',
    descEn: 'Terminal with auto-injected fixed IP env',
    kind: 'terminal',
    startupUrls: [],
    pacDomains: ['api.anthropic.com'],
    brandBg: '#C6613F',
    brandFg: '#FFFFFF',
  },
  {
    id: 'chatgpt',
    category: 'ai',
    nameZh: 'ChatGPT / Codex',
    nameEn: 'ChatGPT / Codex',
    descZh: '固定住宅出口防降智、防风控验证',
    descEn: 'Pinned residential exit for OpenAI',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://chatgpt.com'],
    pacDomains: ['chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com'],
    brandBg: '#10A37F',
    brandFg: '#FFFFFF',
  },
  {
    id: 'antigravity',
    category: 'ai',
    nameZh: 'Google Antigravity (反重力)',
    nameEn: 'Google Antigravity',
    descZh: '以固定专线启动反重力 IDE 及 language_server 子进程',
    descEn: 'Launch Antigravity IDE bound to fixed IP line',
    kind: 'app',
    startupUrls: [],
    pacDomains: ['antigravity.google', 'cloudcode-pa.googleapis.com', 'generativelanguage.googleapis.com'],
    brandBg: '#1A73E8',
    brandFg: '#FFFFFF',
  },
  {
    id: 'cursor',
    category: 'ai',
    nameZh: 'Cursor IDE',
    nameEn: 'Cursor IDE',
    descZh: '以固定专线启动 Cursor 及所有终端子进程',
    descEn: 'Launch Cursor bound to fixed IP line',
    kind: 'app',
    startupUrls: [],
    pacDomains: ['cursor.sh', 'cursor.com', 'api2.cursor.sh'],
    brandBg: '#111827',
    brandFg: '#FFFFFF',
  },
  {
    id: 'gemini',
    category: 'ai',
    nameZh: 'Google Gemini',
    nameEn: 'Google Gemini',
    descZh: '独立浏览器访问 Gemini 与 AI Studio',
    descEn: 'Isolated browser for Gemini & AI Studio',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://gemini.google.com', 'https://aistudio.google.com'],
    pacDomains: ['gemini.google.com', 'aistudio.google.com', 'generativelanguage.googleapis.com'],
    brandBg: '#4285F4',
    brandFg: '#FFFFFF',
  },
  {
    id: 'github',
    category: 'ai',
    nameZh: 'GitHub 开发环境',
    nameEn: 'GitHub Dev',
    descZh: '固定出口管理多组织仓库与发布',
    descEn: 'Pinned exit for GitHub workflows',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://github.com'],
    pacDomains: ['github.com'],
    brandBg: '#24292F',
    brandFg: '#FFFFFF',
  },
  // E-Commerce
  {
    id: 'amazon',
    category: 'ecommerce',
    nameZh: 'Amazon 卖家后台',
    nameEn: 'Amazon Seller',
    descZh: '店铺独立目录 + 严格防漂移熔断守护',
    descEn: 'Isolated Seller Central profile + IP lock',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://sellercentral.amazon.com'],
    pacDomains: ['sellercentral.amazon.com', 'amazon.com', 'advertising.amazon.com'],
    brandBg: '#FF9900',
    brandFg: '#111827',
  },
  {
    id: 'tiktok',
    category: 'ecommerce',
    nameZh: 'TikTok Shop 小店',
    nameEn: 'TikTok Shop',
    descZh: '固定原生双 ISP 出口防关联限流',
    descEn: 'Native residential ISP exit for TikTok',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://seller.tiktok.com'],
    pacDomains: ['tiktok.com', 'seller.tiktok.com', 'seller-us.tiktok.com', 'tiktokv.com'],
    brandBg: '#0F0F12',
    brandFg: '#FFFFFF',
  },
  {
    id: 'shopify',
    category: 'ecommerce',
    nameZh: 'Shopify 独立站',
    nameEn: 'Shopify Admin',
    descZh: '独立店铺后台与多地区预览',
    descEn: 'Isolated Shopify admin environment',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://admin.shopify.com'],
    pacDomains: ['shopify.com', 'myshopify.com'],
    brandBg: '#5E8E3E',
    brandFg: '#FFFFFF',
  },
  {
    id: 'shopee',
    category: 'ecommerce',
    nameZh: 'Shopee 虾皮卖家',
    nameEn: 'Shopee Seller',
    descZh: '东南亚本土店独立浏览器与固定 IP',
    descEn: 'Regional isolated profile for Shopee',
    kind: 'browser',
    defaultBrowser: 'edge',
    startupUrls: ['https://seller.shopee.com'],
    pacDomains: ['shopee.com'],
    brandBg: '#EE4D2D',
    brandFg: '#FFFFFF',
  },
  {
    id: 'etsy',
    category: 'ecommerce',
    nameZh: 'Etsy 手作店铺',
    nameEn: 'Etsy Shop',
    descZh: '高敏感店铺环境隔离与精确 IP 锁定',
    descEn: 'Strict IP lock profile for Etsy',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.etsy.com/your/shops/me/dashboard'],
    pacDomains: ['etsy.com'],
    brandBg: '#F1641E',
    brandFg: '#FFFFFF',
  },
  // Social & Media
  {
    id: 'x',
    category: 'social',
    nameZh: 'X (Twitter) 运营',
    nameEn: 'X (Twitter)',
    descZh: '固定住宅出口防账号异常锁定',
    descEn: 'Isolated X profile with pinned IP',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://x.com'],
    pacDomains: ['x.com', 'twitter.com'],
    brandBg: '#0F1419',
    brandFg: '#FFFFFF',
  },
  {
    id: 'youtube',
    category: 'social',
    nameZh: 'YouTube Studio',
    nameEn: 'YouTube Studio',
    descZh: '多频道独立目录与创作者后台',
    descEn: 'Isolated YouTube creator profile',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://studio.youtube.com'],
    pacDomains: ['youtube.com'],
    brandBg: '#FF0000',
    brandFg: '#FFFFFF',
  },
  {
    id: 'instagram',
    category: 'social',
    nameZh: 'Instagram 矩阵',
    nameEn: 'Instagram',
    descZh: '纯净住宅出口降低登录验证频次',
    descEn: 'Clean residential exit for Instagram',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.instagram.com'],
    pacDomains: ['instagram.com'],
    brandBg: 'linear-gradient(135deg,#F58529,#DD2A7B,#8134AF)',
    brandFg: '#FFFFFF',
  },
  {
    id: 'discord',
    category: 'social',
    nameZh: 'Discord 社群',
    nameEn: 'Discord',
    descZh: '固定出口多账号隔离防风控',
    descEn: 'Isolated Discord web workspace',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://discord.com/app'],
    pacDomains: ['discord.com'],
    brandBg: '#5865F2',
    brandFg: '#FFFFFF',
  },
  {
    id: 'telegram',
    category: 'social',
    nameZh: 'Telegram Web',
    nameEn: 'Telegram Web',
    descZh: '多号独立网页客户端与固定 IP',
    descEn: 'Isolated Telegram Web workspace',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://web.telegram.org'],
    pacDomains: ['telegram.org'],
    brandBg: '#26A5E4',
    brandFg: '#FFFFFF',
  },
  // Finance
  {
    id: 'stripe',
    category: 'finance',
    nameZh: 'Stripe 收款后台',
    nameEn: 'Stripe Dashboard',
    descZh: '高敏感收款账户，强烈建议开启精确 IP 锁定',
    descEn: 'High-sensitivity Stripe dashboard with Exact IP Lock',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://dashboard.stripe.com'],
    pacDomains: ['stripe.com'],
    brandBg: '#635BFF',
    brandFg: '#FFFFFF',
  },
  {
    id: 'paypal',
    category: 'finance',
    nameZh: 'PayPal 企业账户',
    nameEn: 'PayPal Business',
    descZh: '严格固定原生 IP 防异地风控限制',
    descEn: 'Strict pinned residential IP for PayPal',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.paypal.com'],
    pacDomains: ['paypal.com'],
    brandBg: '#003087',
    brandFg: '#FFFFFF',
  },
  // --- Expanded v1.3.6 Presets (17 -> 36) ---
  {
    id: 'windsurf',
    category: 'ai',
    nameZh: 'Windsurf IDE',
    nameEn: 'Windsurf IDE',
    descZh: '以固定专线启动 Windsurf AI 编程 IDE',
    descEn: 'Launch Windsurf IDE bound to fixed IP',
    kind: 'app',
    startupUrls: [],
    pacDomains: ['windsurf.com', 'codeium.com', 'codeiumdata.com'],
    brandBg: '#0EA5E9',
    brandFg: '#FFFFFF',
  },
  {
    id: 'zed',
    category: 'ai',
    nameZh: 'Zed 编辑器',
    nameEn: 'Zed Editor',
    descZh: '高性能 Zed 编辑器与 AI 助手固定出口',
    descEn: 'Launch Zed editor with pinned fixed IP',
    kind: 'app',
    startupUrls: [],
    pacDomains: ['zed.dev'],
    brandBg: '#084CCF',
    brandFg: '#FFFFFF',
  },
  {
    id: 'codex-cli',
    category: 'ai',
    nameZh: 'Codex CLI 终端',
    nameEn: 'Codex CLI',
    descZh: '注入固定 IP 与 NODE_USE_ENV_PROXY=1 启动 Codex',
    descEn: 'Terminal with fixed IP env for OpenAI Codex CLI',
    kind: 'terminal',
    startupUrls: [],
    pacDomains: ['openai.com', 'chatgpt.com'],
    brandBg: '#0F766E',
    brandFg: '#FFFFFF',
  },
  {
    id: 'opencode-cli',
    category: 'ai',
    nameZh: 'OpenCode CLI 终端',
    nameEn: 'OpenCode CLI',
    descZh: '自动附带 --standalone 避免本机守护进程绕过',
    descEn: 'Terminal for OpenCode with --standalone flag',
    kind: 'terminal',
    startupUrls: [],
    pacDomains: ['openrouter.ai', 'anthropic.com', 'openai.com'],
    brandBg: '#18181B',
    brandFg: '#FFFFFF',
  },
  {
    id: 'pi-cli',
    category: 'ai',
    nameZh: 'Pi Agent CLI 终端',
    nameEn: 'Pi Agent CLI',
    descZh: '自动注入 PI_PROXY_URL 与 NODE_USE_ENV_PROXY=1',
    descEn: 'Terminal with PI_PROXY_URL for Pi coding agent',
    kind: 'terminal',
    startupUrls: [],
    pacDomains: ['openrouter.ai', 'anthropic.com', 'openai.com'],
    brandBg: '#7C3AED',
    brandFg: '#FFFFFF',
  },
  {
    id: 'gemini-cli',
    category: 'ai',
    nameZh: 'Gemini CLI 终端',
    nameEn: 'Gemini CLI',
    descZh: '注入固定 IP 环境变量启动 Google Gemini CLI',
    descEn: 'Terminal with fixed IP env for Gemini CLI',
    kind: 'terminal',
    startupUrls: [],
    pacDomains: ['generativelanguage.googleapis.com', 'aistudio.google.com'],
    brandBg: '#4285F4',
    brandFg: '#FFFFFF',
  },
  {
    id: 'openrouter',
    category: 'ai',
    nameZh: 'OpenRouter 控制台',
    nameEn: 'OpenRouter',
    descZh: '固定出口管理多模型 API Key 与账单',
    descEn: 'Pinned workspace for OpenRouter API & billing',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://openrouter.ai'],
    pacDomains: ['openrouter.ai'],
    brandBg: '#4F46E5',
    brandFg: '#FFFFFF',
  },
  {
    id: 'perplexity',
    category: 'ai',
    nameZh: 'Perplexity AI',
    nameEn: 'Perplexity AI',
    descZh: '独立浏览器访问 Perplexity 搜索与 Pro',
    descEn: 'Isolated browser for Perplexity AI',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.perplexity.ai'],
    pacDomains: ['perplexity.ai', 'pplx.ai'],
    brandBg: '#1F2937',
    brandFg: '#22D3EE',
  },
  {
    id: 'huggingface',
    category: 'ai',
    nameZh: 'Hugging Face',
    nameEn: 'Hugging Face',
    descZh: '模型下载、Spaces 与 Access Token 管理',
    descEn: 'Isolated workspace for Hugging Face Hub',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://huggingface.co'],
    pacDomains: ['huggingface.co', 'hf.co', 'hf.space'],
    brandBg: '#FFD21E',
    brandFg: '#111827',
  },
  {
    id: 'wise',
    category: 'finance',
    nameZh: 'Wise 多币种账户',
    nameEn: 'Wise',
    descZh: '强烈建议开启精确 IP 锁定保护资金安全',
    descEn: 'Wise account with pinned residential IP',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://wise.com'],
    pacDomains: ['wise.com'],
    brandBg: '#9FE870',
    brandFg: '#163300',
  },
  {
    id: 'mercury',
    category: 'finance',
    nameZh: 'Mercury 美国银行',
    nameEn: 'Mercury Bank',
    descZh: '美国公司银行账户，固定原生住宅出口',
    descEn: 'US corporate banking pinned to static IP',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://app.mercury.com'],
    pacDomains: ['mercury.com'],
    brandBg: '#18181B',
    brandFg: '#FFFFFF',
  },
  {
    id: 'airwallex',
    category: 'finance',
    nameZh: 'Airwallex 空中云汇',
    nameEn: 'Airwallex',
    descZh: '跨境企业多币种收付款后台',
    descEn: 'Airwallex global treasury dashboard',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.airwallex.com'],
    pacDomains: ['airwallex.com'],
    brandBg: '#612FFF',
    brandFg: '#FFFFFF',
  },
  {
    id: 'ibkr',
    category: 'finance',
    nameZh: 'Interactive Brokers',
    nameEn: 'IBKR Portal',
    descZh: '盈透证券网页门户，严防异地登录风控',
    descEn: 'IBKR brokerage portal with fixed IP',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.interactivebrokers.com'],
    pacDomains: ['interactivebrokers.com', 'ibkr.com'],
    brandBg: '#DA2128',
    brandFg: '#FFFFFF',
  },
  {
    id: 'tradingview',
    category: 'finance',
    nameZh: 'TradingView',
    nameEn: 'TradingView',
    descZh: '固定出口访问实时图表与策略警报',
    descEn: 'Isolated workspace for TradingView charts',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.tradingview.com'],
    pacDomains: ['tradingview.com'],
    brandBg: '#131722',
    brandFg: '#FFFFFF',
  },
  {
    id: 'coinbase',
    category: 'finance',
    nameZh: 'Coinbase 交易所',
    nameEn: 'Coinbase',
    descZh: '合规交易所账户，推荐精确 IP 锁定',
    descEn: 'Coinbase exchange pinned to static IP',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.coinbase.com'],
    pacDomains: ['coinbase.com'],
    brandBg: '#0052FF',
    brandFg: '#FFFFFF',
  },
  {
    id: 'linkedin',
    category: 'social',
    nameZh: 'LinkedIn 领英',
    nameEn: 'LinkedIn',
    descZh: '外贸 B2B 与海外招聘矩阵固定出口',
    descEn: 'Isolated LinkedIn workspace for outreach',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.linkedin.com'],
    pacDomains: ['linkedin.com', 'licdn.com'],
    brandBg: '#0A66C2',
    brandFg: '#FFFFFF',
  },
  {
    id: 'reddit',
    category: 'social',
    nameZh: 'Reddit 社区',
    nameEn: 'Reddit',
    descZh: '纯净住宅 IP 避免发帖或养号风控',
    descEn: 'Clean residential exit for Reddit accounts',
    kind: 'browser',
    defaultBrowser: 'chrome',
    startupUrls: ['https://www.reddit.com'],
    pacDomains: ['reddit.com', 'redd.it', 'redditstatic.com'],
    brandBg: '#FF4500',
    brandFg: '#FFFFFF',
  },
]

export function getPresetById(id?: string | null): WorkspacePreset | undefined {
  if (!id) return undefined
  return WORKSPACE_PRESETS.find((p) => p.id === id)
}

/** Crisp embedded official-style brand SVG marks (zero external network fetches). */
export function BrandIcon({
  presetId,
  size = 20,
}: {
  presetId?: string | null
  size?: number
}) {
  const preset = getPresetById(presetId)
  const bg = preset?.brandBg ?? '#2457CB'
  const fg = preset?.brandFg ?? '#FFFFFF'

  const glyph = (): ReactNode => {
    switch (presetId) {
      case 'claude-web':
      case 'claude-code':
        // Anthropic / Claude iconic 8-ray starburst
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path
              d="M12 2.5L13.6 9.1L19.2 5.2L15.1 10.6L21.5 12L15.1 13.4L19.2 18.8L13.6 14.9L12 21.5L10.4 14.9L4.8 18.8L8.9 13.4L2.5 12L8.9 10.6L4.8 5.2L10.4 9.1L12 2.5Z"
              fill={fg}
            />
          </svg>
        )
      case 'chatgpt':
        // OpenAI hexagonal knot mark
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path
              d="M12 3.2c2.2 0 4.1 1.4 4.7 3.4 1.9.4 3.4 2.1 3.4 4.2 0 1.3-.6 2.5-1.5 3.3.2 2.1-1 4.1-3 4.8-1.1.4-2.3.3-3.3-.2-1.1 1.3-2.9 1.8-4.6 1.2-1.9-.6-3.2-2.4-3.2-4.4 0-.4.1-.8.2-1.2-1.6-1-2.4-2.9-1.9-4.8.5-1.9 2.2-3.2 4.1-3.3C7.9 4.4 9.8 3.2 12 3.2Z"
              stroke={fg}
              strokeWidth="1.9"
              strokeLinejoin="round"
            />
            <circle cx="12" cy="12" r="2.6" stroke={fg} strokeWidth="1.8" />
          </svg>
        )
      case 'cursor':
        // Cursor isometric cube + play facet
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M12 2.5L20.5 7.4V16.6L12 21.5L3.5 16.6V7.4L12 2.5Z" stroke={fg} strokeWidth="1.8" />
            <path d="M12 2.5L20.5 7.4L12 12.2L3.5 7.4L12 2.5Z" fill={fg} fillOpacity="0.28" />
            <path d="M12 12.2V21.5L20.5 16.6V7.4L12 12.2Z" fill={fg} fillOpacity="0.85" />
          </svg>
        )
      case 'antigravity':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M12 3.2L19.6 18.8H15.8L12 10.6L8.2 18.8H4.4L12 3.2Z" fill={fg} />
            <circle cx="12" cy="18.2" r="2.1" fill={fg} fillOpacity="0.88" />
          </svg>
        )
      case 'gemini':
        // Google Gemini 4-point sparkle
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path
              d="M12 2C12.8 7.6 16.4 11.2 22 12C16.4 12.8 12.8 16.4 12 22C11.2 16.4 7.6 12.8 2 12C7.6 11.2 11.2 7.6 12 2Z"
              fill={fg}
            />
          </svg>
        )
      case 'github':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill={fg}>
            <path d="M12 2C6.48 2 2 6.58 2 12.23c0 4.52 2.87 8.35 6.84 9.7.5.1.68-.22.68-.49 0-.24-.01-.88-.01-1.72-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.5-1.11-1.5-.91-.64.07-.62.07-.62 1 .07 1.53 1.05 1.53 1.05.89 1.56 2.34 1.11 2.91.85.09-.66.35-1.11.63-1.37-2.22-.26-4.56-1.14-4.56-5.07 0-1.12.39-2.03 1.03-2.75-.1-.26-.45-1.3.1-2.71 0 0 .84-.28 2.75 1.05A9.35 9.35 0 0 1 12 6.84c.85 0 1.71.12 2.51.35 1.91-1.33 2.75-1.05 2.75-1.05.55 1.41.2 2.45.1 2.71.64.72 1.03 1.63 1.03 2.75 0 3.94-2.34 4.81-4.57 5.06.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.82 0 .27.18.6.69.49A10.24 10.24 0 0 0 22 12.23C22 6.58 17.52 2 12 2Z" />
          </svg>
        )
      case 'amazon':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <text x="12" y="13.5" textAnchor="middle" fill={fg} fontSize="12" fontWeight="800" fontFamily="sans-serif">a</text>
            <path d="M4.5 16.5C8.5 19.6 15 19.6 19.2 16.6" stroke={fg} strokeWidth="2" strokeLinecap="round" />
            <path d="M17.5 15.6L20 16.3L18.8 18.6" stroke={fg} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        )
      case 'tiktok':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M15.2 4.5v9.8a4.2 4.2 0 1 1-3.3-4.1" stroke="#25F4EE" strokeWidth="2.2" strokeLinecap="round" transform="translate(-0.7,-0.5)" />
            <path d="M15.2 4.5v9.8a4.2 4.2 0 1 1-3.3-4.1" stroke="#FE2C55" strokeWidth="2.2" strokeLinecap="round" transform="translate(0.7,0.5)" />
            <path d="M15.2 4.5c.6 2 2.2 3.3 4.3 3.5M15.2 4.5v9.8a4.2 4.2 0 1 1-3.3-4.1" stroke="#FFFFFF" strokeWidth="2.1" strokeLinecap="round" />
          </svg>
        )
      case 'shopify':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M6.5 8L17.5 8L19 20H5L6.5 8Z" stroke={fg} strokeWidth="1.8" strokeLinejoin="round" />
            <path d="M9.5 8V6.2a2.5 2.5 0 0 1 5 0V8" stroke={fg} strokeWidth="1.8" />
            <text x="12" y="16.8" textAnchor="middle" fill={fg} fontSize="8.5" fontWeight="800" fontFamily="sans-serif">S</text>
          </svg>
        )
      case 'shopee':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M5.5 8.5H18.5L17.6 19.5H6.4L5.5 8.5Z" stroke={fg} strokeWidth="1.8" strokeLinejoin="round" />
            <path d="M9.2 8.5C9.2 6.2 10.4 4.8 12 4.8C13.6 4.8 14.8 6.2 14.8 8.5" stroke={fg} strokeWidth="1.8" />
            <path d="M14 12.2c-.5-.6-1.3-.9-2.1-.9-1.1 0-1.9.6-1.9 1.4 0 1.8 4 1.1 4 3 0 1-.9 1.7-2.2 1.7-1 0-1.8-.4-2.3-1" stroke={fg} strokeWidth="1.7" strokeLinecap="round" />
          </svg>
        )
      case 'etsy':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <text x="12" y="16.5" textAnchor="middle" fill={fg} fontSize="14" fontWeight="700" fontFamily="Georgia, serif">E</text>
          </svg>
        )
      case 'x':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill={fg}>
            <path d="M18.2 3.5h2.9l-6.4 7.3L22 20.5h-5.8l-4.5-6-5.2 6H3.6l6.8-7.8L3 3.5h6l4.1 5.5 5.1-5.5Zm-1 15.3h1.6L8 5.1H6.3l10.9 13.7Z" />
          </svg>
        )
      case 'youtube':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <rect x="3" y="6" width="18" height="12" rx="3.5" stroke={fg} strokeWidth="1.8" />
            <path d="M10.2 9.4L15.4 12L10.2 14.6V9.4Z" fill={fg} />
          </svg>
        )
      case 'instagram':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <rect x="4" y="4" width="16" height="16" rx="4.5" stroke={fg} strokeWidth="1.9" />
            <circle cx="12" cy="12" r="3.6" stroke={fg} strokeWidth="1.9" />
            <circle cx="16.8" cy="7.2" r="1.1" fill={fg} />
          </svg>
        )
      case 'discord':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M7.5 6.8C9 6.2 10.5 6 12 6s3 .2 4.5.8l1.6 1.5c1.1 2.4 1.4 5.2 1 8.1-1.3 1-2.8 1.6-4.3 2l-.9-1.5c-.6.2-1.2.3-1.9.3s-1.3-.1-1.9-.3l-.9 1.5c-1.5-.4-3-1-4.3-2-.4-2.9-.1-5.7 1-8.1l1.6-1.5Z" stroke={fg} strokeWidth="1.7" strokeLinejoin="round" />
            <circle cx="9.5" cy="12.5" r="1.2" fill={fg} />
            <circle cx="14.5" cy="12.5" r="1.2" fill={fg} />
          </svg>
        )
      case 'telegram':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M20.5 4.8L3.7 11.4c-.7.3-.7 1.2 0 1.4l4.1 1.4 1.6 4.8c.2.6 1 .7 1.4.2l2.3-2.5 4.2 3.1c.6.4 1.4.1 1.6-.6l2.5-13.4c.1-.7-.5-1.3-1.1-1Z" fill={fg} />
          </svg>
        )
      case 'stripe':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M15.4 8.3c-.8-.5-1.8-.8-3-.8-1.9 0-3.2.9-3.2 2.3 0 2.9 6.4 2 6.4 5.8 0 2.3-1.9 3.7-4.7 3.7-1.7 0-3.2-.5-4.3-1.2" stroke={fg} strokeWidth="2.4" strokeLinecap="round" />
          </svg>
        )
      case 'paypal':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M7.5 18.5L9.6 6.5h4.8c2.2 0 3.6 1.1 3.2 3.2-.4 2.3-2 3.4-4.4 3.4h-2l-.9 5.4H7.5Z" stroke={fg} strokeWidth="2" strokeLinejoin="round" />
          </svg>
        )
      case 'windsurf':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M4 15.5c2.5-3.2 5.2-4.8 8-4.8 2.1 0 4 .9 6.2 2.6M4 11c2.5-3.2 5.2-4.8 8-4.8 2.4 0 4.6 1.1 7 3.2M6 18.8c2.1-2 4.3-3 6.6-3 1.9 0 3.7.8 5.4 2.2" stroke={fg} strokeWidth="2" strokeLinecap="round" />
          </svg>
        )
      case 'zed':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M5.5 6.5h13L7 17.5h11.5" stroke={fg} strokeWidth="2.3" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        )
      case 'codex-cli':
      case 'opencode-cli':
      case 'pi-cli':
      case 'gemini-cli':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M5 7l5 5-5 5M12.5 17H19" stroke={fg} strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        )
      case 'openrouter':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M4 12h6l3-5h7M10 12l3 5h7" stroke={fg} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            <circle cx="20" cy="7" r="1.6" fill={fg} />
            <circle cx="20" cy="17" r="1.6" fill={fg} />
          </svg>
        )
      case 'tradingview':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M4 16l5-6 4 3 7-7" stroke={fg} strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        )
      case 'ibkr':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M8 17.5L12.5 6l4.5 11.5H8Z" fill={fg} />
          </svg>
        )
      case 'coinbase':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M16.5 9.2A5.5 5.5 0 1 0 16.5 14.8" stroke={fg} strokeWidth="2.6" strokeLinecap="round" />
          </svg>
        )
      case 'wise':
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <path d="M6 6.5h12L14 12l3 5.5H6.5l5-5.5L8 9.2" stroke={fg} strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        )
      default:
        // AnchorIP signature anchor mark
        return (
          <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
            <circle cx="12" cy="5.5" r="2.2" stroke={fg} strokeWidth="2" />
            <path d="M12 7.7V19.5M8 11H16M5.5 14.5C5.5 17.8 8.4 20 12 20C15.6 20 18.5 17.8 18.5 14.5" stroke={fg} strokeWidth="2" strokeLinecap="round" />
          </svg>
        )
    }
  }

  return (
    <span
      style={{
        width: size + 14,
        height: size + 14,
        borderRadius: 10,
        background: bg,
        display: 'inline-grid',
        placeItems: 'center',
        flexShrink: 0,
        boxShadow: '0 2px 6px rgba(15, 23, 42, 0.12)',
      }}
    >
      {glyph()}
    </span>
  )
}
