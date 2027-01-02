export type SitePresetCategory = 'ai' | 'ecommerce' | 'social' | 'finance' | 'devcloud'

export interface SiteRoutingPreset {
  id: string
  category: SitePresetCategory
  nameZh: string
  nameEn: string
  descZh: string
  descEn: string
  /** Optional presetId in BrandIcon for rich official SVG icon, else renders crisp monogram badge */
  iconId?: string
  badgeBg: string
  badgeFg: string
  shortCode: string
  domains: string[]
}

export const SITE_PRESET_CATEGORIES: { id: SitePresetCategory; zh: string; en: string }[] = [
  { id: 'ai', zh: 'AI 与大模型', en: 'AI & LLMs' },
  { id: 'ecommerce', zh: '跨境电商', en: 'E-Commerce' },
  { id: 'social', zh: '海外社媒', en: 'Social & Media' },
  { id: 'finance', zh: '金融与收款', en: 'Finance & Pay' },
  { id: 'devcloud', zh: '开发与云办公', en: 'Dev & Cloud' },
]

export const SITE_ROUTING_PRESETS: SiteRoutingPreset[] = [
  // AI & LLMs (9)
  {
    id: 'site-chatgpt',
    category: 'ai',
    nameZh: 'ChatGPT / OpenAI',
    nameEn: 'ChatGPT / OpenAI',
    descZh: '网页对话、Codex 与 API 整套固定出口',
    descEn: 'ChatGPT web, auth & OpenAI API',
    iconId: 'chatgpt',
    badgeBg: '#10A37F',
    badgeFg: '#FFFFFF',
    shortCode: 'GPT',
    domains: [
      'chatgpt.com',
      'openai.com',
      'oaistatic.com',
      'oaiusercontent.com',
      'oaistatsig.com',
      'sora.com',
      'chat.com',
    ],
  },
  {
    id: 'site-claude',
    category: 'ai',
    nameZh: 'Claude / Anthropic',
    nameEn: 'Claude / Anthropic',
    descZh: '网页、Console、Artifacts 与官方 IP 段全覆盖',
    descEn: 'Claude web, platform, CLI & official IPv4 CIDRs',
    iconId: 'claude-web',
    badgeBg: '#D97757',
    badgeFg: '#FFFFFF',
    shortCode: 'CL',
    domains: [
      'claude.ai',
      'claude.com',
      'anthropic.com',
      'claudeusercontent.com',
      '160.79.104.0/23',
      '153.61.224.0/22',
    ],
  },
  {
    id: 'site-gemini',
    category: 'ai',
    nameZh: 'Google Gemini / AI Studio',
    nameEn: 'Google Gemini / AI Studio',
    descZh: 'Gemini、AI Studio、NotebookLM 与 API 全套',
    descEn: 'Gemini, AI Studio, NotebookLM & API',
    iconId: 'gemini',
    badgeBg: '#4285F4',
    badgeFg: '#FFFFFF',
    shortCode: 'GM',
    domains: [
      'gemini.google.com',
      'aistudio.google.com',
      'generativelanguage.googleapis.com',
      'alkalimakersuite-pa.clients6.googleapis.com',
      'notebooklm.google.com',
      'deepmind.google',
      'labs.google',
    ],
  },
  {
    id: 'site-antigravity',
    category: 'ai',
    nameZh: 'Google Antigravity (反重力)',
    nameEn: 'Google Antigravity IDE',
    descZh: '反重力 AI IDE、账号登录与云端代码补全通道',
    descEn: 'Google Antigravity IDE, auth & Cloud Code APIs',
    iconId: 'antigravity',
    badgeBg: '#1A73E8',
    badgeFg: '#FFFFFF',
    shortCode: 'AG',
    domains: [
      'antigravity.google',
      'antigravity-unleash.goog',
      'cloudcode-pa.googleapis.com',
      'daily-cloudcode-pa.sandbox.googleapis.com',
      'generativelanguage.googleapis.com',
      'alkalimakersuite-pa.clients6.googleapis.com',
      'aistudio.google.com',
      'deepmind.google',
    ],
  },
  {
    id: 'site-cursor',
    category: 'ai',
    nameZh: 'Cursor IDE',
    nameEn: 'Cursor IDE',
    descZh: 'Cursor 账号、补全、CDN 与插件市场全覆盖',
    descEn: 'Cursor IDE, completions, CDN & marketplace',
    iconId: 'cursor',
    badgeBg: '#111827',
    badgeFg: '#FFFFFF',
    shortCode: 'CR',
    domains: ['cursor.sh', 'cursor.com', 'cursor-cdn.com', 'cursorapi.com'],
  },
  {
    id: 'site-github',
    category: 'ai',
    nameZh: 'GitHub & Copilot',
    nameEn: 'GitHub & Copilot',
    descZh: '代码仓库、资源域与 Copilot 补全服务',
    descEn: 'GitHub repos, assets & Copilot proxy',
    iconId: 'github',
    badgeBg: '#24292F',
    badgeFg: '#FFFFFF',
    shortCode: 'GH',
    domains: [
      'github.com',
      'githubcopilot.com',
      'githubusercontent.com',
      'githubassets.com',
      'github.dev',
    ],
  },
  {
    id: 'site-perplexity',
    category: 'ai',
    nameZh: 'Perplexity AI',
    nameEn: 'Perplexity AI',
    descZh: 'AI 搜索与 Pro 账号固定访问',
    descEn: 'Perplexity AI search & Pro',
    badgeBg: '#1F7A8C',
    badgeFg: '#FFFFFF',
    shortCode: 'PX',
    domains: ['perplexity.ai', 'pplx.ai'],
  },
  {
    id: 'site-grok',
    category: 'ai',
    nameZh: 'Grok (xAI)',
    nameEn: 'Grok (xAI)',
    descZh: 'Grok 对话与 xAI 控制台接口',
    descEn: 'Grok web & xAI API',
    badgeBg: '#18181B',
    badgeFg: '#FFFFFF',
    shortCode: 'GK',
    domains: ['grok.com', 'x.ai'],
  },
  {
    id: 'site-midjourney',
    category: 'ai',
    nameZh: 'Midjourney',
    nameEn: 'Midjourney',
    descZh: '网页绘图、CDN 图床与账号订阅管理',
    descEn: 'Midjourney web, CDN & account',
    badgeBg: '#312E81',
    badgeFg: '#FFFFFF',
    shortCode: 'MJ',
    domains: ['midjourney.com', 'mjcdn.net'],
  },
  {
    id: 'site-huggingface',
    category: 'ai',
    nameZh: 'Hugging Face',
    nameEn: 'Hugging Face',
    descZh: '开源模型库、Spaces 与数据集',
    descEn: 'Models, Spaces & datasets',
    badgeBg: '#F59E0B',
    badgeFg: '#111827',
    shortCode: 'HF',
    domains: ['huggingface.co', 'hf.co', 'hf.space'],
  },

  // E-Commerce (9)
  {
    id: 'site-amazon',
    category: 'ecommerce',
    nameZh: 'Amazon 卖家中心',
    nameEn: 'Amazon Seller Central',
    descZh: '北美/欧洲/日本卖家后台、主站与广告全覆盖',
    descEn: 'US/EU/JP Seller Central, storefront & Ads',
    iconId: 'amazon',
    badgeBg: '#FF9900',
    badgeFg: '#111827',
    shortCode: 'AZ',
    domains: [
      'amazon.com',
      'amazon.co.uk',
      'amazon.de',
      'amazon.co.jp',
      'amazon.ca',
      'media-amazon.com',
    ],
  },
  {
    id: 'site-tiktok',
    category: 'ecommerce',
    nameZh: 'TikTok & 小店后台',
    nameEn: 'TikTok & TikTok Shop',
    descZh: '美区/跨境小店、直播与媒体 CDN 整套防拆流',
    descEn: 'TikTok Shop Seller, web & CDN bundle',
    iconId: 'tiktok',
    badgeBg: '#0F0F12',
    badgeFg: '#FFFFFF',
    shortCode: 'TT',
    domains: [
      'tiktok.com',
      'tiktokv.com',
      'tiktokv.us',
      'tiktokcdn.com',
      'tiktokcdn-us.com',
      'ttwstatic.com',
      'byteoversea.com',
    ],
  },
  {
    id: 'site-shopify',
    category: 'ecommerce',
    nameZh: 'Shopify 独立站',
    nameEn: 'Shopify Admin',
    descZh: '独立站商家后台、店铺域与 Shop Pay',
    descEn: 'Shopify Admin, CDN & Shop Pay',
    iconId: 'shopify',
    badgeBg: '#5E8E3E',
    badgeFg: '#FFFFFF',
    shortCode: 'SH',
    domains: ['shopify.com', 'myshopify.com', 'shopifycdn.com', 'shop.app'],
  },
  {
    id: 'site-shopee',
    category: 'ecommerce',
    nameZh: 'Shopee 虾皮卖家',
    nameEn: 'Shopee Seller',
    descZh: '东南亚/台湾/巴西多站点卖家后台全覆盖',
    descEn: 'Shopee SEA/TW/BR Seller Centers',
    iconId: 'shopee',
    badgeBg: '#EE4D2D',
    badgeFg: '#FFFFFF',
    shortCode: 'SP',
    domains: [
      'shopee.com',
      'shopee.sg',
      'shopee.com.my',
      'shopee.co.th',
      'shopee.vn',
      'shopee.ph',
      'shopee.tw',
      'shopee.com.br',
      'shopeemobile.com',
    ],
  },
  {
    id: 'site-etsy',
    category: 'ecommerce',
    nameZh: 'Etsy 店铺',
    nameEn: 'Etsy Shop',
    descZh: '高敏感手作电商店铺与静态资源',
    descEn: 'Etsy Seller Dashboard & assets',
    iconId: 'etsy',
    badgeBg: '#F1641E',
    badgeFg: '#FFFFFF',
    shortCode: 'ET',
    domains: ['etsy.com', 'etsystatic.com'],
  },
  {
    id: 'site-ebay',
    category: 'ecommerce',
    nameZh: 'eBay 卖家后台',
    nameEn: 'eBay Seller',
    descZh: 'eBay 账号登录、卖家中心与图床',
    descEn: 'eBay sign-in, Seller Hub & assets',
    badgeBg: '#0064D2',
    badgeFg: '#FFFFFF',
    shortCode: 'EB',
    domains: ['ebay.com', 'ebaystatic.com', 'ebayimg.com'],
  },
  {
    id: 'site-temu',
    category: 'ecommerce',
    nameZh: 'Temu 卖家中心',
    nameEn: 'Temu Seller',
    descZh: 'Temu 跨境商家端、主站与图床',
    descEn: 'Temu seller, storefront & CDN',
    badgeBg: '#FB7701',
    badgeFg: '#FFFFFF',
    shortCode: 'TM',
    domains: ['temu.com', 'seller.kuajingmaihuo.com', 'kwcdn.com'],
  },
  {
    id: 'site-walmart',
    category: 'ecommerce',
    nameZh: 'Walmart 卖家中心',
    nameEn: 'Walmart Seller',
    descZh: '沃尔玛美国站商家后台与资源域',
    descEn: 'Walmart Seller Center & media',
    badgeBg: '#0071CE',
    badgeFg: '#FFFFFF',
    shortCode: 'WM',
    domains: ['walmart.com', 'walmartimages.com'],
  },
  {
    id: 'site-aliexpress',
    category: 'ecommerce',
    nameZh: 'AliExpress / SHEIN',
    nameEn: 'AliExpress / SHEIN',
    descZh: '速卖通与 SHEIN 跨境站',
    descEn: 'AliExpress & SHEIN portals',
    badgeBg: '#E43225',
    badgeFg: '#FFFFFF',
    shortCode: 'AE',
    domains: ['aliexpress.com', 'shein.com'],
  },

  // Social & Media (8)
  {
    id: 'site-x',
    category: 'social',
    nameZh: 'X (Twitter)',
    nameEn: 'X (Twitter)',
    descZh: '主站、短链、媒体资源与广告后台',
    descEn: 'X web, t.co, media & ads',
    iconId: 'x',
    badgeBg: '#0F1419',
    badgeFg: '#FFFFFF',
    shortCode: 'X',
    domains: ['x.com', 'twitter.com', 'twimg.com', 't.co'],
  },
  {
    id: 'site-youtube',
    category: 'social',
    nameZh: 'YouTube & Studio',
    nameEn: 'YouTube & Studio',
    descZh: '频道创作者后台、封面与视频流',
    descEn: 'YouTube Studio & playback',
    iconId: 'youtube',
    badgeBg: '#FF0000',
    badgeFg: '#FFFFFF',
    shortCode: 'YT',
    domains: ['youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com', 'ggpht.com'],
  },
  {
    id: 'site-instagram',
    category: 'social',
    nameZh: 'Instagram',
    nameEn: 'Instagram',
    descZh: 'IG 社媒运营与图床资源',
    descEn: 'Instagram web & CDN',
    iconId: 'instagram',
    badgeBg: '#E1306C',
    badgeFg: '#FFFFFF',
    shortCode: 'IG',
    domains: ['instagram.com', 'cdninstagram.com', 'ig.me'],
  },
  {
    id: 'site-facebook',
    category: 'social',
    nameZh: 'Facebook & Meta 广告',
    nameEn: 'Facebook & Meta Ads',
    descZh: 'FB 主站、BM 商务管理、Meta 与图床',
    descEn: 'Facebook, Business Manager, Meta & CDN',
    badgeBg: '#1877F2',
    badgeFg: '#FFFFFF',
    shortCode: 'FB',
    domains: ['facebook.com', 'fb.com', 'fbcdn.net', 'meta.com'],
  },
  {
    id: 'site-reddit',
    category: 'social',
    nameZh: 'Reddit',
    nameEn: 'Reddit',
    descZh: '社区发帖、媒体图床防静默限流',
    descEn: 'Reddit web & media',
    badgeBg: '#FF4500',
    badgeFg: '#FFFFFF',
    shortCode: 'RD',
    domains: ['reddit.com', 'redd.it', 'redditstatic.com', 'redditmedia.com'],
  },
  {
    id: 'site-linkedin',
    category: 'social',
    nameZh: 'LinkedIn 领英',
    nameEn: 'LinkedIn',
    descZh: '外贸客户开发、职场主页与媒体',
    descEn: 'LinkedIn B2B & media',
    badgeBg: '#0A66C2',
    badgeFg: '#FFFFFF',
    shortCode: 'IN',
    domains: ['linkedin.com', 'licdn.com'],
  },
  {
    id: 'site-discord',
    category: 'social',
    nameZh: 'Discord',
    nameEn: 'Discord',
    descZh: '网页社群、语音网关与附件 CDN',
    descEn: 'Discord web, gateway & media',
    iconId: 'discord',
    badgeBg: '#5865F2',
    badgeFg: '#FFFFFF',
    shortCode: 'DC',
    domains: ['discord.com', 'discordapp.com', 'discord.gg', 'discordapp.net', 'discord.media'],
  },
  {
    id: 'site-telegram',
    category: 'social',
    nameZh: 'Telegram Web',
    nameEn: 'Telegram Web',
    descZh: '网页版 Telegram 与短链媒体',
    descEn: 'Telegram Web & t.me links',
    iconId: 'telegram',
    badgeBg: '#26A5E4',
    badgeFg: '#FFFFFF',
    shortCode: 'TG',
    domains: ['telegram.org', 't.me', 'tdesktop.com', 'telesco.pe'],
  },

  // Finance & Pay (6)
  {
    id: 'site-stripe',
    category: 'finance',
    nameZh: 'Stripe 收款后台',
    nameEn: 'Stripe Dashboard',
    descZh: '高敏收款后台、结算组件与 API 全覆盖',
    descEn: 'Stripe Dashboard, Elements CDN & API',
    iconId: 'stripe',
    badgeBg: '#635BFF',
    badgeFg: '#FFFFFF',
    shortCode: 'ST',
    domains: ['stripe.com', 'stripecdn.com', 'stripe.network'],
  },
  {
    id: 'site-paypal',
    category: 'finance',
    nameZh: 'PayPal 贝宝',
    nameEn: 'PayPal',
    descZh: '跨境收付款与风控登录固定 IP',
    descEn: 'PayPal account & assets',
    iconId: 'paypal',
    badgeBg: '#003087',
    badgeFg: '#FFFFFF',
    shortCode: 'PP',
    domains: ['paypal.com', 'paypalobjects.com', 'paypal.me'],
  },
  {
    id: 'site-wise',
    category: 'finance',
    nameZh: 'Wise 跨境汇款',
    nameEn: 'Wise',
    descZh: '多币种海外账户与转账',
    descEn: 'Wise multi-currency account',
    iconId: 'wise',
    badgeBg: '#9FE870',
    badgeFg: '#163300',
    shortCode: 'WS',
    domains: ['wise.com', 'transferwise.com'],
  },
  {
    id: 'site-payoneer',
    category: 'finance',
    nameZh: 'Payoneer 派安盈',
    nameEn: 'Payoneer',
    descZh: '跨境电商平台收款结算账户',
    descEn: 'Payoneer cross-border account',
    badgeBg: '#FF4800',
    badgeFg: '#FFFFFF',
    shortCode: 'PO',
    domains: ['payoneer.com'],
  },
  {
    id: 'site-airwallex',
    category: 'finance',
    nameZh: 'Airwallex 空中云汇',
    nameEn: 'Airwallex',
    descZh: '企业全球收单与多币种卡',
    descEn: 'Airwallex business account',
    badgeBg: '#612FFF',
    badgeFg: '#FFFFFF',
    shortCode: 'AW',
    domains: ['airwallex.com'],
  },
  {
    id: 'site-mercury',
    category: 'finance',
    nameZh: 'Mercury 海外网银',
    nameEn: 'Mercury Banking',
    descZh: '美国企业账户（强建议精确锁 IP）',
    descEn: 'Mercury US business banking',
    badgeBg: '#1E293B',
    badgeFg: '#FFFFFF',
    shortCode: 'MC',
    domains: ['mercury.com'],
  },

  // Dev & Cloud (6)
  {
    id: 'site-cloudflare',
    category: 'devcloud',
    nameZh: 'Cloudflare 控制台',
    nameEn: 'Cloudflare Dashboard',
    descZh: 'DNS、Workers、Pages 与 R2 管理面板',
    descEn: 'Cloudflare Dash, Workers & Pages',
    badgeBg: '#F38020',
    badgeFg: '#FFFFFF',
    shortCode: 'CF',
    domains: ['cloudflare.com', 'workers.dev', 'pages.dev'],
  },
  {
    id: 'site-vercel',
    category: 'devcloud',
    nameZh: 'Vercel',
    nameEn: 'Vercel',
    descZh: '前端部署与预览环境',
    descEn: 'Vercel dashboard & deployments',
    badgeBg: '#0F172A',
    badgeFg: '#FFFFFF',
    shortCode: 'VC',
    domains: ['vercel.com', 'vercel.app', 'vercel.sh'],
  },
  {
    id: 'site-google-workspace',
    category: 'devcloud',
    nameZh: 'Gmail / Google 文档',
    nameEn: 'Gmail / Google Workspace',
    descZh: 'Gmail、Drive、Docs、Calendar 与账号登录',
    descEn: 'Gmail, Drive, Docs, Meet & accounts',
    badgeBg: '#EA4335',
    badgeFg: '#FFFFFF',
    shortCode: 'GW',
    domains: [
      'mail.google.com',
      'drive.google.com',
      'docs.google.com',
      'accounts.google.com',
      'calendar.google.com',
      'meet.google.com',
      'workspace.google.com',
    ],
  },
  {
    id: 'site-notion',
    category: 'devcloud',
    nameZh: 'Notion',
    nameEn: 'Notion',
    descZh: '知识库、团队文档与静态资源',
    descEn: 'Notion workspace & static assets',
    badgeBg: '#191919',
    badgeFg: '#FFFFFF',
    shortCode: 'NT',
    domains: ['notion.so', 'notion.site', 'notion.com', 'notion-static.com'],
  },
  {
    id: 'site-figma',
    category: 'devcloud',
    nameZh: 'Figma',
    nameEn: 'Figma',
    descZh: '在线原型与 UI 设计协作',
    descEn: 'Figma design workspace',
    badgeBg: '#A259FF',
    badgeFg: '#FFFFFF',
    shortCode: 'FG',
    domains: ['figma.com', 'figma.site'],
  },
  {
    id: 'site-npm-pypi',
    category: 'devcloud',
    nameZh: 'npm / PyPI 包源',
    nameEn: 'npm / PyPI Registries',
    descZh: 'Node 与 Python 官方包发布源',
    descEn: 'npm & PyPI official registries',
    badgeBg: '#CB3837',
    badgeFg: '#FFFFFF',
    shortCode: 'PK',
    domains: ['npmjs.org', 'npmjs.com', 'pypi.org', 'files.pythonhosted.org'],
  },
]

export type AppPresetCategory = 'aiDev' | 'messaging' | 'productivity'

export interface DesktopAppPreset {
  id: string
  category: AppPresetCategory
  nameZh: string
  nameEn: string
  executableName: string
  descZh: string
  descEn: string
  includeChildren: boolean
  badgeBg: string
  badgeFg: string
  shortCode: string
}

export const APP_PRESET_CATEGORIES: { id: AppPresetCategory; zh: string; en: string }[] = [
  { id: 'aiDev', zh: 'AI 与开发工具', en: 'AI & Dev Tools' },
  { id: 'messaging', zh: '通讯与社媒软件', en: 'Messaging & Social' },
  { id: 'productivity', zh: '办公与效率客户端', en: 'Productivity' },
]

export const DESKTOP_APP_PRESETS: DesktopAppPreset[] = [
  // AI & Dev (8)
  {
    id: 'app-antigravity',
    category: 'aiDev',
    nameZh: 'Google Antigravity (反重力)',
    nameEn: 'Google Antigravity IDE',
    executableName: 'Antigravity.exe',
    descZh: '反重力 AI IDE 与 language_server 子进程全走固定 IP',
    descEn: 'Antigravity IDE & language_server children',
    includeChildren: true,
    badgeBg: '#1A73E8',
    badgeFg: '#FFFFFF',
    shortCode: 'AG',
  },
  {
    id: 'app-cursor',
    category: 'aiDev',
    nameZh: 'Cursor IDE',
    nameEn: 'Cursor IDE',
    executableName: 'Cursor.exe',
    descZh: '编辑器本体及内置终端全部走固定 IP',
    descEn: 'Cursor IDE & embedded terminals',
    includeChildren: true,
    badgeBg: '#111827',
    badgeFg: '#FFFFFF',
    shortCode: 'CR',
  },
  {
    id: 'app-claude',
    category: 'aiDev',
    nameZh: 'Claude Desktop',
    nameEn: 'Claude Desktop',
    executableName: 'Claude.exe',
    descZh: 'Anthropic 官方桌面客户端',
    descEn: 'Official Claude desktop app',
    includeChildren: true,
    badgeBg: '#D97757',
    badgeFg: '#FFFFFF',
    shortCode: 'CL',
  },
  {
    id: 'app-vscode',
    category: 'aiDev',
    nameZh: 'VS Code',
    nameEn: 'VS Code',
    executableName: 'Code.exe',
    descZh: 'VS Code 与 Copilot / 扩展流量',
    descEn: 'VS Code & extensions',
    includeChildren: true,
    badgeBg: '#007ACC',
    badgeFg: '#FFFFFF',
    shortCode: 'VS',
  },
  {
    id: 'app-windsurf',
    category: 'aiDev',
    nameZh: 'Windsurf IDE',
    nameEn: 'Windsurf IDE',
    executableName: 'Windsurf.exe',
    descZh: 'Windsurf AI 编程客户端',
    descEn: 'Windsurf AI IDE',
    includeChildren: true,
    badgeBg: '#0EA5E9',
    badgeFg: '#FFFFFF',
    shortCode: 'WS',
  },
  {
    id: 'app-node',
    category: 'aiDev',
    nameZh: 'Node.js / Claude Code',
    nameEn: 'Node.js / Claude CLI',
    executableName: 'node.exe',
    descZh: '本地 Node 脚本、Claude Code 与 Codex',
    descEn: 'Node.js, Claude Code & Codex CLI',
    includeChildren: true,
    badgeBg: '#3C873A',
    badgeFg: '#FFFFFF',
    shortCode: 'JS',
  },
  {
    id: 'app-git',
    category: 'aiDev',
    nameZh: 'Git 客户端',
    nameEn: 'Git CLI',
    executableName: 'git.exe',
    descZh: 'Git 推拉仓库走固定出口',
    descEn: 'Git push/pull via fixed IP',
    includeChildren: true,
    badgeBg: '#F05032',
    badgeFg: '#FFFFFF',
    shortCode: 'GT',
  },
  {
    id: 'app-python',
    category: 'aiDev',
    nameZh: 'Python 运行时',
    nameEn: 'Python',
    executableName: 'python.exe',
    descZh: 'Python 脚本与 API 请求走固定 IP',
    descEn: 'Python scripts & API clients',
    includeChildren: true,
    badgeBg: '#3776AB',
    badgeFg: '#FFFFFF',
    shortCode: 'PY',
  },
  {
    id: 'app-postman',
    category: 'aiDev',
    nameZh: 'Postman',
    nameEn: 'Postman',
    executableName: 'Postman.exe',
    descZh: '接口调试指定固定住宅出口',
    descEn: 'API debugging via fixed IP',
    includeChildren: true,
    badgeBg: '#FF6C37',
    badgeFg: '#FFFFFF',
    shortCode: 'PM',
  },

  // Messaging & Social (4)
  {
    id: 'app-telegram',
    category: 'messaging',
    nameZh: 'Telegram Desktop',
    nameEn: 'Telegram Desktop',
    executableName: 'Telegram.exe',
    descZh: '原生 Telegram 桌面端走固定 IP',
    descEn: 'Native Telegram Windows client',
    includeChildren: true,
    badgeBg: '#26A5E4',
    badgeFg: '#FFFFFF',
    shortCode: 'TG',
  },
  {
    id: 'app-discord',
    category: 'messaging',
    nameZh: 'Discord 桌面端',
    nameEn: 'Discord Desktop',
    executableName: 'Discord.exe',
    descZh: '原生 Discord 客户端及更新器',
    descEn: 'Discord desktop client',
    includeChildren: true,
    badgeBg: '#5865F2',
    badgeFg: '#FFFFFF',
    shortCode: 'DC',
  },
  {
    id: 'app-whatsapp',
    category: 'messaging',
    nameZh: 'WhatsApp Desktop',
    nameEn: 'WhatsApp Desktop',
    executableName: 'WhatsApp.exe',
    descZh: '外贸客户沟通桌面客户端',
    descEn: 'WhatsApp desktop messaging',
    includeChildren: true,
    badgeBg: '#25D366',
    badgeFg: '#FFFFFF',
    shortCode: 'WA',
  },
  {
    id: 'app-slack',
    category: 'messaging',
    nameZh: 'Slack',
    nameEn: 'Slack',
    executableName: 'slack.exe',
    descZh: '海外团队沟通客户端',
    descEn: 'Slack team workspace app',
    includeChildren: true,
    badgeBg: '#4A154B',
    badgeFg: '#FFFFFF',
    shortCode: 'SL',
  },

  // Productivity (4)
  {
    id: 'app-notion',
    category: 'productivity',
    nameZh: 'Notion 桌面端',
    nameEn: 'Notion Desktop',
    executableName: 'Notion.exe',
    descZh: 'Notion 原生桌面应用',
    descEn: 'Notion desktop client',
    includeChildren: true,
    badgeBg: '#191919',
    badgeFg: '#FFFFFF',
    shortCode: 'NT',
  },
  {
    id: 'app-figma',
    category: 'productivity',
    nameZh: 'Figma 桌面端',
    nameEn: 'Figma Desktop',
    executableName: 'Figma.exe',
    descZh: 'Figma 设计客户端',
    descEn: 'Figma desktop app',
    includeChildren: true,
    badgeBg: '#A259FF',
    badgeFg: '#FFFFFF',
    shortCode: 'FG',
  },
  {
    id: 'app-obsidian',
    category: 'productivity',
    nameZh: 'Obsidian',
    nameEn: 'Obsidian',
    executableName: 'Obsidian.exe',
    descZh: '知识库同步与社区插件',
    descEn: 'Obsidian Sync & plugins',
    includeChildren: true,
    badgeBg: '#7C3AED',
    badgeFg: '#FFFFFF',
    shortCode: 'OB',
  },
  {
    id: 'app-docker',
    category: 'productivity',
    nameZh: 'Docker Desktop',
    nameEn: 'Docker Desktop',
    executableName: 'Docker Desktop.exe',
    descZh: '镜像拉取与容器管理端',
    descEn: 'Docker Desktop client',
    includeChildren: true,
    badgeBg: '#2496ED',
    badgeFg: '#FFFFFF',
    shortCode: 'DK',
  },
]

export interface SitePresetRouteStatus {
  state: 'checked' | 'other-line' | 'partial' | 'unchecked'
  otherLineId: string | null
  matchedCount: number
}

/** Evaluates whether ALL companion domains of a preset are bound to `targetLineId` (avoiding split-domain false positives). */
export function evaluateSitePresetStatus(
  preset: SiteRoutingPreset,
  pacByDomain: ReadonlyMap<string, { lineId: string }>,
  targetLineId?: string | null,
): SitePresetRouteStatus {
  const matched = preset.domains
    .map((d) => pacByDomain.get(d.toLowerCase()))
    .filter((r): r is { lineId: string } => Boolean(r))

  if (matched.length === 0) {
    return { state: 'unchecked', otherLineId: null, matchedCount: 0 }
  }
  const firstLine = matched[0].lineId
  const allSameLine = matched.every((m) => m.lineId === firstLine)
  if (!allSameLine || matched.length < preset.domains.length) {
    // A split bundle has no single destination for automatic completion.
    return { state: 'partial', otherLineId: allSameLine ? firstLine : null, matchedCount: matched.length }
  }
  if (!targetLineId || firstLine === targetLineId) {
    return { state: 'checked', otherLineId: null, matchedCount: matched.length }
  }
  return { state: 'other-line', otherLineId: firstLine, matchedCount: matched.length }
}

/** Splits comma / semicolon / whitespace / newline separated custom domains, IPs, or IPv4 CIDRs cleanly. */
export function splitCustomPacTargets(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\r\n,;，；\s]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  )
}

export interface SitePresetPatchInput {
  id: string
  category?: string | null
  nameZh?: string | null
  nameEn?: string | null
  descZh?: string | null
  descEn?: string | null
  iconId?: string | null
  badgeBg?: string | null
  badgeFg?: string | null
  shortCode?: string | null
  domains?: string[]
  hidden?: boolean
}

export interface AppPresetPatchInput {
  id: string
  category?: string | null
  nameZh?: string | null
  nameEn?: string | null
  executableName?: string | null
  descZh?: string | null
  descEn?: string | null
  includeChildren?: boolean | null
  badgeBg?: string | null
  badgeFg?: string | null
  shortCode?: string | null
  hidden?: boolean
}

export interface RoutingPresetsLayer {
  version?: string | null
  updatedAt?: string | null
  sitePresets?: SitePresetPatchInput[]
  appPresets?: AppPresetPatchInput[]
  heavyBypassDomains?: string[]
}

const VALID_SITE_CATS: ReadonlySet<string> = new Set([
  'ai',
  'ecommerce',
  'social',
  'finance',
  'devcloud',
])
const VALID_APP_CATS: ReadonlySet<string> = new Set(['aiDev', 'messaging', 'productivity'])

/** Merges built-in site presets with optional signed remote hot-update patches and real-time local overrides. */
export function mergeSiteRoutingPresets(
  base: readonly SiteRoutingPreset[],
  ...layers: (RoutingPresetsLayer | null | undefined)[]
): SiteRoutingPreset[] {
  const order: string[] = []
  const byId = new Map<string, SiteRoutingPreset>()
  for (const item of base) {
    order.push(item.id)
    byId.set(item.id, { ...item, domains: [...item.domains] })
  }

  for (const layer of layers) {
    const sitePatches = Array.isArray(layer?.sitePresets) ? layer.sitePresets : []
    for (const patch of sitePatches) {
      const id = patch.id?.trim()
      if (!id) continue
      if (patch.hidden) {
        byId.delete(id)
        continue
      }
      const existing = byId.get(id)
      const cleanedDomains = Array.from(
        new Set(
          (Array.isArray(patch.domains) ? patch.domains : [])
            .map((d) => String(d).trim().toLowerCase())
            .filter(Boolean),
        ),
      )
      if (existing) {
        byId.set(id, {
          ...existing,
          category:
            patch.category && VALID_SITE_CATS.has(patch.category)
              ? (patch.category as SitePresetCategory)
              : existing.category,
          nameZh: patch.nameZh?.trim() || existing.nameZh,
          nameEn: patch.nameEn?.trim() || existing.nameEn,
          descZh: patch.descZh?.trim() || existing.descZh,
          descEn: patch.descEn?.trim() || existing.descEn,
          iconId: patch.iconId ?? existing.iconId,
          badgeBg: patch.badgeBg?.trim() || existing.badgeBg,
          badgeFg: patch.badgeFg?.trim() || existing.badgeFg,
          shortCode: patch.shortCode?.trim() || existing.shortCode,
          domains: cleanedDomains.length > 0 ? cleanedDomains : existing.domains,
        })
      } else if (cleanedDomains.length > 0) {
        if (!order.includes(id)) order.push(id)
        byId.set(id, {
          id,
          category:
            patch.category && VALID_SITE_CATS.has(patch.category)
              ? (patch.category as SitePresetCategory)
              : 'devcloud',
          nameZh: patch.nameZh?.trim() || id,
          nameEn: patch.nameEn?.trim() || patch.nameZh?.trim() || id,
          descZh: patch.descZh?.trim() || '热更新自定义套件',
          descEn: patch.descEn?.trim() || 'Hot-reloaded preset',
          iconId: patch.iconId ?? undefined,
          badgeBg: patch.badgeBg?.trim() || '#2563EB',
          badgeFg: patch.badgeFg?.trim() || '#FFFFFF',
          shortCode: (patch.shortCode?.trim() || id.slice(0, 2)).toUpperCase(),
          domains: cleanedDomains,
        })
      }
    }
  }

  return order.map((id) => byId.get(id)).filter((x): x is SiteRoutingPreset => Boolean(x))
}

/** Merges built-in desktop app presets with optional remote hot-update patches and real-time local overrides. */
export function mergeAppRoutingPresets(
  base: readonly DesktopAppPreset[],
  ...layers: (RoutingPresetsLayer | null | undefined)[]
): DesktopAppPreset[] {
  const order: string[] = []
  const byId = new Map<string, DesktopAppPreset>()
  for (const item of base) {
    order.push(item.id)
    byId.set(item.id, { ...item })
  }

  for (const layer of layers) {
    const appPatches = Array.isArray(layer?.appPresets) ? layer.appPresets : []
    for (const patch of appPatches) {
      const id = patch.id?.trim()
      if (!id) continue
      if (patch.hidden) {
        byId.delete(id)
        continue
      }
      const existing = byId.get(id)
      if (existing) {
        byId.set(id, {
          ...existing,
          category:
            patch.category && VALID_APP_CATS.has(patch.category)
              ? (patch.category as AppPresetCategory)
              : existing.category,
          nameZh: patch.nameZh?.trim() || existing.nameZh,
          nameEn: patch.nameEn?.trim() || existing.nameEn,
          executableName: patch.executableName?.trim() || existing.executableName,
          descZh: patch.descZh?.trim() || existing.descZh,
          descEn: patch.descEn?.trim() || existing.descEn,
          includeChildren: patch.includeChildren ?? existing.includeChildren,
          badgeBg: patch.badgeBg?.trim() || existing.badgeBg,
          badgeFg: patch.badgeFg?.trim() || existing.badgeFg,
          shortCode: patch.shortCode?.trim() || existing.shortCode,
        })
      } else if (patch.executableName?.trim()) {
        if (!order.includes(id)) order.push(id)
        byId.set(id, {
          id,
          category:
            patch.category && VALID_APP_CATS.has(patch.category)
              ? (patch.category as AppPresetCategory)
              : 'productivity',
          nameZh: patch.nameZh?.trim() || patch.executableName.trim(),
          nameEn: patch.nameEn?.trim() || patch.executableName.trim(),
          executableName: patch.executableName.trim(),
          descZh: patch.descZh?.trim() || '热更新桌面软件规则',
          descEn: patch.descEn?.trim() || 'Hot-reloaded desktop app rule',
          includeChildren: patch.includeChildren ?? true,
          badgeBg: patch.badgeBg?.trim() || '#2563EB',
          badgeFg: patch.badgeFg?.trim() || '#FFFFFF',
          shortCode: (patch.shortCode?.trim() || patch.executableName.slice(0, 2)).toUpperCase(),
        })
      }
    }
  }

  return order.map((id) => byId.get(id)).filter((x): x is DesktopAppPreset => Boolean(x))
}
