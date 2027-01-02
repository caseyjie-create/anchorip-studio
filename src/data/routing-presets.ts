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
  featured?: boolean
  keywords?: string[]
  isCustom?: boolean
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
    featured: true,
    keywords: ['openai', 'codex', 'sora', 'gpt'],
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
    featured: true,
    keywords: ['anthropic', 'claude code', 'opus', 'sonnet'],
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
    featured: true,
    keywords: ['google', 'notebooklm', 'ai studio', 'deepmind'],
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
    featured: true,
    keywords: ['反重力', 'antigravity', 'cloud code', 'ide'],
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
    featured: true,
    keywords: ['cursor', 'ide', 'copilot', 'coding'],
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
    domains: ['dash.cloudflare.com', 'developers.cloudflare.com', 'api.cloudflare.com', 'community.cloudflare.com'],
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
    domains: ['vercel.com', 'vercel.sh'],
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

  // --- Expanded AI & Coding Agents (17) ---
  {
    id: 'site-windsurf',
    category: 'ai',
    nameZh: 'Windsurf / Codeium',
    nameEn: 'Windsurf / Codeium',
    descZh: 'Windsurf AI IDE 与 Codeium 补全服务',
    descEn: 'Windsurf IDE & Codeium completions',
    iconId: 'windsurf',
    badgeBg: '#0EA5E9',
    badgeFg: '#FFFFFF',
    shortCode: 'WS',
    featured: true,
    keywords: ['windsurf', 'codeium', 'exafunction', 'ide'],
    domains: ['windsurf.com', 'codeium.com', 'codeiumdata.com', 'exafunction.com'],
  },
  {
    id: 'site-trae',
    category: 'ai',
    nameZh: 'Trae IDE (海外版)',
    nameEn: 'Trae IDE (Global)',
    descZh: 'Trae 海外 AI 编程 IDE 与模型接口',
    descEn: 'Trae global AI IDE & model endpoints',
    badgeBg: '#0D9488',
    badgeFg: '#FFFFFF',
    shortCode: 'TR',
    keywords: ['trae', 'ide', 'coding'],
    domains: ['trae.ai', 'trae.com'],
  },
  {
    id: 'site-devin',
    category: 'ai',
    nameZh: 'Devin / Cognition',
    nameEn: 'Devin / Cognition',
    descZh: 'Devin AI 软件工程师与 Cognition 控制台',
    descEn: 'Devin AI engineer & Cognition console',
    badgeBg: '#18181B',
    badgeFg: '#FFFFFF',
    shortCode: 'DV',
    keywords: ['devin', 'cognition', 'agent'],
    domains: ['devin.ai', 'cognition.ai', 'cognition-labs.com'],
  },
  {
    id: 'site-openrouter',
    category: 'ai',
    nameZh: 'OpenRouter',
    nameEn: 'OpenRouter',
    descZh: '多模型统一 API 网关与账单管理',
    descEn: 'Multi-model LLM routing gateway & API',
    iconId: 'openrouter',
    badgeBg: '#4F46E5',
    badgeFg: '#FFFFFF',
    shortCode: 'OR',
    featured: true,
    keywords: ['openrouter', 'api', 'llm', 'opencode', 'pi'],
    domains: ['openrouter.ai'],
  },
  {
    id: 'site-groq',
    category: 'ai',
    nameZh: 'Groq Cloud',
    nameEn: 'Groq Cloud',
    descZh: 'Groq 超低延迟 LPU 推理 API 与控制台',
    descEn: 'Groq fast LPU inference API & console',
    badgeBg: '#EA580C',
    badgeFg: '#FFFFFF',
    shortCode: 'GQ',
    keywords: ['groq', 'lpu', 'api', 'llm'],
    domains: ['groq.com', 'groqcloud.net'],
  },
  {
    id: 'site-together-ai',
    category: 'ai',
    nameZh: 'Together / Fireworks AI',
    nameEn: 'Together / Fireworks AI',
    descZh: 'Together AI 与 Fireworks 开源模型推理接口',
    descEn: 'Together AI & Fireworks inference APIs',
    badgeBg: '#2563EB',
    badgeFg: '#FFFFFF',
    shortCode: 'TG',
    keywords: ['together', 'fireworks', 'inference', 'api'],
    domains: ['together.ai', 'together.xyz', 'fireworks.ai'],
  },
  {
    id: 'site-replicate',
    category: 'ai',
    nameZh: 'Replicate / fal.ai',
    nameEn: 'Replicate / fal.ai',
    descZh: '图像与视频模型云端推理平台',
    descEn: 'Cloud image & video model inference APIs',
    badgeBg: '#1F2937',
    badgeFg: '#FFFFFF',
    shortCode: 'RP',
    keywords: ['replicate', 'fal', 'flux', 'gpu'],
    domains: ['replicate.com', 'replicate.delivery', 'fal.ai', 'fal.run'],
  },
  {
    id: 'site-mistral',
    category: 'ai',
    nameZh: 'Mistral AI / Le Chat',
    nameEn: 'Mistral AI / Le Chat',
    descZh: 'Mistral 对话端与 La Plateforme API',
    descEn: 'Mistral Le Chat & API platform',
    badgeBg: '#F97316',
    badgeFg: '#FFFFFF',
    shortCode: 'MS',
    keywords: ['mistral', 'le chat', 'codestral'],
    domains: ['mistral.ai', 'chat.mistral.ai', 'console.mistral.ai'],
  },
  {
    id: 'site-cohere',
    category: 'ai',
    nameZh: 'Cohere',
    nameEn: 'Cohere',
    descZh: 'Cohere 企业 LLM、Rerank 与 Embed API',
    descEn: 'Cohere LLM, Rerank & Embed APIs',
    badgeBg: '#39594D',
    badgeFg: '#FFFFFF',
    shortCode: 'CH',
    keywords: ['cohere', 'rerank', 'embed'],
    domains: ['cohere.com', 'cohere.ai'],
  },
  {
    id: 'site-poe',
    category: 'ai',
    nameZh: 'Poe (Quora AI)',
    nameEn: 'Poe (Quora AI)',
    descZh: 'Poe 聚合大模型订阅与 Bot 平台',
    descEn: 'Poe multi-model chat & bot platform',
    badgeBg: '#7C3AED',
    badgeFg: '#FFFFFF',
    shortCode: 'PO',
    keywords: ['poe', 'quora', 'bot'],
    domains: ['poe.com', 'poecdn.net'],
  },
  {
    id: 'site-bolt-new',
    category: 'ai',
    nameZh: 'Bolt.new / StackBlitz',
    nameEn: 'Bolt.new / StackBlitz',
    descZh: 'AI 全栈应用生成与在线 WebContainer IDE',
    descEn: 'Bolt.new AI app builder & StackBlitz IDE',
    badgeBg: '#0284C7',
    badgeFg: '#FFFFFF',
    shortCode: 'BL',
    keywords: ['bolt', 'stackblitz', 'vibe coding'],
    domains: ['bolt.new', 'stackblitz.com', 'webcontainer.io'],
  },
  {
    id: 'site-v0',
    category: 'ai',
    nameZh: 'v0 by Vercel',
    nameEn: 'v0 by Vercel',
    descZh: 'Vercel v0 AI 前端界面生成与预览',
    descEn: 'Vercel v0 AI UI generator & previews',
    badgeBg: '#09090B',
    badgeFg: '#FFFFFF',
    shortCode: 'v0',
    keywords: ['v0', 'vercel', 'ui', 'vibe coding'],
    domains: ['v0.dev', 'v0.app'],
  },
  {
    id: 'site-lovable',
    category: 'ai',
    nameZh: 'Lovable',
    nameEn: 'Lovable',
    descZh: 'Lovable AI 全栈构建器与预览域名',
    descEn: 'Lovable AI full-stack builder & previews',
    badgeBg: '#EC4899',
    badgeFg: '#FFFFFF',
    shortCode: 'LV',
    keywords: ['lovable', 'gptengineer', 'vibe coding'],
    domains: ['lovable.dev', 'lovable.app', 'gptengineer.app'],
  },
  {
    id: 'site-replit',
    category: 'ai',
    nameZh: 'Replit',
    nameEn: 'Replit',
    descZh: 'Replit 云端 IDE、Agent 与托管应用',
    descEn: 'Replit cloud IDE, Agent & hosted apps',
    badgeBg: '#F26207',
    badgeFg: '#FFFFFF',
    shortCode: 'RL',
    keywords: ['replit', 'agent', 'cloud ide'],
    domains: ['replit.com', 'replit.app', 'repl.co', 'replit.dev'],
  },
  {
    id: 'site-elevenlabs',
    category: 'ai',
    nameZh: 'ElevenLabs',
    nameEn: 'ElevenLabs',
    descZh: 'AI 语音合成、克隆与实时对话 API',
    descEn: 'AI voice synthesis, cloning & API',
    badgeBg: '#18181B',
    badgeFg: '#FFFFFF',
    shortCode: '11',
    keywords: ['elevenlabs', 'tts', 'voice', 'audio'],
    domains: ['elevenlabs.io', 'elevenlabs.com'],
  },
  {
    id: 'site-runway',
    category: 'ai',
    nameZh: 'Runway / Kling / Pika',
    nameEn: 'Runway / Pika Video AI',
    descZh: 'Runway ML、Pika 与 Luma 视频生成平台',
    descEn: 'Runway ML, Pika & Luma AI video tools',
    badgeBg: '#0F172A',
    badgeFg: '#FFFFFF',
    shortCode: 'RW',
    keywords: ['runway', 'pika', 'luma', 'video ai'],
    domains: ['runwayml.com', 'pika.art', 'lumalabs.ai'],
  },
  {
    id: 'site-suno-udio',
    category: 'ai',
    nameZh: 'Suno / Udio 音乐 AI',
    nameEn: 'Suno / Udio Music AI',
    descZh: 'AI 音乐创作与音频 CDN 资源',
    descEn: 'AI music generation & audio CDNs',
    badgeBg: '#E11D48',
    badgeFg: '#FFFFFF',
    shortCode: 'SN',
    keywords: ['suno', 'udio', 'music', 'audio'],
    domains: ['suno.com', 'suno.ai', 'udio.com'],
  },

  // --- Expanded Finance, Brokerages & Crypto (16) ---
  {
    id: 'site-brex',
    category: 'finance',
    nameZh: 'Brex 企业账户',
    nameEn: 'Brex',
    descZh: '美国企业信用卡与财务管理后台',
    descEn: 'Corporate cards & spend management',
    badgeBg: '#F97316',
    badgeFg: '#FFFFFF',
    shortCode: 'BX',
    keywords: ['brex', 'bank', 'corporate card'],
    domains: ['brex.com', 'brexcdn.com'],
  },
  {
    id: 'site-ramp',
    category: 'finance',
    nameZh: 'Ramp 企业财务',
    nameEn: 'Ramp',
    descZh: '企业虚拟卡、报销与账单自动化',
    descEn: 'Ramp corporate cards & AP automation',
    badgeBg: '#1C1917',
    badgeFg: '#E4F222',
    shortCode: 'RM',
    keywords: ['ramp', 'finance', 'card'],
    domains: ['ramp.com'],
  },
  {
    id: 'site-revolut',
    category: 'finance',
    nameZh: 'Revolut',
    nameEn: 'Revolut',
    descZh: 'Revolut 个人/商业多币种账户',
    descEn: 'Revolut personal & business banking',
    badgeBg: '#0075EB',
    badgeFg: '#FFFFFF',
    shortCode: 'RV',
    keywords: ['revolut', 'bank', 'fx'],
    domains: ['revolut.com'],
  },
  {
    id: 'site-lemonsqueezy',
    category: 'finance',
    nameZh: 'Lemon Squeezy',
    nameEn: 'Lemon Squeezy',
    descZh: 'SaaS 与数字产品 MoR 收款平台',
    descEn: 'SaaS MoR checkout & merchant dashboard',
    badgeBg: '#FFC233',
    badgeFg: '#111827',
    shortCode: 'LS',
    keywords: ['lemon squeezy', 'saas', 'mor', 'payment'],
    domains: ['lemonsqueezy.com'],
  },
  {
    id: 'site-paddle',
    category: 'finance',
    nameZh: 'Paddle 收款',
    nameEn: 'Paddle',
    descZh: 'SaaS 全球订阅与税务代扣后台',
    descEn: 'Paddle SaaS billing & MoR dashboard',
    badgeBg: '#1F2937',
    badgeFg: '#FACC15',
    shortCode: 'PD',
    keywords: ['paddle', 'billing', 'saas', 'payment'],
    domains: ['paddle.com', 'paddle.net'],
  },
  {
    id: 'site-gumroad',
    category: 'finance',
    nameZh: 'Gumroad',
    nameEn: 'Gumroad',
    descZh: '独立创作者数字商品销售与结算',
    descEn: 'Creator digital product storefront & payouts',
    badgeBg: '#FF90E8',
    badgeFg: '#111827',
    shortCode: 'GR',
    keywords: ['gumroad', 'creator', 'payout'],
    domains: ['gumroad.com'],
  },
  {
    id: 'site-ibkr',
    category: 'finance',
    nameZh: 'Interactive Brokers (盈透)',
    nameEn: 'Interactive Brokers (IBKR)',
    descZh: '盈透证券网页交易、TWS 与账户管理',
    descEn: 'IBKR Client Portal & brokerage login',
    iconId: 'ibkr',
    badgeBg: '#DA2128',
    badgeFg: '#FFFFFF',
    shortCode: 'IB',
    featured: true,
    keywords: ['ibkr', '盈透', 'broker', 'stocks'],
    domains: ['interactivebrokers.com', 'ibkr.com', 'ibllc.com'],
  },
  {
    id: 'site-schwab',
    category: 'finance',
    nameZh: 'Charles Schwab (嘉信)',
    nameEn: 'Charles Schwab',
    descZh: '嘉信理财与 thinkorswim 账户入口',
    descEn: 'Charles Schwab & thinkorswim access',
    badgeBg: '#00A0DF',
    badgeFg: '#FFFFFF',
    shortCode: 'CS',
    keywords: ['schwab', '嘉信', 'thinkorswim', 'stocks'],
    domains: ['schwab.com', 'thinkorswim.com'],
  },
  {
    id: 'site-tradingview',
    category: 'finance',
    nameZh: 'TradingView',
    nameEn: 'TradingView',
    descZh: '行情图表、实时推送与策略警报',
    descEn: 'TradingView charts, live feeds & alerts',
    iconId: 'tradingview',
    badgeBg: '#131722',
    badgeFg: '#FFFFFF',
    shortCode: 'TV',
    featured: true,
    keywords: ['tradingview', 'chart', 'stocks', 'crypto'],
    domains: ['tradingview.com', 'tradingview-widget.com'],
  },
  {
    id: 'site-coinbase',
    category: 'finance',
    nameZh: 'Coinbase',
    nameEn: 'Coinbase',
    descZh: 'Coinbase 交易所、Advanced 与钱包',
    descEn: 'Coinbase exchange, API & wallet',
    iconId: 'coinbase',
    badgeBg: '#0052FF',
    badgeFg: '#FFFFFF',
    shortCode: 'CB',
    featured: true,
    keywords: ['coinbase', 'crypto', 'exchange'],
    domains: ['coinbase.com', 'cbhq.net'],
  },
  {
    id: 'site-kraken',
    category: 'finance',
    nameZh: 'Kraken',
    nameEn: 'Kraken',
    descZh: 'Kraken 合规数字资产交易与 API',
    descEn: 'Kraken exchange & Pro trading terminal',
    badgeBg: '#5741D9',
    badgeFg: '#FFFFFF',
    shortCode: 'KR',
    keywords: ['kraken', 'crypto', 'exchange'],
    domains: ['kraken.com'],
  },
  {
    id: 'site-binance',
    category: 'finance',
    nameZh: 'Binance (币安)',
    nameEn: 'Binance',
    descZh: 'Binance 网页、行情 WebSocket 与静态资源',
    descEn: 'Binance web, API & static CDNs',
    badgeBg: '#F0B90B',
    badgeFg: '#111827',
    shortCode: 'BN',
    keywords: ['binance', '币安', 'crypto'],
    domains: ['binance.com', 'bnbstatic.com', 'binance.vision'],
  },
  {
    id: 'site-okx',
    category: 'finance',
    nameZh: 'OKX (欧易)',
    nameEn: 'OKX',
    descZh: 'OKX 交易所与 Web3 钱包接口',
    descEn: 'OKX exchange & Web3 wallet APIs',
    badgeBg: '#111827',
    badgeFg: '#FFFFFF',
    shortCode: 'OK',
    keywords: ['okx', '欧易', 'crypto'],
    domains: ['okx.com', 'oklink.com'],
  },
  {
    id: 'site-bybit',
    category: 'finance',
    nameZh: 'Bybit',
    nameEn: 'Bybit',
    descZh: 'Bybit 合约与现货交易平台',
    descEn: 'Bybit spot & derivatives platform',
    badgeBg: '#F7A600',
    badgeFg: '#111827',
    shortCode: 'BB',
    keywords: ['bybit', 'crypto', 'trading'],
    domains: ['bybit.com', 'bycsi.com'],
  },
  {
    id: 'site-hyperliquid',
    category: 'finance',
    nameZh: 'Hyperliquid',
    nameEn: 'Hyperliquid',
    descZh: 'Hyperliquid 链上永续 DEX 与 API',
    descEn: 'Hyperliquid on-chain perpetuals DEX',
    badgeBg: '#0F766E',
    badgeFg: '#99F6E4',
    shortCode: 'HL',
    keywords: ['hyperliquid', 'dex', 'perp', 'crypto'],
    domains: ['hyperliquid.xyz'],
  },
  {
    id: 'site-polymarket',
    category: 'finance',
    nameZh: 'Polymarket',
    nameEn: 'Polymarket',
    descZh: 'Polymarket 预测市场与 CLOB 接口',
    descEn: 'Polymarket prediction markets & CLOB API',
    badgeBg: '#1D4ED8',
    badgeFg: '#FFFFFF',
    shortCode: 'PM',
    keywords: ['polymarket', 'prediction', 'crypto'],
    domains: ['polymarket.com'],
  },

  // --- Expanded E-Commerce (6) ---
  {
    id: 'site-mercadolibre',
    category: 'ecommerce',
    nameZh: 'Mercado Libre (美客多)',
    nameEn: 'Mercado Libre',
    descZh: '拉美美客多卖家中心与多国站点',
    descEn: 'Latin America Mercado Libre seller portals',
    badgeBg: '#FFE600',
    badgeFg: '#2D3277',
    shortCode: 'ML',
    keywords: ['mercadolibre', '美客多', 'latam'],
    domains: ['mercadolibre.com', 'mercadolibre.com.mx', 'mercadolivre.com.br', 'mlstatic.com'],
  },
  {
    id: 'site-lazada',
    category: 'ecommerce',
    nameZh: 'Lazada 东南亚',
    nameEn: 'Lazada',
    descZh: 'Lazada 卖家中心与东南亚各站点',
    descEn: 'Lazada seller center & SEA storefronts',
    badgeBg: '#0F146D',
    badgeFg: '#FFFFFF',
    shortCode: 'LZ',
    keywords: ['lazada', 'sea', 'seller'],
    domains: ['lazada.com', 'lazada.sg', 'lazada.com.my', 'lazada.co.th', 'lazada.vn', 'lazcdn.com'],
  },
  {
    id: 'site-rakuten',
    category: 'ecommerce',
    nameZh: 'Rakuten (日本乐天)',
    nameEn: 'Rakuten Japan',
    descZh: '日本乐天市场与 RMS 商家后台',
    descEn: 'Rakuten Ichiba & merchant portals',
    badgeBg: '#BF0000',
    badgeFg: '#FFFFFF',
    shortCode: 'RK',
    keywords: ['rakuten', '乐天', 'japan'],
    domains: ['rakuten.co.jp', 'rakuten.com', 'r10s.jp'],
  },
  {
    id: 'site-coupang',
    category: 'ecommerce',
    nameZh: 'Coupang (酷澎)',
    nameEn: 'Coupang',
    descZh: '韩国 Coupang 卖家 Wing 与主站',
    descEn: 'Coupang Korea Wing seller & storefront',
    badgeBg: '#E62E2E',
    badgeFg: '#FFFFFF',
    shortCode: 'CP',
    keywords: ['coupang', '酷澎', 'korea'],
    domains: ['coupang.com', 'coupangcdn.com'],
  },
  {
    id: 'site-allegro',
    category: 'ecommerce',
    nameZh: 'Allegro (波兰)',
    nameEn: 'Allegro',
    descZh: '欧洲波兰 Allegro 电商卖家平台',
    descEn: 'Allegro Poland marketplace & seller portal',
    badgeBg: '#FF5A00',
    badgeFg: '#FFFFFF',
    shortCode: 'AL',
    keywords: ['allegro', 'poland', 'eu'],
    domains: ['allegro.pl', 'allegroimg.com'],
  },
  {
    id: 'site-wayfair',
    category: 'ecommerce',
    nameZh: 'Wayfair 家具电商',
    nameEn: 'Wayfair',
    descZh: '北美 Wayfair 供应商 Partner Home',
    descEn: 'Wayfair storefront & Partner Home',
    badgeBg: '#7B189F',
    badgeFg: '#FFFFFF',
    shortCode: 'WF',
    keywords: ['wayfair', 'furniture', 'partner'],
    domains: ['wayfair.com', 'wfcdn.com'],
  },

  // --- Expanded Social & Ads (7) ---
  {
    id: 'site-threads',
    category: 'social',
    nameZh: 'Threads',
    nameEn: 'Threads',
    descZh: 'Meta Threads 社交信息流与创作者主页',
    descEn: 'Meta Threads web & profiles',
    badgeBg: '#09090B',
    badgeFg: '#FFFFFF',
    shortCode: 'TH',
    keywords: ['threads', 'meta', 'social'],
    domains: ['threads.net', 'threads.com'],
  },
  {
    id: 'site-pinterest',
    category: 'social',
    nameZh: 'Pinterest',
    nameEn: 'Pinterest',
    descZh: 'Pinterest 图片营销与广告管理',
    descEn: 'Pinterest marketing & ads platform',
    badgeBg: '#E60023',
    badgeFg: '#FFFFFF',
    shortCode: 'PT',
    keywords: ['pinterest', 'pins', 'ads'],
    domains: ['pinterest.com', 'pinimg.com'],
  },
  {
    id: 'site-snapchat',
    category: 'social',
    nameZh: 'Snapchat / Ads',
    nameEn: 'Snapchat / Ads',
    descZh: 'Snapchat 网页版与海外广告后台',
    descEn: 'Snapchat web & Ads Manager',
    badgeBg: '#FFFC00',
    badgeFg: '#111827',
    shortCode: 'SC',
    keywords: ['snapchat', 'ads'],
    domains: ['snapchat.com', 'snapads.com', 'sc-static.net'],
  },
  {
    id: 'site-whatsapp',
    category: 'social',
    nameZh: 'WhatsApp Web / Business',
    nameEn: 'WhatsApp Web / Business',
    descZh: 'WhatsApp 网页版与外贸客户沟通',
    descEn: 'WhatsApp Web & Business APIs',
    badgeBg: '#25D366',
    badgeFg: '#FFFFFF',
    shortCode: 'WA',
    featured: true,
    keywords: ['whatsapp', 'meta', 'chat'],
    domains: ['whatsapp.com', 'whatsapp.net'],
  },
  {
    id: 'site-twitch',
    category: 'social',
    nameZh: 'Twitch',
    nameEn: 'Twitch',
    descZh: 'Twitch 直播推流、聊天与创作者中心',
    descEn: 'Twitch streaming & creator dashboard',
    badgeBg: '#9146FF',
    badgeFg: '#FFFFFF',
    shortCode: 'TW',
    keywords: ['twitch', 'stream', 'live'],
    domains: ['twitch.tv', 'jtvnw.net', 'ttvnw.net'],
  },
  {
    id: 'site-substack',
    category: 'social',
    nameZh: 'Substack / Medium',
    nameEn: 'Substack / Medium',
    descZh: '海外专栏订阅与内容发布平台',
    descEn: 'Newsletter & publishing platforms',
    badgeBg: '#FF6719',
    badgeFg: '#FFFFFF',
    shortCode: 'SB',
    keywords: ['substack', 'medium', 'newsletter'],
    domains: ['substack.com', 'substackcdn.com', 'medium.com'],
  },
  {
    id: 'site-google-ads',
    category: 'social',
    nameZh: 'Google Ads / Analytics',
    nameEn: 'Google Ads / Analytics',
    descZh: 'Google 广告投放后台与归因控制台',
    descEn: 'Google Ads & Analytics consoles',
    badgeBg: '#34A853',
    badgeFg: '#FFFFFF',
    shortCode: 'GA',
    keywords: ['google ads', 'adwords', 'analytics', 'marketing'],
    domains: ['ads.google.com', 'adwords.google.com', 'analytics.google.com', 'tagmanager.google.com'],
  },

  // --- Expanded Dev, App Stores & Cloud (12) ---
  {
    id: 'site-apple-dev',
    category: 'devcloud',
    nameZh: 'Apple Developer / ASC',
    nameEn: 'Apple Developer / ASC',
    descZh: 'App Store Connect 与苹果开发者账号',
    descEn: 'Apple Developer & App Store Connect',
    badgeBg: '#1D1D1F',
    badgeFg: '#FFFFFF',
    shortCode: 'AP',
    featured: true,
    keywords: ['apple', 'app store connect', 'developer', 'ios'],
    domains: ['developer.apple.com', 'appstoreconnect.apple.com', 'idmsa.apple.com'],
  },
  {
    id: 'site-google-play-console',
    category: 'devcloud',
    nameZh: 'Google Play Console',
    nameEn: 'Google Play Console',
    descZh: 'Android 应用上架、内购与政策审核后台',
    descEn: 'Google Play Console & publishing',
    badgeBg: '#01875F',
    badgeFg: '#FFFFFF',
    shortCode: 'GP',
    featured: true,
    keywords: ['google play', 'android', 'console', 'developer'],
    domains: ['play.google.com', 'playconsole.googleapis.com'],
  },
  {
    id: 'site-aws',
    category: 'devcloud',
    nameZh: 'AWS 控制台',
    nameEn: 'AWS Console',
    descZh: 'Amazon Web Services 登录、IAM 与管理台',
    descEn: 'AWS sign-in, IAM & management console',
    badgeBg: '#FF9900',
    badgeFg: '#111827',
    shortCode: 'AW',
    keywords: ['aws', 'amazon cloud', 'ec2', 's3'],
    domains: ['aws.amazon.com', 'console.aws.amazon.com', 'signin.aws.amazon.com', 'awsstatic.com'],
  },
  {
    id: 'site-gcp',
    category: 'devcloud',
    nameZh: 'Google Cloud (GCP)',
    nameEn: 'Google Cloud (GCP)',
    descZh: 'GCP 控制台、Firebase 与 Vertex AI',
    descEn: 'GCP Console, Firebase & Vertex AI',
    badgeBg: '#4285F4',
    badgeFg: '#FFFFFF',
    shortCode: 'GC',
    keywords: ['gcp', 'google cloud', 'firebase', 'vertex'],
    domains: ['console.cloud.google.com', 'cloud.google.com', 'firebase.google.com', 'console.firebase.google.com'],
  },
  {
    id: 'site-azure',
    category: 'devcloud',
    nameZh: 'Microsoft Azure',
    nameEn: 'Microsoft Azure',
    descZh: 'Azure 门户、Entra ID 与 Azure OpenAI',
    descEn: 'Azure portal, Entra ID & AI Studio',
    badgeBg: '#0078D4',
    badgeFg: '#FFFFFF',
    shortCode: 'AZ',
    keywords: ['azure', 'microsoft', 'entra'],
    domains: ['portal.azure.com', 'azure.com', 'azure.microsoft.com', 'login.microsoftonline.com'],
  },
  {
    id: 'site-supabase',
    category: 'devcloud',
    nameZh: 'Supabase',
    nameEn: 'Supabase',
    descZh: 'Supabase 控制台与托管 Postgres/Auth',
    descEn: 'Supabase dashboard, Auth & Postgres APIs',
    badgeBg: '#3ECF8E',
    badgeFg: '#111827',
    shortCode: 'SP',
    featured: true,
    keywords: ['supabase', 'postgres', 'baas'],
    domains: ['supabase.com'],
  },
  {
    id: 'site-netlify',
    category: 'devcloud',
    nameZh: 'Netlify',
    nameEn: 'Netlify',
    descZh: 'Netlify 前端部署与 Edge Functions',
    descEn: 'Netlify deploys & edge hosting',
    badgeBg: '#00AD9F',
    badgeFg: '#FFFFFF',
    shortCode: 'NL',
    keywords: ['netlify', 'deploy', 'hosting'],
    domains: ['netlify.com'],
  },
  {
    id: 'site-railway-render',
    category: 'devcloud',
    nameZh: 'Railway / Render / Fly.io',
    nameEn: 'Railway / Render / Fly.io',
    descZh: '现代 PaaS 容器与后端应用托管平台',
    descEn: 'Modern PaaS backend & container hosting',
    badgeBg: '#13111C',
    badgeFg: '#FFFFFF',
    shortCode: 'RW',
    keywords: ['railway', 'render', 'fly.io', 'paas'],
    domains: ['railway.com', 'render.com', 'fly.io'],
  },
  {
    id: 'site-digitalocean',
    category: 'devcloud',
    nameZh: 'DigitalOcean / Hetzner',
    nameEn: 'DigitalOcean / Hetzner',
    descZh: '海外 VPS 与云主机管理控制台',
    descEn: 'Cloud VPS consoles & billing',
    badgeBg: '#0080FF',
    badgeFg: '#FFFFFF',
    shortCode: 'DO',
    keywords: ['digitalocean', 'hetzner', 'vps', 'cloud'],
    domains: ['digitalocean.com', 'hetzner.com', 'hetzner.cloud'],
  },
  {
    id: 'site-docker-hub',
    category: 'devcloud',
    nameZh: 'Docker Hub / GHCR',
    nameEn: 'Docker Hub / GHCR',
    descZh: 'Docker 镜像仓库、认证与拉取',
    descEn: 'Docker Hub registry & auth endpoints',
    badgeBg: '#2496ED',
    badgeFg: '#FFFFFF',
    shortCode: 'DK',
    keywords: ['docker', 'registry', 'image', 'ghcr'],
    domains: ['docker.com', 'docker.io', 'ghcr.io'],
  },
  {
    id: 'site-linear',
    category: 'devcloud',
    nameZh: 'Linear',
    nameEn: 'Linear',
    descZh: 'Linear 研发项目管理与 WebSocket 同步',
    descEn: 'Linear issue tracking & sync',
    badgeBg: '#5E6AD2',
    badgeFg: '#FFFFFF',
    shortCode: 'LN',
    keywords: ['linear', 'issue', 'pm'],
    domains: ['linear.app'],
  },
  {
    id: 'site-slack',
    category: 'devcloud',
    nameZh: 'Slack',
    nameEn: 'Slack',
    descZh: 'Slack 海外团队协作与消息网关',
    descEn: 'Slack workspace & messaging endpoints',
    badgeBg: '#4A154B',
    badgeFg: '#FFFFFF',
    shortCode: 'SL',
    keywords: ['slack', 'team', 'chat'],
    domains: ['slack.com', 'slack-edge.com', 'slack-msgs.com'],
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
  {
    id: 'app-codex',
    category: 'aiDev',
    nameZh: 'OpenAI Codex Desktop',
    nameEn: 'OpenAI Codex Desktop',
    executableName: 'Codex.exe',
    descZh: 'Codex 桌面客户端（搭配国内直连避免访问 qq.com 等异常）',
    descEn: 'OpenAI Codex desktop client',
    includeChildren: true,
    badgeBg: '#10A37F',
    badgeFg: '#FFFFFF',
    shortCode: 'CX',
  },
  {
    id: 'app-zed',
    category: 'aiDev',
    nameZh: 'Zed 编辑器',
    nameEn: 'Zed Editor',
    executableName: 'Zed.exe',
    descZh: 'Zed 高性能编辑器与 AI 补全',
    descEn: 'Zed editor & AI assistant',
    includeChildren: true,
    badgeBg: '#084CCF',
    badgeFg: '#FFFFFF',
    shortCode: 'ZD',
  },
  {
    id: 'app-trae',
    category: 'aiDev',
    nameZh: 'Trae IDE',
    nameEn: 'Trae IDE',
    executableName: 'Trae.exe',
    descZh: 'Trae 海外 AI 编程 IDE',
    descEn: 'Trae global AI IDE',
    includeChildren: true,
    badgeBg: '#0D9488',
    badgeFg: '#FFFFFF',
    shortCode: 'TR',
  },
  {
    id: 'app-kiro',
    category: 'aiDev',
    nameZh: 'Kiro IDE',
    nameEn: 'Kiro IDE',
    executableName: 'Kiro.exe',
    descZh: 'AWS Kiro Spec 驱动 AI IDE',
    descEn: 'Kiro AI IDE',
    includeChildren: true,
    badgeBg: '#9046FF',
    badgeFg: '#FFFFFF',
    shortCode: 'KR',
  },
  {
    id: 'app-cherry-studio',
    category: 'aiDev',
    nameZh: 'Cherry Studio',
    nameEn: 'Cherry Studio',
    executableName: 'Cherry Studio.exe',
    descZh: '多模型 AI 桌面聚合客户端',
    descEn: 'Cherry Studio multi-LLM desktop client',
    includeChildren: true,
    badgeBg: '#E11D48',
    badgeFg: '#FFFFFF',
    shortCode: 'CS',
  },
  {
    id: 'app-chatbox',
    category: 'aiDev',
    nameZh: 'Chatbox AI',
    nameEn: 'Chatbox AI',
    executableName: 'Chatbox.exe',
    descZh: '跨平台大模型桌面对话客户端',
    descEn: 'Chatbox AI desktop client',
    includeChildren: true,
    badgeBg: '#2563EB',
    badgeFg: '#FFFFFF',
    shortCode: 'CB',
  },
  {
    id: 'app-lm-studio',
    category: 'aiDev',
    nameZh: 'LM Studio',
    nameEn: 'LM Studio',
    executableName: 'LM Studio.exe',
    descZh: '本地模型桌面端与 HuggingFace 下载',
    descEn: 'LM Studio desktop & model hub',
    includeChildren: true,
    badgeBg: '#4F46E5',
    badgeFg: '#FFFFFF',
    shortCode: 'LM',
  },
  {
    id: 'app-tradingview',
    category: 'productivity',
    nameZh: 'TradingView Desktop',
    nameEn: 'TradingView Desktop',
    executableName: 'TradingView.exe',
    descZh: 'TradingView 原生行情桌面客户端',
    descEn: 'TradingView native desktop app',
    includeChildren: true,
    badgeBg: '#131722',
    badgeFg: '#FFFFFF',
    shortCode: 'TV',
  },
]

export interface SitePresetRouteStatus {
  state: 'checked' | 'other-line' | 'partial' | 'unchecked'
  otherLineId: string | null
  matchedCount: number
}

/** Normalizes a user-supplied PAC target matching Rust `normalize_rule_pattern`. */
export function normalizePacRuleTarget(raw: string): string {
  let s = String(raw || '').trim()
  if (!s) return ''
  s = s.replace(/^https?:\/\//i, '').trim()
  if (!s) return ''
  const cidrMatch = /^\[?(\d{1,3}(?:\.\d{1,3}){3})\]?\/(\d{1,2})$/.exec(s)
  if (cidrMatch) {
    const octets = cidrMatch[1].split('.').map(Number)
    const prefix = Number(cidrMatch[2])
    if (octets.every((o) => Number.isInteger(o) && o >= 0 && o <= 255) && prefix >= 0 && prefix <= 32) {
      // Mask host bits to match Rust `normalize_rule_pattern` and extension `pac-builder.js`.
      const ipUint = (((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0)
      const mask = prefix === 0 ? 0 : ((~0 << (32 - prefix)) >>> 0)
      const net = (ipUint & mask) >>> 0
      return `${(net >>> 24) & 255}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${prefix}`
    }
    return ''
  }
  const slashIdx = s.search(/[/?#]/)
  if (slashIdx >= 0) s = s.slice(0, slashIdx)
  const atIdx = s.lastIndexOf('@')
  if (atIdx >= 0) s = s.slice(atIdx + 1)
  s = s.trim()
  if (!s) return ''
  if (s.startsWith('[')) {
    const end = s.indexOf(']')
    if (end > 0) return s.slice(1, end).toLowerCase()
  }
  const colonIdx = s.indexOf(':')
  if (colonIdx > 0 && s.indexOf(':', colonIdx + 1) < 0) {
    s = s.slice(0, colonIdx)
  }
  return s
    .replace(/^\*\./, '')
    .replace(/^\.+|\.+$/g, '')
    .toLowerCase()
}

/** Evaluates whether ALL companion domains of a preset are bound to `targetLineId` (avoiding split-domain false positives). */
export function evaluateSitePresetStatus(
  preset: SiteRoutingPreset,
  pacByDomain: ReadonlyMap<string, { lineId: string }>,
  targetLineId?: string | null,
): SitePresetRouteStatus {
  const matched = preset.domains
    .map((d) => {
      const key = normalizePacRuleTarget(d) || d.toLowerCase()
      return pacByDomain.get(key) || pacByDomain.get(d.toLowerCase())
    })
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
            .map((d) => normalizePacRuleTarget(String(d)))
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
          isCustom: true,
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
