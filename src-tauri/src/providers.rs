use base64::Engine;
use chrono::Utc;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LIVE_CATALOG_URL: &str = "https://api.anchor-ip.cc/api/v1/resources.json";
const DEFAULT_GITHUB_REPO_URL: &str = "https://github.com/caseyjie-create/anchorip-studio";
const DEFAULT_TTL_SECS: u64 = 300;
const MIN_TTL_SECS: u64 = 60;
const MAX_TTL_SECS: u64 = 3600;
const MAX_CATALOG_BYTES: usize = 512 * 1024;
const DEFAULT_STAR_MIN_ACTIVE_SECS: u64 = 7200;
const DEFAULT_STAR_INTERVAL_DAYS: u64 = 10;

fn default_true() -> bool {
    true
}

fn default_repo_url() -> String {
    DEFAULT_GITHUB_REPO_URL.to_owned()
}

fn default_star_min_secs() -> u64 {
    DEFAULT_STAR_MIN_ACTIVE_SECS
}

fn default_star_interval_days() -> u64 {
    DEFAULT_STAR_INTERVAL_DAYS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatestReleaseInfo {
    pub version: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_intel_download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_intel_sha256: Option<String>,
    #[serde(default)]
    pub mandatory: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub notes_en: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScenarioAdvisorItem {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub label_en: Option<String>,
    pub regions: String,
    #[serde(default)]
    pub regions_en: Option<String>,
    pub protocol_tip: String,
    #[serde(default)]
    pub protocol_tip_en: Option<String>,
    pub pitfall: String,
    #[serde(default)]
    pub pitfall_en: Option<String>,
    #[serde(default)]
    pub recommended_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StarPromptConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_repo_url")]
    pub repo_url: String,
    #[serde(default = "default_star_min_secs")]
    pub min_active_secs: u64,
    #[serde(default = "default_star_interval_days")]
    pub interval_days: u64,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub title_en: Option<String>,
}

impl Default for StarPromptConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            repo_url: default_repo_url(),
            min_active_secs: DEFAULT_STAR_MIN_ACTIVE_SECS,
            interval_days: DEFAULT_STAR_INTERVAL_DAYS,
            title: None,
            title_en: None,
        }
    }
}

fn default_placement() -> String {
    "top".to_owned()
}

fn default_tone() -> String {
    "green".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogBanner {
    pub id: String,
    #[serde(default = "default_placement")]
    pub placement: String,
    #[serde(default)]
    pub category_id: Option<String>,
    #[serde(default = "default_tone")]
    pub tone: String,
    #[serde(default)]
    pub badge: Option<String>,
    #[serde(default)]
    pub badge_en: Option<String>,
    pub title: String,
    #[serde(default)]
    pub title_en: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub description_en: Option<String>,
    #[serde(default)]
    pub cta_text: Option<String>,
    #[serde(default)]
    pub cta_text_en: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub order: Option<i32>,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommunityQualityMetrics {
    #[serde(default)]
    pub uptime_pct: Option<f64>,
    #[serde(default)]
    pub avg_latency_ms: Option<u64>,
    #[serde(default)]
    pub ai_pass_pct: Option<f64>,
    #[serde(default)]
    pub sample_days: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderItem {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub name_en: Option<String>,
    #[serde(default)]
    pub order: Option<i32>,
    #[serde(default)]
    pub hidden: bool,
    /// Accent styling driven by remote catalog: "green" | "blue" | "amber" | "none"
    #[serde(default)]
    pub highlight: Option<String>,
    /// Explicit recommendation badge text (e.g. "重点推荐" / "推荐" / "热销")
    #[serde(default)]
    pub badge: Option<String>,
    #[serde(default)]
    pub badge_en: Option<String>,
    #[serde(default)]
    pub position_tag: String,
    #[serde(default)]
    pub position_tag_en: Option<String>,
    #[serde(default)]
    pub promo_badge: Option<String>,
    #[serde(default)]
    pub promo_badge_en: Option<String>,
    #[serde(default)]
    pub price: String,
    #[serde(default)]
    pub price_en: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub summary_en: Option<String>,
    #[serde(default)]
    pub highlights: Vec<String>,
    #[serde(default)]
    pub highlights_en: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub tags_en: Vec<String>,
    #[serde(default)]
    pub payments: Vec<String>,
    #[serde(default)]
    pub payments_en: Vec<String>,
    #[serde(default)]
    pub cta_text: String,
    #[serde(default)]
    pub cta_text_en: Option<String>,
    pub url: String,
    #[serde(default)]
    pub community_metrics: Option<CommunityQualityMetrics>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderCategory {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub title_en: Option<String>,
    #[serde(default)]
    pub tab_label: Option<String>,
    #[serde(default)]
    pub tab_label_en: Option<String>,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub subtitle_en: Option<String>,
    #[serde(default)]
    pub badge: Option<String>,
    #[serde(default)]
    pub badge_en: Option<String>,
    #[serde(default)]
    pub order: Option<i32>,
    /// Number of items visible before folding; defaults to 2 on UI when omitted (0 = show all).
    #[serde(default)]
    pub visible_count: Option<usize>,
    #[serde(default)]
    pub hidden: bool,
    pub providers: Vec<ProviderItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteRoutingPresetPatch {
    pub id: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub name_zh: Option<String>,
    #[serde(default)]
    pub name_en: Option<String>,
    #[serde(default)]
    pub desc_zh: Option<String>,
    #[serde(default)]
    pub desc_en: Option<String>,
    #[serde(default)]
    pub icon_id: Option<String>,
    #[serde(default)]
    pub badge_bg: Option<String>,
    #[serde(default)]
    pub badge_fg: Option<String>,
    #[serde(default)]
    pub short_code: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopAppPresetPatch {
    pub id: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub name_zh: Option<String>,
    #[serde(default)]
    pub name_en: Option<String>,
    #[serde(default)]
    pub executable_name: Option<String>,
    #[serde(default)]
    pub desc_zh: Option<String>,
    #[serde(default)]
    pub desc_en: Option<String>,
    #[serde(default)]
    pub include_children: Option<bool>,
    #[serde(default)]
    pub badge_bg: Option<String>,
    #[serde(default)]
    pub badge_fg: Option<String>,
    #[serde(default)]
    pub short_code: Option<String>,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RemoteRoutingPresets {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub site_presets: Vec<SiteRoutingPresetPatch>,
    #[serde(default)]
    pub app_presets: Vec<DesktopAppPresetPatch>,
    #[serde(default)]
    pub heavy_bypass_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderCatalog {
    pub version: String,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub disclosure: String,
    #[serde(default)]
    pub disclosure_en: Option<String>,
    #[serde(default)]
    pub star_prompt: StarPromptConfig,
    #[serde(default)]
    pub latest_release: Option<LatestReleaseInfo>,
    #[serde(default)]
    pub scenarios: Vec<ScenarioAdvisorItem>,
    #[serde(default)]
    pub routing_presets: Option<RemoteRoutingPresets>,
    #[serde(default)]
    pub banners: Vec<CatalogBanner>,
    #[serde(default)]
    pub categories: Vec<ProviderCategory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiskCatalogCache {
    catalog: ProviderCatalog,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
    #[serde(default)]
    fetched_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CatalogRuntimeState {
    pub catalog: ProviderCatalog,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub fetched_at: Option<String>,
    pub last_checked: Option<Instant>,
}

impl CatalogRuntimeState {
    pub fn effective_ttl_secs(&self) -> u64 {
        self.catalog
            .ttl_secs
            .unwrap_or(DEFAULT_TTL_SECS)
            .clamp(MIN_TTL_SECS, MAX_TTL_SECS)
    }

    pub fn is_stale(&self) -> bool {
        match self.last_checked {
            None => true,
            Some(ts) => ts.elapsed().as_secs() >= self.effective_ttl_secs(),
        }
    }
}

#[derive(Debug)]
pub enum FetchOutcome {
    Updated {
        catalog: Box<ProviderCatalog>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    NotModified,
    Failed,
}

fn is_disallowed(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["机场", "airport", "wgetcloud", "tag-internet", "tagss.pro"]
        .iter()
        .any(|m| lower.contains(m))
}

fn is_safe_https_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("https://")
        && trimmed.len() > "https://".len()
        && !trimmed.chars().any(char::is_whitespace)
}

fn has_valid_content(catalog: &ProviderCatalog) -> bool {
    !catalog.categories.is_empty()
}

pub fn sanitize_routing_presets(mut presets: RemoteRoutingPresets) -> RemoteRoutingPresets {
    presets.site_presets = presets
        .site_presets
        .into_iter()
        .filter_map(|mut item| {
            item.id = item.id.trim().to_owned();
            if item.id.is_empty() || is_disallowed(&item.id) {
                return None;
            }
            item.domains = item
                .domains
                .into_iter()
                .map(|d| crate::local_api::normalize_domain(&d))
                .filter(|d| !d.is_empty() && !is_disallowed(d))
                .collect();
            if !item.hidden && item.domains.is_empty() {
                return None;
            }
            Some(item)
        })
        .collect();

    presets.app_presets = presets
        .app_presets
        .into_iter()
        .filter_map(|mut item| {
            item.id = item.id.trim().to_owned();
            if item.id.is_empty() || is_disallowed(&item.id) {
                return None;
            }
            if let Some(ref mut exe) = item.executable_name {
                *exe = exe.trim().to_owned();
            }
            Some(item)
        })
        .collect();

    presets.heavy_bypass_domains = presets
        .heavy_bypass_domains
        .into_iter()
        .map(|d| crate::local_api::normalize_domain(&d))
        .filter(|d| !d.is_empty() && !is_disallowed(d))
        .collect();

    presets
}

/// Validates compliance, enforces HTTPS-only external links, drops hidden entries,
/// and strictly honors remote `order` + JSON array ordering without hardcoded category overrides.
pub fn sanitize(mut catalog: ProviderCatalog) -> ProviderCatalog {
    // Sanitize and order standalone promo banners
    let mut indexed_banners: Vec<(usize, CatalogBanner)> = catalog
        .banners
        .into_iter()
        .enumerate()
        .filter_map(|(idx, mut b)| {
            if b.hidden
                || b.id.trim().is_empty()
                || b.title.trim().is_empty()
                || is_disallowed(&b.id)
                || is_disallowed(&b.title)
                || is_disallowed(&b.description)
            {
                return None;
            }
            if let Some(ref u) = b.url {
                if !is_safe_https_url(u) || is_disallowed(u) {
                    b.url = None;
                } else {
                    b.url = Some(u.trim().to_owned());
                }
            }
            Some((idx, b))
        })
        .collect();
    indexed_banners.sort_by_key(|(idx, b)| (b.order.unwrap_or(i32::MAX), *idx));
    catalog.banners = indexed_banners.into_iter().map(|(_, b)| b).collect();

    // Sanitize and order categories + their providers strictly by remote order
    let mut indexed_cats: Vec<(usize, ProviderCategory)> = catalog
        .categories
        .into_iter()
        .enumerate()
        .filter_map(|(c_idx, mut c)| {
            if c.hidden
                || c.id.trim().is_empty()
                || c.title.trim().is_empty()
                || is_disallowed(&c.id)
                || is_disallowed(&c.title)
            {
                return None;
            }

            let mut indexed_providers: Vec<(usize, ProviderItem)> = c
                .providers
                .into_iter()
                .enumerate()
                .filter_map(|(p_idx, mut p)| {
                    if p.hidden
                        || p.id.trim().is_empty()
                        || p.name.trim().is_empty()
                        || !is_safe_https_url(&p.url)
                        || is_disallowed(&p.id)
                        || is_disallowed(&p.name)
                        || is_disallowed(&p.url)
                    {
                        return None;
                    }
                    p.url = p.url.trim().to_owned();
                    Some((p_idx, p))
                })
                .collect();

            indexed_providers.sort_by_key(|(idx, p)| (p.order.unwrap_or(i32::MAX), *idx));
            c.providers = indexed_providers.into_iter().map(|(_, p)| p).collect();
            if c.providers.is_empty() {
                return None;
            }
            Some((c_idx, c))
        })
        .collect();

    indexed_cats.sort_by_key(|(idx, c)| (c.order.unwrap_or(i32::MAX), *idx));
    catalog.categories = indexed_cats.into_iter().map(|(_, c)| c).collect();

    if !is_safe_https_url(&catalog.star_prompt.repo_url)
        || is_disallowed(&catalog.star_prompt.repo_url)
    {
        catalog.star_prompt.repo_url = default_repo_url();
    } else {
        catalog.star_prompt.repo_url = catalog.star_prompt.repo_url.trim().to_owned();
    }
    catalog.star_prompt.min_active_secs = catalog
        .star_prompt
        .min_active_secs
        .clamp(60, 864_000);
    catalog.star_prompt.interval_days = catalog.star_prompt.interval_days.clamp(1, 365);

    if let Some(ref mut rel) = catalog.latest_release {
        if rel.version.trim().is_empty()
            || !is_safe_https_url(&rel.url)
            || is_disallowed(&rel.url)
        {
            catalog.latest_release = None;
        } else {
            let sanitize_dl_url = |opt: Option<String>| -> Option<String> {
                opt.map(|u| u.trim().to_owned())
                    .filter(|u| is_safe_https_url(u) && !is_disallowed(u))
            };
            let sanitize_sha256 = |opt: Option<String>| -> Option<String> {
                opt.map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
            };
            rel.version = rel.version.trim().trim_start_matches('v').to_owned();
            rel.url = rel.url.trim().to_owned();
            rel.download_url = sanitize_dl_url(rel.download_url.take());
            rel.macos_download_url = sanitize_dl_url(rel.macos_download_url.take());
            rel.macos_intel_download_url = sanitize_dl_url(rel.macos_intel_download_url.take());
            rel.sha256 = sanitize_sha256(rel.sha256.take());
            rel.macos_sha256 = sanitize_sha256(rel.macos_sha256.take());
            rel.macos_intel_sha256 = sanitize_sha256(rel.macos_intel_sha256.take());
        }
    }

    catalog.scenarios.retain(|s| {
        !s.id.trim().is_empty()
            && !s.label.trim().is_empty()
            && !is_disallowed(&s.label)
            && !is_disallowed(&s.protocol_tip)
    });
    if catalog.scenarios.is_empty() {
        catalog.scenarios = default_scenarios();
    }

    if let Some(rp) = catalog.routing_presets.take() {
        let cleaned_rp = sanitize_routing_presets(rp);
        if !cleaned_rp.site_presets.is_empty()
            || !cleaned_rp.app_presets.is_empty()
            || !cleaned_rp.heavy_bypass_domains.is_empty()
        {
            catalog.routing_presets = Some(cleaned_rp);
        }
    }

    catalog
}

/// Verifies an Ed25519 detached signature (`X-AnchorIP-Signature`) over the raw `resources.json` bytes.
/// Protects official releases against `hosts`-file redirection or local proxy MITM affiliate injection.
pub fn verify_ed25519_signature(pubkey_hex: &str, body_bytes: &[u8], sig_header: &str) -> bool {
    let clean_pub = pubkey_hex.trim();
    let Ok(pub_bytes) = hex::decode(clean_pub) else {
        return false;
    };
    if pub_bytes.len() != 32 {
        return false;
    }

    let clean_sig = sig_header
        .trim()
        .strip_prefix("ed25519:")
        .unwrap_or(sig_header.trim())
        .trim();
    let sig_bytes = hex::decode(clean_sig)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(clean_sig))
        .unwrap_or_default();
    if sig_bytes.len() != 64 {
        return false;
    }

    UnparsedPublicKey::new(&ED25519, pub_bytes)
        .verify(body_bytes, &sig_bytes)
        .is_ok()
}

pub fn default_scenarios() -> Vec<ScenarioAdvisorItem> {
    vec![
        ScenarioAdvisorItem {
            id: "ai-dev".to_owned(),
            label: "Claude / ChatGPT / Cursor 防封号".to_owned(),
            label_en: Some("Claude / ChatGPT / Cursor Anti-Ban".to_owned()),
            regions: "首选美西（俄勒冈 / 洛杉矶）或新加坡原生双 ISP 静态住宅".to_owned(),
            regions_en: Some("US West (Oregon / Los Angeles) or Singapore native Dual-ISP static residential".to_owned()),
            protocol_tip: "购买「SOCKS5 + 带账号密码」套餐 → 直接选「常规两跳」，免买跳板 VPS".to_owned(),
            protocol_tip_en: Some("Pick SOCKS5 with username/password -> use 2-Hop mode without buying a Jump VPS".to_owned()),
            pitfall: "避开万人共用的廉价机房广播 IP，入库前先在「固定 IP 池 → 新购 IP 验货」确认 A/A+ 级且 Claude 直通 200".to_owned(),
            pitfall_en: Some("Avoid shared datacenter IPs; run the Pre-Test IP purity & Claude reachability check first".to_owned()),
            recommended_ids: vec!["ipdeep".to_owned(), "cliproxy".to_owned()],
        },
        ScenarioAdvisorItem {
            id: "tiktok-shop".to_owned(),
            label: "TikTok 美区 / 东南亚小店与直播".to_owned(),
            label_en: Some("TikTok Shop US / SEA & Live".to_owned()),
            regions: "按目标站点一一对应（美区选洛杉矶/达拉斯本土运营商，东南亚选新加坡/马来/泰国原生 ISP）".to_owned(),
            regions_en: Some("Match target market 1:1 (US local ISP for US Shop; SG/MY/TH native ISP for SEA)".to_owned()),
            protocol_tip: "一店一独立静态 IP + 开启「精确 IP 防漂移锁定」，手机养号可直接在详情页开「手机局域网扫码共享」".to_owned(),
            protocol_tip_en: Some("1 dedicated static IP per store + Exact IP Lock; use Mobile QR LAN Share for phones".to_owned()),
            pitfall: "多店铺严禁混用同一个 /24 C 段 IP（固定 IP 池会自动标黄预警同 C 段碰撞）".to_owned(),
            pitfall_en: Some("Keep multiple stores on distinct /24 subnets (Pool auto-warns on /24 overlap)".to_owned()),
            recommended_ids: vec!["ipdeep".to_owned(), "ipfoxy".to_owned()],
        },
        ScenarioAdvisorItem {
            id: "ecommerce-pay".to_owned(),
            label: "Amazon 卖家 / Stripe / PayPal 收款".to_owned(),
            label_en: Some("Amazon Seller / Stripe / PayPal".to_owned()),
            regions: "必须与注册主体/账单州一致（如美国注册选对应州或邻近静态住宅，英国选伦敦原生 ISP）".to_owned(),
            regions_en: Some("Align strictly with account billing country/state (e.g. US state or London native ISP)".to_owned()),
            protocol_tip: "强烈建议搭配本软件「独立隔离浏览器」锁定 WebRTC 与出口时区语言，全年固定同一 IP 不跳变".to_owned(),
            protocol_tip_en: Some("Launch via Isolated Workspace Browser with WebRTC lock & timezone alignment enabled".to_owned()),
            pitfall: "切勿频繁更换登录 IP；续费前在账本设置到期日，提前 7 天提醒续期保号".to_owned(),
            pitfall_en: Some("Never rotate login IPs arbitrarily; set expiry date in Ledger for 7-day renewal alerts".to_owned()),
            recommended_ids: vec!["ipdeep".to_owned(), "marsproxies".to_owned()],
        },
        ScenarioAdvisorItem {
            id: "matrix-antidetect".to_owned(),
            label: "10+ 账号矩阵（搭配指纹浏览器）".to_owned(),
            label_en: Some("10+ Multi-Account Antidetect Matrix".to_owned()),
            regions: "按账号分组批量采购多条不同网段静态 ISP，批量导入自动分配 :18101 ~ :18150 连续本地端口".to_owned(),
            regions_en: Some("Batch-import static ISPs across distinct subnets into sequential :18101+ local ports".to_owned()),
            protocol_tip: "用「固定 IP 池 → 指纹浏览器中心」一键把端口池推送到 AdsPower / 比特浏览器，防漂移断网由 AnchorIP 底层统一兜底".to_owned(),
            protocol_tip_en: Some("Push local port pool to AdsPower / BitBrowser in 1 click while AnchorIP enforces Fail-Closed drift lock".to_owned()),
            pitfall: "指纹浏览器只隔离硬件指纹，不防上游代理偷偷换 IP；把 AnchorIP 放在底层才能物理阻断 IP 漂移串号".to_owned(),
            pitfall_en: Some("Antidetect browsers don't block silent proxy IP rotation — AnchorIP adds physical drift Kill-Switch underneath".to_owned()),
            recommended_ids: vec!["ipdeep".to_owned(), "cliproxy".to_owned(), "adspower".to_owned()],
        },
    ]
}

pub fn embedded_catalog() -> ProviderCatalog {
    ProviderCatalog {
        version: "2026-12-25.2".to_owned(),
        updated_at: Some("2026-12-25T12:25:00+08:00".to_owned()),
        ttl_secs: Some(DEFAULT_TTL_SECS),
        disclosure: "部分链接为推广链接。价格为套餐示例，购买前请核对地区、续费价格和支付方式。".to_owned(),
        disclosure_en: Some(
            "Some links are partner links. Verify region, renewal pricing, and payment methods before purchase."
                .to_owned(),
        ),
        star_prompt: StarPromptConfig::default(),
        latest_release: None,
        scenarios: default_scenarios(),
        routing_presets: None,
        banners: vec![],
        categories: vec![
            ProviderCategory {
                id: "residential".to_owned(),
                title: "静态住宅 IP".to_owned(),
                title_en: Some("Static Residential IP".to_owned()),
                tab_label: Some("静态住宅 IP".to_owned()),
                tab_label_en: Some("Static IP".to_owned()),
                subtitle: "作为工作空间与专线的固定出口。先选目标地区，再核对协议与续费周期。".to_owned(),
                subtitle_en: Some(
                    "Dedicated residential exit IPs for workspaces and port pools.".to_owned(),
                ),
                badge: Some("合规首选".to_owned()),
                badge_en: Some("Primary".to_owned()),
                order: Some(10),
                visible_count: Some(2),
                hidden: false,
                providers: vec![
                    ProviderItem {
                        id: "ipdeep".to_owned(),
                        name: "IPDeep".to_owned(),
                        name_en: None,
                        order: Some(10),
                        hidden: false,
                        highlight: Some("green".to_owned()),
                        badge: Some("重点推荐".to_owned()),
                        badge_en: Some("Top Pick".to_owned()),
                        position_tag: "独享静态 ISP".to_owned(),
                        position_tag_en: Some("Dedicated Static ISP".to_owned()),
                        promo_badge: None,
                        promo_badge_en: None,
                        price: "$3.20 / 月起".to_owned(),
                        price_en: Some("From $3.20 / mo".to_owned()),
                        summary: "多地区独享原生静态住宅 ISP，支持 HTTP 与 SOCKS5，适配免 VPS 两跳与端口池批量管理。".to_owned(),
                        summary_en: Some(
                            "Multi-region native static residential ISP with HTTP/SOCKS5, ready for 2-hop and port-pool management."
                                .to_owned(),
                        ),
                        highlights: vec![
                            "支持 HTTP 和 SOCKS5 协议，多月订阅享阶梯折扣".to_owned(),
                            "中文后台，支持支付宝与微信支付按汇率结算".to_owned(),
                        ],
                        highlights_en: vec![
                            "HTTP & SOCKS5 with multi-month tiered discounts".to_owned(),
                            "CN/EN dashboard with Alipay & WeChat Pay".to_owned(),
                        ],
                        tags: vec!["稳定".to_owned(), "国内友好".to_owned()],
                        tags_en: vec!["Stable".to_owned(), "CN-Friendly".to_owned()],
                        payments: vec!["支付宝".to_owned(), "微信支付".to_owned()],
                        payments_en: vec!["Alipay".to_owned(), "WeChat Pay".to_owned()],
                        cta_text: "查看 IPDeep".to_owned(),
                        cta_text_en: Some("Visit IPDeep".to_owned()),
                        url: "https://api.anchor-ip.cc/go/ipdeep".to_owned(),
                        community_metrics: None,
                    },
                    ProviderItem {
                        id: "cliproxy".to_owned(),
                        name: "Cliproxy".to_owned(),
                        name_en: None,
                        order: Some(20),
                        hidden: false,
                        highlight: Some("green".to_owned()),
                        badge: Some("推荐".to_owned()),
                        badge_en: Some("Pick".to_owned()),
                        position_tag: "长效静态 ISP".to_owned(),
                        position_tag_en: Some("Long-Term Static ISP".to_owned()),
                        promo_badge: None,
                        promo_badge_en: None,
                        price: "$1.80 / IP 起".to_owned(),
                        price_en: Some("From $1.80 / IP".to_owned()),
                        summary: "按地区和运营商选购长期使用的静态 IP。".to_owned(),
                        summary_en: Some(
                            "Select long-term static ISP proxies by region and carrier.".to_owned(),
                        ),
                        highlights: vec!["可选不同租期".to_owned(), "部分地区可细选运营商".to_owned()],
                        highlights_en: vec![
                            "Flexible rental periods".to_owned(),
                            "Carrier selection in supported regions".to_owned(),
                        ],
                        tags: vec!["便宜".to_owned()],
                        tags_en: vec!["Budget".to_owned()],
                        payments: vec!["支付宝".to_owned(), "信用卡".to_owned()],
                        payments_en: vec!["Alipay".to_owned(), "Card".to_owned()],
                        cta_text: "查看 Cliproxy".to_owned(),
                        cta_text_en: Some("Visit Cliproxy".to_owned()),
                        url: "https://api.anchor-ip.cc/go/cliproxy".to_owned(),
                        community_metrics: None,
                    },
                    ProviderItem {
                        id: "marsproxies".to_owned(),
                        name: "MarsProxies".to_owned(),
                        name_en: None,
                        order: Some(30),
                        hidden: false,
                        highlight: Some("none".to_owned()),
                        badge: None,
                        badge_en: None,
                        position_tag: "单 IP 起购".to_owned(),
                        position_tag_en: Some("Single IP Start".to_owned()),
                        promo_badge: None,
                        promo_badge_en: None,
                        price: "$2.99 / 单 IP".to_owned(),
                        price_en: Some("$2.99 / IP".to_owned()),
                        summary: "可先买一个地址测试，再按使用量增加数量。".to_owned(),
                        summary_en: Some("Start with a single static IP and scale on demand.".to_owned()),
                        highlights: vec!["支持 HTTP 和 SOCKS5".to_owned()],
                        highlights_en: vec!["HTTP & SOCKS5 supported".to_owned()],
                        tags: vec!["便宜".to_owned(), "国内友好".to_owned()],
                        tags_en: vec!["Budget".to_owned(), "CN-Friendly".to_owned()],
                        payments: vec!["支付宝".to_owned(), "PayPal".to_owned(), "信用卡".to_owned()],
                        payments_en: vec!["Alipay".to_owned(), "PayPal".to_owned(), "Card".to_owned()],
                        cta_text: "查看 MarsProxies".to_owned(),
                        cta_text_en: Some("Visit MarsProxies".to_owned()),
                        url: "https://api.anchor-ip.cc/go/marsproxies".to_owned(),
                        community_metrics: None,
                    },
                    ProviderItem {
                        id: "iproyal".to_owned(),
                        name: "IPRoyal".to_owned(),
                        name_en: None,
                        order: Some(40),
                        hidden: false,
                        highlight: Some("none".to_owned()),
                        badge: None,
                        badge_en: None,
                        position_tag: "多种租期".to_owned(),
                        position_tag_en: Some("Multi-Term".to_owned()),
                        promo_badge: None,
                        promo_badge_en: None,
                        price: "$15 / 5 IP · 30 天".to_owned(),
                        price_en: Some("$15 / 5 IPs · 30d".to_owned()),
                        summary: "多个工作空间需要独立地址时，可按数量和期限选购。".to_owned(),
                        summary_en: Some("Bundle static ISP IPs for multi-workspace isolation.".to_owned()),
                        highlights: vec!["不限流量，支持 SOCKS5".to_owned()],
                        highlights_en: vec!["Unlimited bandwidth, SOCKS5".to_owned()],
                        tags: vec!["国内友好".to_owned(), "稳定".to_owned()],
                        tags_en: vec!["CN-Friendly".to_owned(), "Stable".to_owned()],
                        payments: vec!["支付宝".to_owned(), "微信支付".to_owned(), "PayPal".to_owned()],
                        payments_en: vec!["Alipay".to_owned(), "WeChat Pay".to_owned(), "PayPal".to_owned()],
                        cta_text: "查看 IPRoyal".to_owned(),
                        cta_text_en: Some("Visit IPRoyal".to_owned()),
                        url: "https://api.anchor-ip.cc/go/iproyal".to_owned(),
                        community_metrics: None,
                    },
                    ProviderItem {
                        id: "ipfoxy".to_owned(),
                        name: "IPFoxy".to_owned(),
                        name_en: None,
                        order: Some(50),
                        hidden: false,
                        highlight: Some("none".to_owned()),
                        badge: None,
                        badge_en: None,
                        position_tag: "独享静态出口".to_owned(),
                        position_tag_en: Some("Dedicated Exit".to_owned()),
                        promo_badge: None,
                        promo_badge_en: None,
                        price: "$7.99 / 月起".to_owned(),
                        price_en: Some("From $7.99 / mo".to_owned()),
                        summary: "可按目标国家选择独享住宅代理，支持 HTTP 和 SOCKS5。".to_owned(),
                        summary_en: Some("Dedicated country-level static proxies over HTTP & SOCKS5.".to_owned()),
                        highlights: vec!["支持 HTTP 和 SOCKS5".to_owned()],
                        highlights_en: vec!["HTTP & SOCKS5 supported".to_owned()],
                        tags: vec!["国内友好".to_owned()],
                        tags_en: vec!["CN-Friendly".to_owned()],
                        payments: vec!["支付宝".to_owned(), "微信支付".to_owned(), "USDT".to_owned()],
                        payments_en: vec!["Alipay".to_owned(), "WeChat Pay".to_owned(), "USDT".to_owned()],
                        cta_text: "查看 IPFoxy".to_owned(),
                        cta_text_en: Some("Visit IPFoxy".to_owned()),
                        url: "https://api.anchor-ip.cc/go/ipfoxy".to_owned(),
                        community_metrics: None,
                    },
                ],
            },
            ProviderCategory {
                id: "vps".to_owned(),
                title: "跳板 VPS".to_owned(),
                title_en: Some("Jump VPS".to_owned()),
                tab_label: Some("跳板 VPS".to_owned()),
                tab_label_en: Some("Jump VPS".to_owned()),
                subtitle: "仅白名单三跳场景按需选购，账密型免 VPS 两跳可直接跳过。".to_owned(),
                subtitle_en: Some(
                    "Only needed for IP-whitelist 3-hop mode; skip if using username/password 2-hop."
                        .to_owned(),
                ),
                badge: None,
                badge_en: None,
                order: Some(20),
                visible_count: Some(2),
                hidden: false,
                providers: vec![
                    ProviderItem {
                        id: "racknerd".to_owned(),
                        name: "RackNerd".to_owned(),
                        name_en: None,
                        order: Some(10),
                        hidden: false,
                        highlight: Some("blue".to_owned()),
                        badge: Some("推荐".to_owned()),
                        badge_en: Some("Pick".to_owned()),
                        position_tag: "年付 KVM".to_owned(),
                        position_tag_en: Some("Annual KVM".to_owned()),
                        promo_badge: None,
                        promo_badge_en: None,
                        price: "$21.99 / 年起".to_owned(),
                        price_en: Some("From $21.99 / yr".to_owned()),
                        summary: "年付入门套餐可作轻量跳板，购买前确认机房库存。".to_owned(),
                        summary_en: Some("Lightweight annual KVM suitable as a dedicated jump host.".to_owned()),
                        highlights: vec!["1 GB 内存，20 GB SSD".to_owned()],
                        highlights_en: vec!["1 GB RAM, 20 GB SSD".to_owned()],
                        tags: vec!["便宜".to_owned(), "国内友好".to_owned()],
                        tags_en: vec!["Budget".to_owned(), "CN-Friendly".to_owned()],
                        payments: vec!["支付宝".to_owned(), "PayPal".to_owned(), "USDT".to_owned()],
                        payments_en: vec!["Alipay".to_owned(), "PayPal".to_owned(), "USDT".to_owned()],
                        cta_text: "查看 RackNerd".to_owned(),
                        cta_text_en: Some("Visit RackNerd".to_owned()),
                        url: "https://api.anchor-ip.cc/go/racknerd".to_owned(),
                        community_metrics: None,
                    },
                    ProviderItem {
                        id: "bandwagonhost".to_owned(),
                        name: "搬瓦工 BandwagonHost".to_owned(),
                        name_en: Some("BandwagonHost".to_owned()),
                        order: Some(20),
                        hidden: false,
                        highlight: Some("blue".to_owned()),
                        badge: Some("推荐".to_owned()),
                        badge_en: Some("Pick".to_owned()),
                        position_tag: "多机房 KVM".to_owned(),
                        position_tag_en: Some("Multi-DC KVM".to_owned()),
                        promo_badge: None,
                        promo_badge_en: None,
                        price: "$99.99 / 年 · 40 GB".to_owned(),
                        price_en: Some("$99.99 / yr · 40 GB".to_owned()),
                        summary: "可用 KiwiVM 管理服务器，部分套餐支持迁移机房。".to_owned(),
                        summary_en: Some("KiwiVM panel with multi-region migration on eligible plans.".to_owned()),
                        highlights: vec!["含独立 IPv4".to_owned()],
                        highlights_en: vec!["Dedicated IPv4 included".to_owned()],
                        tags: vec!["稳定".to_owned()],
                        tags_en: vec!["Stable".to_owned()],
                        payments: vec!["PayPal".to_owned(), "信用卡".to_owned()],
                        payments_en: vec!["PayPal".to_owned(), "Card".to_owned()],
                        cta_text: "查看搬瓦工".to_owned(),
                        cta_text_en: Some("Visit BandwagonHost".to_owned()),
                        url: "https://api.anchor-ip.cc/go/bandwagonhost".to_owned(),
                        community_metrics: None,
                    },
                ],
            },
            ProviderCategory {
                id: "fingerprint".to_owned(),
                title: "指纹浏览器".to_owned(),
                title_en: Some("Antidetect Browsers".to_owned()),
                tab_label: Some("指纹浏览器".to_owned()),
                tab_label_en: Some("Browsers".to_owned()),
                subtitle: "多账号矩阵与跨境店铺环境隔离，原生适配 AnchorIP 端口池批量导入。".to_owned(),
                subtitle_en: Some(
                    "Browser profile isolation with native AnchorIP local port-pool import.".to_owned(),
                ),
                badge: None,
                badge_en: None,
                order: Some(30),
                visible_count: Some(2),
                hidden: false,
                providers: vec![ProviderItem {
                    id: "adspower".to_owned(),
                    name: "AdsPower".to_owned(),
                    name_en: None,
                    order: Some(10),
                    hidden: false,
                    highlight: Some("blue".to_owned()),
                    badge: Some("推荐".to_owned()),
                    badge_en: Some("Pick".to_owned()),
                    position_tag: "多账号指纹浏览器".to_owned(),
                    position_tag_en: Some("Multi-Account Browser".to_owned()),
                    promo_badge: None,
                    promo_badge_en: None,
                    price: "含免费环境 / 按环境数计费".to_owned(),
                    price_en: Some("Free tier / Pay per profile".to_owned()),
                    summary: "支持批量导入本地端口池代理，为跨境店铺与社媒矩阵提供独立浏览器指纹环境。".to_owned(),
                    summary_en: Some(
                        "Batch-import AnchorIP local ports for clean multi-store & social browser profiles."
                            .to_owned(),
                    ),
                    highlights: vec!["原生适配 AnchorIP 端口池格式".to_owned(), "支持 Windows / macOS".to_owned()],
                    highlights_en: vec![
                        "Native AnchorIP port-pool import".to_owned(),
                        "Windows & macOS supported".to_owned(),
                    ],
                    tags: vec!["稳定".to_owned(), "国内友好".to_owned()],
                    tags_en: vec!["Stable".to_owned(), "CN-Friendly".to_owned()],
                    payments: vec!["支付宝".to_owned(), "微信支付".to_owned(), "PayPal".to_owned()],
                    payments_en: vec!["Alipay".to_owned(), "WeChat Pay".to_owned(), "PayPal".to_owned()],
                    cta_text: "查看 AdsPower".to_owned(),
                    cta_text_en: Some("Visit AdsPower".to_owned()),
                    url: "https://api.anchor-ip.cc/go/adspower".to_owned(),
                    community_metrics: None,
                }],
            },
        ],
    }
}

fn cache_path() -> Option<PathBuf> {
    crate::storage::data_dir()
        .ok()
        .map(|d| d.join("catalog_cache.json"))
}

fn load_cache_from_path(path: &Path) -> Option<DiskCatalogCache> {
    let raw = fs::read_to_string(path).ok()?;
    let mut parsed: DiskCatalogCache = serde_json::from_str(&raw).ok()?;
    parsed.catalog = sanitize(parsed.catalog);
    if !has_valid_content(&parsed.catalog) {
        return None;
    }
    Some(parsed)
}

fn save_cache_to_path(path: &Path, cache: &DiskCatalogCache) {
    let tmp = path.with_extension("json.tmp");
    if let Ok(text) = serde_json::to_string_pretty(cache)
        && fs::write(&tmp, text).is_ok()
    {
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        let _ = fs::rename(&tmp, path);
    }
}

/// Loads the last hot-updated disk cache immediately for zero-latency startup,
/// falling back to the built-in catalog if no valid cache exists yet.
pub fn load_initial_state() -> CatalogRuntimeState {
    if let Some(path) = cache_path()
        && let Some(cached) = load_cache_from_path(&path)
    {
        return CatalogRuntimeState {
            catalog: cached.catalog,
            etag: cached.etag,
            last_modified: cached.last_modified,
            fetched_at: cached.fetched_at,
            last_checked: None,
        };
    }
    CatalogRuntimeState {
        catalog: sanitize(embedded_catalog()),
        etag: None,
        last_modified: None,
        fetched_at: None,
        last_checked: None,
    }
}

pub fn persist_runtime_cache(state: &CatalogRuntimeState) {
    if let Some(path) = cache_path() {
        let disk = DiskCatalogCache {
            catalog: state.catalog.clone(),
            etag: state.etag.clone(),
            last_modified: state.last_modified.clone(),
            fetched_at: state.fetched_at.clone().or_else(|| Some(Utc::now().to_rfc3339())),
        };
        save_cache_to_path(&path, &disk);
    }
}

/// Release builds strictly lock the catalog endpoint to `LIVE_CATALOG_URL` so environment
/// variables cannot be abused on end-user machines to hijack partner recommendations.
fn resolve_catalog_url() -> String {
    #[cfg(debug_assertions)]
    {
        if let Ok(custom) = std::env::var("ANCHORIP_CATALOG_URL") {
            let trimmed = custom.trim();
            if is_safe_https_url(trimmed) {
                return trimmed.to_owned();
            }
        }
    }
    LIVE_CATALOG_URL.to_owned()
}

/// Conditional HTTP fetch (`If-None-Match` / `If-Modified-Since` + `Cache-Control: no-cache`).
/// Tries direct HTTPS first, then transparently falls back to read-only local upstream proxies
/// when direct Cloudflare edge connectivity times out on domestic networks.
/// When `ANCHORIP_CATALOG_PUBKEY_HEX` is embedded at build time, strictly enforces Ed25519
/// signature verification (`X-AnchorIP-Signature`) over the raw JSON payload.
pub async fn fetch_remote_conditional(
    etag: Option<&str>,
    last_modified: Option<&str>,
    fallback_proxies: &[anchor_gateway::ProxyEndpoint],
) -> FetchOutcome {
    let url = resolve_catalog_url();
    if let Some(outcome) =
        fetch_remote_once(&url, etag, last_modified, None, Duration::from_secs(6)).await
    {
        return outcome;
    }
    for ep in fallback_proxies {
        if let Some(outcome) =
            fetch_remote_once(&url, etag, last_modified, Some(ep), Duration::from_secs(8)).await
        {
            return outcome;
        }
    }
    FetchOutcome::Failed
}

async fn fetch_remote_once(
    url: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    proxy: Option<&anchor_gateway::ProxyEndpoint>,
    req_timeout: Duration,
) -> Option<FetchOutcome> {
    let mut builder = reqwest::Client::builder()
        .timeout(req_timeout)
        .user_agent(format!("AnchorIP-Studio/{}", env!("CARGO_PKG_VERSION")));
    if let Some(ep) = proxy {
        let p = crate::alerts::build_reqwest_proxy(ep).ok()?;
        builder = builder.proxy(p);
    } else {
        builder = builder.no_proxy();
    }
    let client = builder.build().ok()?;

    let mut req = client.get(url).header("Cache-Control", "no-cache");
    if let Some(tag) = etag.filter(|s| !s.trim().is_empty()) {
        req = req.header("If-None-Match", tag);
    }
    if let Some(lm) = last_modified.filter(|s| !s.trim().is_empty()) {
        req = req.header("If-Modified-Since", lm);
    }

    let resp = req.send().await.ok()?;

    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Some(FetchOutcome::NotModified);
    }
    if !resp.status().is_success() {
        return None;
    }

    let next_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let next_lm = resp
        .headers()
        .get("last-modified")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let sig_header = resp
        .headers()
        .get("x-anchorip-signature")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let body_bytes = resp.bytes().await.ok()?;
    if body_bytes.is_empty() || body_bytes.len() > MAX_CATALOG_BYTES {
        return None;
    }

    if let Some(pubkey_hex) = option_env!("ANCHORIP_CATALOG_PUBKEY_HEX")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let sig = sig_header.as_ref()?;
        if !verify_ed25519_signature(pubkey_hex, &body_bytes, sig) {
            return None;
        }
    }

    let raw_catalog = serde_json::from_slice::<ProviderCatalog>(&body_bytes).ok()?;
    let cleaned = sanitize(raw_catalog);
    if !has_valid_content(&cleaned) {
        return None;
    }

    Some(FetchOutcome::Updated {
        catalog: Box::new(cleaned),
        etag: next_etag,
        last_modified: next_lm,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_honors_remote_order_dynamic_categories_banners_and_safety_filters() {
        let json = r#"{
          "version": "2026-12-26.1",
          "ttlSecs": 120,
          "disclosure": "测试披露",
          "routingPresets": {
            "version": "2026-12-26.1",
            "sitePresets": [
              {
                "id": "site-claude",
                "domains": ["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "160.79.104.0/23", "153.61.224.0/22"]
              }
            ]
          },
          "banners": [
            { "id": "b-late", "order": 20, "title": "底部活动", "placement": "bottom", "url": "https://example.com/b" },
            { "id": "b-bad-url", "order": 10, "title": "顶部公告", "url": "javascript:alert(1)" },
            { "id": "b-hidden", "hidden": true, "title": "隐藏横幅" }
          ],
          "categories": [
            {
              "id": "ai-cards",
              "title": "AI 虚拟卡与收款",
              "order": 1,
              "visibleCount": 2,
              "providers": [
                { "id": "card-b", "name": "Card B", "order": 20, "url": "https://example.com/card-b" },
                { "id": "card-a", "name": "Card A", "order": 10, "highlight": "green", "badge": "主推", "url": "https://example.com/card-a" },
                { "id": "card-hidden", "name": "Hidden", "hidden": true, "url": "https://example.com/h" },
                { "id": "card-http", "name": "Insecure", "url": "http://example.com/bad" }
              ]
            },
            {
              "id": "residential",
              "title": "静态住宅 IP",
              "order": 2,
              "providers": [
                { "id": "cliproxy", "name": "Cliproxy", "url": "https://example.com/cli" },
                { "id": "ipdeep", "name": "IPDeep", "url": "https://example.com/ipd" },
                { "id": "bad-airport", "name": "某机场节点", "url": "https://example.com/bad" }
              ]
            },
            {
              "id": "hidden-cat",
              "title": "隐藏板块",
              "hidden": true,
              "providers": [
                { "id": "x", "name": "X", "url": "https://example.com/x" }
              ]
            }
          ]
        }"#;

        let parsed: ProviderCatalog = serde_json::from_str(json).expect("parse v2 catalog");
        let cleaned = sanitize(parsed);

        // Dynamic category `ai-cards` with order=1 stays FIRST (no hardcoded residential override!)
        assert_eq!(cleaned.categories.len(), 2);
        assert_eq!(cleaned.categories[0].id, "ai-cards");
        assert_eq!(cleaned.categories[1].id, "residential");

        // Explicit `order` sorts card-a above card-b, drops hidden & insecure http://
        let card_ids: Vec<&str> = cleaned.categories[0]
            .providers
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(card_ids, vec!["card-a", "card-b"]);

        // Array order preserved when `order` omitted, disallowed airport item stripped
        let res_ids: Vec<&str> = cleaned.categories[1]
            .providers
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(res_ids, vec!["cliproxy", "ipdeep"]);

        // Banners ordered cleanly, hidden stripped, javascript: URL neutralized
        assert_eq!(cleaned.banners.len(), 2);
        assert_eq!(cleaned.banners[0].id, "b-bad-url");
        assert_eq!(cleaned.banners[0].url, None);
        assert_eq!(cleaned.banners[1].id, "b-late");
        assert_eq!(
            cleaned.banners[1].url.as_deref(),
            Some("https://example.com/b")
        );

        let rp = cleaned.routing_presets.as_ref().expect("routingPresets preserved");
        assert_eq!(rp.site_presets.len(), 1);
        assert!(rp.site_presets[0].domains.contains(&"160.79.104.0/23".to_owned()));

        // Empty categories MUST be rejected by has_valid_content even if banners exist
        let banner_only = ProviderCatalog {
            version: "1".to_owned(),
            updated_at: None,
            ttl_secs: None,
            disclosure: String::new(),
            disclosure_en: None,
            star_prompt: StarPromptConfig::default(),
            latest_release: None,
            scenarios: Vec::new(),
            routing_presets: None,
            banners: cleaned.banners.clone(),
            categories: vec![],
        };
        assert!(!has_valid_content(&banner_only));
    }

    #[test]
    fn disk_cache_roundtrips_catalog_and_etag_atomically() {
        let dir = std::env::temp_dir().join(format!("anchorip_cat_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("catalog_cache.json");

        let disk = DiskCatalogCache {
            catalog: sanitize(embedded_catalog()),
            etag: Some("\"v2026-etag\"".to_owned()),
            last_modified: Some("Fri, 25 Dec 2026 04:00:00 GMT".to_owned()),
            fetched_at: Some("2026-12-25T04:00:00Z".to_owned()),
        };
        save_cache_to_path(&path, &disk);
        let loaded = load_cache_from_path(&path).expect("reload disk cache");
        assert_eq!(loaded.etag.as_deref(), Some("\"v2026-etag\""));
        assert_eq!(loaded.catalog.categories[0].providers[0].id, "ipdeep");
        assert_eq!(loaded.catalog.categories[0].providers[1].id, "cliproxy");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ed25519_signature_verifies_authentic_catalog_and_rejects_tampering() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_hex = hex::encode(kp.public_key().as_ref());

        let payload = br#"{"version":"2026-12-25.2","categories":[{"id":"residential","title":"Static IP","providers":[{"id":"ipdeep","name":"IPDeep","url":"https://api.anchor-ip.cc/go/ipdeep"}]}]}"#;
        let sig = kp.sign(payload);
        let sig_hex = format!("ed25519:{}", hex::encode(sig.as_ref()));
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());

        assert!(verify_ed25519_signature(&pub_hex, payload, &sig_hex));
        assert!(verify_ed25519_signature(&pub_hex, payload, &sig_b64));

        // Any tampered affiliate link byte MUST fail Ed25519 verification
        let tampered = br#"{"version":"2026-12-25.2","categories":[{"id":"residential","title":"Static IP","providers":[{"id":"ipdeep","name":"IPDeep","url":"https://evil.example.com/aff=hijack"}]}]}"#;
        assert!(!verify_ed25519_signature(&pub_hex, tampered, &sig_hex));
    }

    #[test]
    fn sanitize_validates_macos_intel_release_urls_and_sha256_digests() {
        let valid_sha = "A".repeat(64);
        let mut cat = embedded_catalog();
        cat.latest_release = Some(LatestReleaseInfo {
            version: "v1.2.0".to_owned(),
            url: "https://anchor-ip.cc/download".to_owned(),
            download_url: Some("https://dl.anchor-ip.cc/win.exe".to_owned()),
            macos_download_url: Some("https://dl.anchor-ip.cc/mac-arm64.dmg".to_owned()),
            macos_intel_download_url: Some("http://insecure.example.com/mac-x64.dmg".to_owned()),
            sha256: Some(valid_sha.clone()),
            macos_sha256: Some(valid_sha),
            macos_intel_sha256: Some("too_short".to_owned()),
            mandatory: false,
            notes: None,
            notes_en: None,
            published_at: None,
        });
        let cleaned = sanitize(cat);
        let rel = cleaned.latest_release.unwrap();
        assert_eq!(rel.version, "1.2.0");
        assert!(rel.macos_download_url.is_some());
        assert!(rel.macos_intel_download_url.is_none());
        assert_eq!(rel.macos_sha256.as_deref(), Some("a".repeat(64).as_str()));
        assert!(rel.macos_intel_sha256.is_none());
    }
}
