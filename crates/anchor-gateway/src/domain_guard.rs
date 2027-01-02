use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Heavy OS / browser / launcher auto-update domains blocked at gateway level
/// when a line opts in to `block_heavy_updates` (saves metered residential GBs even for
/// AdsPower, desktop apps, and isolated browsers that bypass Chrome PAC).
pub const DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS: &[&str] = &[
    "gvt1.com",
    "update.googleapis.com",
    "dl.google.com",
    "windowsupdate.com",
    "download.windowsupdate.com",
    "swcdn.apple.com",
    "updates-http.cdn-apple.com",
    "steamcontent.com",
];

/// Strictly domestic Mainland China domains & CDNs routed natively via local broadband
/// inside the `:18100` Smart Router so apps like Codex/Cursor opening `qq.com`, WeChat,
/// Feishu, or Taobao never trigger overseas-IP risk alerts or burn residential proxy quota.
/// Explicit fixed-line rules in `policy.routes` / `temp_overrides` ALWAYS take priority.
pub const DEFAULT_DOMESTIC_DIRECT_DOMAINS: &[&str] = &[
    "cn",
    "qq.com",
    "gtimg.com",
    "gtimg.cn",
    "qpic.cn",
    "qlogo.cn",
    "myqcloud.com",
    "qcloud.com",
    "tencent.com",
    "tencent-cloud.net",
    "tenpay.com",
    "servicewechat.com",
    "weiyun.com",
    "baidu.com",
    "bdstatic.com",
    "bdimg.com",
    "baidubce.com",
    "bcebos.com",
    "taobao.com",
    "tmall.com",
    "1688.com",
    "mmstat.com",
    "alipay.com",
    "alipayobjects.com",
    "aliyun.com",
    "aliyuncs.com",
    "dingtalk.com",
    "cainiao.com",
    "ele.me",
    "jd.com",
    "360buyimg.com",
    "jdcloud.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "dpfile.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "pddpic.com",
    "ctrip.com",
    "c-ctrip.com",
    "xiaojukeji.com",
    "vip.com",
    "douyin.com",
    "douyincdn.com",
    "douyinvod.com",
    "iesdouyin.com",
    "toutiao.com",
    "snssdk.com",
    "pstatp.com",
    "byteimg.com",
    "zijieapi.com",
    "volcengine.com",
    "volces.com",
    "feishucdn.com",
    "bilibili.com",
    "bilivideo.com",
    "hdslb.com",
    "biliapi.net",
    "xiaohongshu.com",
    "xhscdn.com",
    "kuaishou.com",
    "yximgs.com",
    "zhihu.com",
    "zhimg.com",
    "weibo.com",
    "sina.com",
    "douban.com",
    "doubanio.com",
    "hupu.com",
    "163.com",
    "126.com",
    "126.net",
    "127.net",
    "netease.com",
    "ydstatic.com",
    "sohu.com",
    "itc.cn",
    "iqiyi.com",
    "qiyipic.com",
    "youku.com",
    "ykimg.com",
    "mgtv.com",
    "ximalaya.com",
    "xmcdn.com",
    "gitee.com",
    "csdn.net",
    "csdnimg.cn",
    "oschina.net",
    "51cto.com",
    "cnblogs.com",
    "npmmirror.com",
    "huaweicloud.com",
    "huawei.com",
    "vmall.com",
    "xiaomi.com",
    "mi.com",
    "miui.com",
    "oppo.com",
    "vivo.com",
    "wps.com",
    "deepseek.com",
    "zhipuai.cn",
    "baichuan-ai.com",
    "aliyunpan.com",
    "123pan.com",
    "123pan.cn",
    "115.com",
    "115cdn.net",
    "115cdn.com",
    "115img.com",
    "anxia.com",
    "baidupcs.com",
    "aliyundrive.com",
    "alipan.com",
    "quark.cn",
    "myquark.cn",
    "139.com",
    "xunlei.com",
    "sandai.net",
    "thundercdn.com",
    "lanzou.com",
    "lanzoui.com",
    "lanzoux.com",
    "lanzouv.com",
    "lanzouy.com",
    "ctfile.com",
    "steamchina.com",
    "clngaa.com",
    "eccdnx.com",
    "bscstorage.net",
];

// Sorted, non-overlapping major Mainland China APNIC/CNNIC IPv4 blocks (network u32, prefix len).
const DOMESTIC_CN_IPV4_CIDRS: &[(u32, u8)] = &[
    (u32::from_be_bytes([1, 12, 0, 0]), 14),
    (u32::from_be_bytes([14, 16, 0, 0]), 12),
    (u32::from_be_bytes([14, 104, 0, 0]), 13),
    (u32::from_be_bytes([14, 112, 0, 0]), 12),
    (u32::from_be_bytes([14, 144, 0, 0]), 12),
    (u32::from_be_bytes([14, 204, 0, 0]), 14),
    (u32::from_be_bytes([14, 208, 0, 0]), 12),
    (u32::from_be_bytes([27, 8, 0, 0]), 13),
    (u32::from_be_bytes([27, 16, 0, 0]), 12),
    (u32::from_be_bytes([27, 36, 0, 0]), 14),
    (u32::from_be_bytes([27, 148, 0, 0]), 14),
    (u32::from_be_bytes([27, 152, 0, 0]), 13),
    (u32::from_be_bytes([27, 184, 0, 0]), 13),
    (u32::from_be_bytes([36, 32, 0, 0]), 11),
    (u32::from_be_bytes([36, 96, 0, 0]), 11),
    (u32::from_be_bytes([36, 128, 0, 0]), 10),
    (u32::from_be_bytes([39, 64, 0, 0]), 11),
    (u32::from_be_bytes([39, 96, 0, 0]), 11),
    (u32::from_be_bytes([39, 128, 0, 0]), 10),
    (u32::from_be_bytes([42, 48, 0, 0]), 12),
    (u32::from_be_bytes([42, 80, 0, 0]), 12),
    (u32::from_be_bytes([42, 120, 0, 0]), 13),
    (u32::from_be_bytes([42, 176, 0, 0]), 12),
    (u32::from_be_bytes([42, 192, 0, 0]), 11),
    (u32::from_be_bytes([42, 224, 0, 0]), 11),
    (u32::from_be_bytes([49, 4, 0, 0]), 14),
    (u32::from_be_bytes([49, 64, 0, 0]), 11),
    (u32::from_be_bytes([58, 16, 0, 0]), 12),
    (u32::from_be_bytes([58, 32, 0, 0]), 11),
    (u32::from_be_bytes([58, 208, 0, 0]), 12),
    (u32::from_be_bytes([58, 240, 0, 0]), 12),
    (u32::from_be_bytes([59, 32, 0, 0]), 11),
    (u32::from_be_bytes([59, 64, 0, 0]), 11),
    (u32::from_be_bytes([59, 108, 0, 0]), 14),
    (u32::from_be_bytes([59, 172, 0, 0]), 14),
    (u32::from_be_bytes([60, 0, 0, 0]), 11),
    (u32::from_be_bytes([60, 160, 0, 0]), 11),
    (u32::from_be_bytes([60, 208, 0, 0]), 12),
    (u32::from_be_bytes([61, 48, 0, 0]), 13),
    (u32::from_be_bytes([61, 128, 0, 0]), 10),
    (u32::from_be_bytes([101, 64, 0, 0]), 10),
    (u32::from_be_bytes([101, 200, 0, 0]), 13),
    (u32::from_be_bytes([101, 224, 0, 0]), 12),
    (u32::from_be_bytes([106, 2, 0, 0]), 15),
    (u32::from_be_bytes([106, 4, 0, 0]), 14),
    (u32::from_be_bytes([106, 8, 0, 0]), 13),
    (u32::from_be_bytes([106, 16, 0, 0]), 12),
    (u32::from_be_bytes([106, 32, 0, 0]), 12),
    (u32::from_be_bytes([106, 56, 0, 0]), 13),
    (u32::from_be_bytes([106, 80, 0, 0]), 12),
    (u32::from_be_bytes([106, 112, 0, 0]), 12),
    (u32::from_be_bytes([110, 80, 0, 0]), 13),
    (u32::from_be_bytes([110, 176, 0, 0]), 12),
    (u32::from_be_bytes([110, 240, 0, 0]), 12),
    (u32::from_be_bytes([111, 0, 0, 0]), 10),
    (u32::from_be_bytes([111, 128, 0, 0]), 11),
    (u32::from_be_bytes([111, 160, 0, 0]), 13),
    (u32::from_be_bytes([111, 170, 0, 0]), 15),
    (u32::from_be_bytes([111, 172, 0, 0]), 14),
    (u32::from_be_bytes([111, 176, 0, 0]), 13),
    (u32::from_be_bytes([111, 192, 0, 0]), 11),
    (u32::from_be_bytes([111, 224, 0, 0]), 13),
    (u32::from_be_bytes([112, 0, 0, 0]), 10),
    (u32::from_be_bytes([112, 64, 0, 0]), 11),
    (u32::from_be_bytes([112, 96, 0, 0]), 13),
    (u32::from_be_bytes([112, 112, 0, 0]), 14),
    (u32::from_be_bytes([112, 122, 0, 0]), 15),
    (u32::from_be_bytes([112, 124, 0, 0]), 14),
    (u32::from_be_bytes([113, 0, 0, 0]), 12),
    (u32::from_be_bytes([113, 56, 0, 0]), 13),
    (u32::from_be_bytes([113, 64, 0, 0]), 10),
    (u32::from_be_bytes([114, 80, 0, 0]), 12),
    (u32::from_be_bytes([114, 96, 0, 0]), 12),
    (u32::from_be_bytes([114, 112, 0, 0]), 12),
    (u32::from_be_bytes([114, 216, 0, 0]), 13),
    (u32::from_be_bytes([114, 240, 0, 0]), 12),
    (u32::from_be_bytes([115, 28, 0, 0]), 15),
    (u32::from_be_bytes([115, 192, 0, 0]), 11),
    (u32::from_be_bytes([116, 0, 0, 0]), 11),
    (u32::from_be_bytes([116, 62, 0, 0]), 16),
    (u32::from_be_bytes([116, 128, 0, 0]), 12),
    (u32::from_be_bytes([116, 192, 0, 0]), 12),
    (u32::from_be_bytes([116, 208, 0, 0]), 12),
    (u32::from_be_bytes([116, 224, 0, 0]), 11),
    (u32::from_be_bytes([117, 8, 0, 0]), 13),
    (u32::from_be_bytes([117, 24, 0, 0]), 13),
    (u32::from_be_bytes([117, 32, 0, 0]), 12),
    (u32::from_be_bytes([117, 60, 0, 0]), 14),
    (u32::from_be_bytes([117, 64, 0, 0]), 11),
    (u32::from_be_bytes([117, 128, 0, 0]), 10),
    (u32::from_be_bytes([118, 24, 0, 0]), 15),
    (u32::from_be_bytes([118, 72, 0, 0]), 13),
    (u32::from_be_bytes([118, 112, 0, 0]), 13),
    (u32::from_be_bytes([118, 178, 0, 0]), 16),
    (u32::from_be_bytes([118, 190, 0, 0]), 16),
    (u32::from_be_bytes([119, 0, 0, 0]), 13),
    (u32::from_be_bytes([119, 28, 0, 0]), 15),
    (u32::from_be_bytes([119, 96, 0, 0]), 13),
    (u32::from_be_bytes([119, 112, 0, 0]), 12),
    (u32::from_be_bytes([119, 128, 0, 0]), 12),
    (u32::from_be_bytes([119, 144, 0, 0]), 13),
    (u32::from_be_bytes([120, 24, 0, 0]), 14),
    (u32::from_be_bytes([120, 48, 0, 0]), 14),
    (u32::from_be_bytes([120, 55, 0, 0]), 16),
    (u32::from_be_bytes([120, 76, 0, 0]), 14),
    (u32::from_be_bytes([120, 192, 0, 0]), 10),
    (u32::from_be_bytes([121, 8, 0, 0]), 13),
    (u32::from_be_bytes([121, 32, 0, 0]), 13),
    (u32::from_be_bytes([121, 40, 0, 0]), 14),
    (u32::from_be_bytes([121, 224, 0, 0]), 12),
    (u32::from_be_bytes([122, 96, 0, 0]), 14),
    (u32::from_be_bytes([122, 224, 0, 0]), 12),
    (u32::from_be_bytes([123, 56, 0, 0]), 14),
    (u32::from_be_bytes([123, 112, 0, 0]), 12),
    (u32::from_be_bytes([123, 128, 0, 0]), 11),
    (u32::from_be_bytes([123, 206, 0, 0]), 15),
    (u32::from_be_bytes([124, 64, 0, 0]), 14),
    (u32::from_be_bytes([124, 160, 0, 0]), 13),
    (u32::from_be_bytes([124, 220, 0, 0]), 14),
    (u32::from_be_bytes([125, 32, 0, 0]), 12),
    (u32::from_be_bytes([125, 64, 0, 0]), 11),
    (u32::from_be_bytes([125, 112, 0, 0]), 12),
    (u32::from_be_bytes([139, 196, 0, 0]), 15),
    (u32::from_be_bytes([139, 198, 0, 0]), 15),
    (u32::from_be_bytes([139, 224, 0, 0]), 14),
    (u32::from_be_bytes([140, 206, 0, 0]), 15),
    (u32::from_be_bytes([150, 158, 0, 0]), 16),
    (u32::from_be_bytes([157, 255, 0, 0]), 16),
    (u32::from_be_bytes([171, 8, 0, 0]), 13),
    (u32::from_be_bytes([171, 34, 0, 0]), 15),
    (u32::from_be_bytes([171, 208, 0, 0]), 12),
    (u32::from_be_bytes([175, 0, 0, 0]), 12),
    (u32::from_be_bytes([175, 24, 0, 0]), 14),
    (u32::from_be_bytes([175, 152, 0, 0]), 13),
    (u32::from_be_bytes([180, 76, 0, 0]), 16),
    (u32::from_be_bytes([180, 96, 0, 0]), 11),
    (u32::from_be_bytes([180, 152, 0, 0]), 13),
    (u32::from_be_bytes([180, 160, 0, 0]), 12),
    (u32::from_be_bytes([182, 40, 0, 0]), 13),
    (u32::from_be_bytes([182, 61, 0, 0]), 16),
    (u32::from_be_bytes([182, 92, 0, 0]), 16),
    (u32::from_be_bytes([182, 96, 0, 0]), 11),
    (u32::from_be_bytes([182, 128, 0, 0]), 11),
    (u32::from_be_bytes([182, 254, 0, 0]), 16),
    (u32::from_be_bytes([183, 0, 0, 0]), 10),
    (u32::from_be_bytes([183, 128, 0, 0]), 11),
    (u32::from_be_bytes([183, 192, 0, 0]), 10),
    (u32::from_be_bytes([202, 96, 0, 0]), 12),
    (u32::from_be_bytes([203, 195, 128, 0]), 17),
    (u32::from_be_bytes([210, 21, 0, 0]), 16),
    (u32::from_be_bytes([211, 90, 0, 0]), 15),
    (u32::from_be_bytes([211, 136, 0, 0]), 13),
    (u32::from_be_bytes([218, 0, 0, 0]), 11),
    (u32::from_be_bytes([218, 56, 0, 0]), 13),
    (u32::from_be_bytes([218, 64, 0, 0]), 11),
    (u32::from_be_bytes([219, 128, 0, 0]), 11),
    (u32::from_be_bytes([220, 160, 0, 0]), 11),
    (u32::from_be_bytes([220, 181, 0, 0]), 16),
    (u32::from_be_bytes([221, 0, 0, 0]), 12),
    (u32::from_be_bytes([221, 176, 0, 0]), 12),
    (u32::from_be_bytes([221, 192, 0, 0]), 11),
    (u32::from_be_bytes([221, 224, 0, 0]), 12),
    (u32::from_be_bytes([222, 64, 0, 0]), 11),
    (u32::from_be_bytes([222, 128, 0, 0]), 12),
    (u32::from_be_bytes([222, 168, 0, 0]), 13),
    (u32::from_be_bytes([222, 176, 0, 0]), 12),
    (u32::from_be_bytes([222, 192, 0, 0]), 11),
    (u32::from_be_bytes([222, 240, 0, 0]), 12),
    (u32::from_be_bytes([223, 4, 0, 0]), 14),
    (u32::from_be_bytes([223, 64, 0, 0]), 11),
    (u32::from_be_bytes([223, 96, 0, 0]), 12),
    (u32::from_be_bytes([223, 104, 0, 0]), 13),
    (u32::from_be_bytes([223, 166, 0, 0]), 15),
];

pub fn is_likely_domestic_cn_ipv4(ip: IpAddr) -> bool {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return false,
        },
    };
    let o = v4.octets();
    if v4.is_loopback()
        || v4.is_private()
        || v4.is_unspecified()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
    {
        return false;
    }
    let val = u32::from(v4);
    DOMESTIC_CN_IPV4_CIDRS.iter().any(|&(net, prefix)| {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        (val & mask) == (net & mask)
    })
}

/// Returns deterministic specificity rank `(kind, primary, len)` so more-specific rules
/// ALWAYS outrank broader parent rules regardless of insertion order:
/// exact IP (`3`) > IPv4 CIDR by prefix length (`2`) > domain by label count & length (`1`).
pub fn rule_pattern_specificity(pattern: &str) -> (u8, usize, usize) {
    let norm = normalize_rule_pattern(pattern);
    if norm.is_empty() {
        return (0, 0, 0);
    }
    if norm.parse::<IpAddr>().is_ok() {
        return (3, 128, norm.len());
    }
    if let Some((net, prefix_str)) = norm.split_once('/')
        && net.parse::<Ipv4Addr>().is_ok()
        && let Ok(prefix) = prefix_str.parse::<u8>()
        && prefix <= 32
    {
        return (2, prefix as usize, norm.len());
    }
    (1, norm.split('.').count(), norm.len())
}

/// Matches explicit user-configured physical-direct rules (exact domain, subdomain, `*.domain`,
/// single IP, or IPv4 CIDR). Picks highest specificity when multiple patterns match.
pub fn match_custom_direct_domain(raw_host: &str, custom_direct: &[String]) -> Option<String> {
    let host = normalize_target_host(raw_host);
    if host.is_empty() || is_loopback_host(&host) {
        return None;
    }
    let mut best: Option<((u8, usize, usize), String)> = None;
    for custom in custom_direct {
        let pat = normalize_rule_pattern(custom);
        if !pat.is_empty() && rule_matches_host(&host, &pat) {
            let spec = rule_pattern_specificity(&pat);
            if best.as_ref().is_none_or(|(b, _)| spec > *b) {
                best = Some((spec, pat));
            }
        }
    }
    best.map(|(_, p)| p)
}

pub fn match_domestic_direct_domain(raw_host: &str, extra_direct: &[String]) -> Option<String> {
    let host = normalize_target_host(raw_host);
    if host.is_empty() || is_loopback_host(&host) {
        return None;
    }
    let mut best: Option<((u8, usize, usize), String)> = None;
    for rule in DEFAULT_DOMESTIC_DIRECT_DOMAINS {
        if rule_matches_host(&host, rule) {
            let spec = rule_pattern_specificity(rule);
            if best.as_ref().is_none_or(|(b, _)| spec > *b) {
                best = Some((spec, (*rule).to_owned()));
            }
        }
    }
    for custom in extra_direct {
        let pat = normalize_rule_pattern(custom);
        if !pat.is_empty() && rule_matches_host(&host, &pat) {
            let spec = rule_pattern_specificity(&pat);
            if best.as_ref().is_none_or(|(b, _)| spec > *b) {
                best = Some((spec, pat));
            }
        }
    }
    if let Some((_, p)) = best {
        return Some(p);
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_likely_domestic_cn_ipv4(ip)
    {
        return Some("cn-ipv4".to_owned());
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum DomainGuardMode {
    #[default]
    Off,
    Blacklist,
    StrictWhitelist,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LineDomainGuard {
    #[serde(default)]
    pub mode: DomainGuardMode,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub block_heavy_updates: bool,
}

impl LineDomainGuard {
    pub fn has_effective_rules(&self) -> bool {
        let has_clean_rule = self
            .rules
            .iter()
            .any(|r| !normalize_rule_pattern(r).is_empty());
        match self.mode {
            DomainGuardMode::Off => self.block_heavy_updates,
            DomainGuardMode::Blacklist => has_clean_rule || self.block_heavy_updates,
            DomainGuardMode::StrictWhitelist => {
                has_clean_rule
                    || self.rules.iter().any(|r| !r.trim().is_empty())
                    || self.block_heavy_updates
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DomainGuardPolicies {
    #[serde(default)]
    pub global_enabled: bool,
    #[serde(default)]
    pub lines: HashMap<String, LineDomainGuard>,
}

impl DomainGuardPolicies {
    pub fn is_active_for_line(&self, line_id: &str) -> bool {
        self.global_enabled
            && self
                .lines
                .get(line_id)
                .is_some_and(LineDomainGuard::has_effective_rules)
    }

    /// Evaluates whether an outbound connection to `target_host` on `line_id` is allowed.
    /// Loopback addresses (`127.0.0.1`, `::1`, `localhost`) are ALWAYS allowed so local
    /// verification pages (`/verify`) and local API calls are never locked out.
    pub fn evaluate(&self, line_id: &str, target_host: &str) -> DomainGuardDecision {
        if !self.global_enabled {
            return DomainGuardDecision::Allow;
        }
        let Some(guard) = self.lines.get(line_id) else {
            return DomainGuardDecision::Allow;
        };
        let host = normalize_target_host(target_host);
        if host.is_empty() {
            if guard.mode == DomainGuardMode::StrictWhitelist {
                return DomainGuardDecision::Block {
                    reason: "专线严格白名单拦截：目标主机名为空或格式无效".to_owned(),
                    matched_rule: None,
                };
            }
            return DomainGuardDecision::Allow;
        }
        if is_loopback_host(&host) {
            return DomainGuardDecision::Allow;
        }

        let clean_rules: Vec<String> = guard
            .rules
            .iter()
            .map(|r| normalize_rule_pattern(r))
            .filter(|r| !r.is_empty())
            .collect();

        match guard.mode {
            DomainGuardMode::Off => {
                if guard.block_heavy_updates
                    && let Some(heavy) = match_heavy_update_domain(&host)
                {
                    return DomainGuardDecision::Block {
                        reason: format!("网关省流拦截更新域（命中 {heavy}）"),
                        matched_rule: Some(heavy.to_owned()),
                    };
                }
                DomainGuardDecision::Allow
            }
            DomainGuardMode::Blacklist => {
                if guard.block_heavy_updates
                    && let Some(heavy) = match_heavy_update_domain(&host)
                {
                    return DomainGuardDecision::Block {
                        reason: format!("网关省流拦截更新域（命中 {heavy}）"),
                        matched_rule: Some(heavy.to_owned()),
                    };
                }
                if let Some(matched) = clean_rules
                    .iter()
                    .find(|rule| rule_matches_host(&host, rule))
                {
                    return DomainGuardDecision::Block {
                        reason: format!("专线域名防火墙拦截：命中黑名单 {matched}"),
                        matched_rule: Some(matched.clone()),
                    };
                }
                DomainGuardDecision::Allow
            }
            DomainGuardMode::StrictWhitelist => {
                if clean_rules.is_empty() {
                    // Fail-Closed if non-empty rules were configured but all failed syntax normalization
                    // (e.g. unsupported IPv6 CIDR). Only fail-safe Allow when rules array is genuinely blank.
                    if self_has_non_empty_raw_rules(&guard.rules) {
                        return DomainGuardDecision::Block {
                            reason: "专线严格白名单拦截：白名单规则格式无效，已按防漏策略阻断".to_owned(),
                            matched_rule: None,
                        };
                    }
                    if guard.block_heavy_updates
                        && let Some(heavy) = match_heavy_update_domain(&host)
                    {
                        return DomainGuardDecision::Block {
                            reason: format!("网关省流拦截更新域（命中 {heavy}）"),
                            matched_rule: Some(heavy.to_owned()),
                        };
                    }
                    return DomainGuardDecision::Allow;
                }
                if clean_rules.iter().any(|rule| rule_matches_host(&host, rule)) {
                    return DomainGuardDecision::Allow;
                }
                if guard.block_heavy_updates
                    && let Some(heavy) = match_heavy_update_domain(&host)
                {
                    return DomainGuardDecision::Block {
                        reason: format!("网关省流拦截更新域（命中 {heavy}）"),
                        matched_rule: Some(heavy.to_owned()),
                    };
                }
                DomainGuardDecision::Block {
                    reason: format!("专线严格白名单拦截：{host} 未在允许列表内"),
                    matched_rule: None,
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainGuardDecision {
    Allow,
    Block {
        reason: String,
        matched_rule: Option<String>,
    },
}

fn match_heavy_update_domain(host: &str) -> Option<&'static str> {
    DEFAULT_GATEWAY_HEAVY_UPDATE_DOMAINS
        .iter()
        .copied()
        .find(|d| rule_matches_host(host, d))
}

fn self_has_non_empty_raw_rules(rules: &[String]) -> bool {
    rules.iter().any(|r| !r.trim().is_empty())
}

/// Returns `true` for non-canonical numeric/octal/hex IPv4 literals (e.g. `127.1`, `0177.0.0.1`,
/// `2130706433`, `0x7f000001`) that bypass string/IpAddr checks while OS `getaddrinfo` resolves them.
pub fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.');
    if h.is_empty() {
        return false;
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    let all_numeric_parts = parts.iter().all(|p| {
        if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            p.bytes().all(|b| b.is_ascii_digit())
        }
    });
    if !all_numeric_parts {
        return false;
    }
    if parts.len() != 4 {
        return true;
    }
    parts.iter().any(|p| {
        p.starts_with("0x") || p.starts_with("0X") || (p.len() > 1 && p.starts_with('0'))
    }) || h.parse::<Ipv4Addr>().is_err()
}

/// Validates a SOCKS5 `ATYP=0x03` domain name so userinfo (`@`), brackets (`[`), colons (`:`),
/// slashes (`/`), non-canonical numeric IPv4, or ASCII control/CRLF characters can never smuggle past host normalization.
pub fn validate_socks_domain(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("empty or oversized SOCKS5 domain");
    }
    if trimmed.bytes().any(|b| {
        b <= 0x20
            || b >= 0x7f
            || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b'[' | b']' | b':')
    }) {
        return Err("illegal character in SOCKS5 domain");
    }
    if is_non_canonical_numeric_ipv4(trimmed) {
        return Err("non-canonical numeric IPv4 literal rejected");
    }
    Ok(trimmed.to_owned())
}

/// Normalizes an inbound proxy target host (from SOCKS5 ATYP or HTTP CONNECT/URL)
/// to defeat case, port-suffix, IPv6 bracket, IPv4-mapped IPv6 (`::ffff:x.x.x.x`),
/// trailing FQDN dot (`claude.ai.`), and bracket/colon truncation smuggling (`[claude.ai]@evil.com`).
pub fn normalize_target_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
        })
    {
        return String::new();
    }
    let unbracketed = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return String::new();
        };
        if inner.parse::<Ipv6Addr>().is_err() {
            return String::new();
        }
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return String::new();
            };
            if port_str.parse::<u16>().ok().filter(|p| *p > 0).is_none() {
                return String::new();
            }
        }
        inner
    } else if trimmed.parse::<IpAddr>().is_ok() {
        trimmed
    } else if trimmed.contains('[') || trimmed.contains(']') {
        return String::new();
    } else if let Some((host_part, port_str)) = trimmed.split_once(':') {
        if host_part.is_empty()
            || port_str.contains(':')
            || port_str.parse::<u16>().ok().filter(|p| *p > 0).is_none()
        {
            return String::new();
        }
        host_part
    } else {
        trimmed
    };
    let candidate = unbracketed
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(v6) = candidate.parse::<Ipv6Addr>() {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return v4.to_string();
        }
        return v6.to_string();
    }
    if is_non_canonical_numeric_ipv4(&candidate) {
        return String::new();
    }
    candidate
}

/// Normalizes a user-configured rule entry (domain, wildcard `*.example.com`, URL, IP, or IPv4 CIDR).
pub fn normalize_rule_pattern(raw: &str) -> String {
    let s = raw.trim();
    let without_scheme = if s.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) {
        s[8..].trim()
    } else if s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
        s[7..].trim()
    } else {
        s
    };
    if without_scheme.is_empty() {
        return String::new();
    }
    if let Some((ip_part, prefix_part)) = without_scheme.split_once('/') {
        let bare_ip = ip_part
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if !prefix_part.contains('/')
            && let Ok(v4) = bare_ip.parse::<Ipv4Addr>()
            && let Ok(prefix) = prefix_part.trim().parse::<u8>()
            && prefix <= 32
        {
            let mask: u32 = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            let net = Ipv4Addr::from(u32::from(v4) & mask);
            return format!("{net}/{prefix}");
        }
        // Reject unsupported IPv6 CIDR notation (`2001:db8::/32` or `[2001:db8::]/32`) instead of truncating to single IP,
        // without rejecting `https://[2001:db8::1]/chat` or `https://host:port/path` URL rules.
        let prefix_digits_only = !prefix_part.trim().is_empty()
            && prefix_part.trim().bytes().all(|b| b.is_ascii_digit());
        if !ip_part.trim().starts_with('[') && bare_ip.parse::<Ipv6Addr>().is_ok() {
            return String::new();
        }
        if ip_part.trim().starts_with('[') && prefix_digits_only && bare_ip.parse::<Ipv6Addr>().is_ok() {
            return String::new();
        }
    }
    let host_part = without_scheme.split('/').next().unwrap_or("");
    normalize_target_host(host_part)
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_owned()
}

pub fn is_loopback_host(normalized_host: &str) -> bool {
    if normalized_host == "localhost" || normalized_host.ends_with(".localhost") {
        return true;
    }
    normalized_host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

pub fn rule_matches_host(normalized_host: &str, normalized_rule: &str) -> bool {
    if normalized_host.is_empty() || normalized_rule.is_empty() {
        return false;
    }
    if let Some((net_str, prefix_str)) = normalized_rule.split_once('/')
        && let (Ok(net_ip), Ok(prefix), Ok(host_ip)) = (
            net_str.parse::<Ipv4Addr>(),
            prefix_str.parse::<u8>(),
            normalized_host.parse::<Ipv4Addr>(),
        )
        && prefix <= 32
    {
        let mask: u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        return (u32::from(host_ip) & mask) == (u32::from(net_ip) & mask);
    }
    if normalized_rule.parse::<IpAddr>().is_ok() {
        return normalized_host == normalized_rule;
    }
    normalized_host == normalized_rule
        || normalized_host.ends_with(&format!(".{normalized_rule}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policies_with(line_id: &str, guard: LineDomainGuard, global_enabled: bool) -> DomainGuardPolicies {
        let mut lines = HashMap::new();
        lines.insert(line_id.to_owned(), guard);
        DomainGuardPolicies {
            global_enabled,
            lines,
        }
    }

    #[test]
    fn non_canonical_numeric_ipv4_is_rejected_without_blocking_real_domains() {
        for bad in ["127.1", "0177.0.0.1", "2130706433", "0x7f000001", "2689558538"] {
            assert!(is_non_canonical_numeric_ipv4(bad), "expected reject for {bad}");
            assert_eq!(normalize_target_host(bad), "");
            assert!(validate_socks_domain(bad).is_err());
        }
        assert_eq!(normalize_target_host("127.0.0.1"), "127.0.0.1");
        assert_eq!(normalize_target_host("160.79.104.10"), "160.79.104.10");
        assert_eq!(normalize_target_host("163.com"), "163.com");
        assert_eq!(normalize_target_host("12306.cn"), "12306.cn");
    }

    #[test]
    fn global_toggle_off_allows_everything() {
        let p = policies_with(
            "l1",
            LineDomainGuard {
                mode: DomainGuardMode::StrictWhitelist,
                rules: vec!["claude.ai".to_owned()],
                block_heavy_updates: true,
            },
            false,
        );
        assert_eq!(p.evaluate("l1", "tiktok.com"), DomainGuardDecision::Allow);
        assert_eq!(p.evaluate("l1", "windowsupdate.com"), DomainGuardDecision::Allow);
        assert!(!p.is_active_for_line("l1"));
    }

    #[test]
    fn loopback_is_always_exempt_from_strict_whitelist() {
        let p = policies_with(
            "l1",
            LineDomainGuard {
                mode: DomainGuardMode::StrictWhitelist,
                rules: vec!["claude.ai".to_owned()],
                block_heavy_updates: true,
            },
            true,
        );
        assert_eq!(p.evaluate("l1", "127.0.0.1"), DomainGuardDecision::Allow);
        assert_eq!(p.evaluate("l1", "127.0.0.1:18199"), DomainGuardDecision::Allow);
        assert_eq!(p.evaluate("l1", "[::1]:18199"), DomainGuardDecision::Allow);
        assert_eq!(p.evaluate("l1", "LOCALHOST."), DomainGuardDecision::Allow);
    }

    #[test]
    fn blacklist_defeats_trailing_dot_case_and_cidr() {
        let p = policies_with(
            "l1",
            LineDomainGuard {
                mode: DomainGuardMode::Blacklist,
                rules: vec!["*.tiktok.com".to_owned(), "160.79.104.0/23".to_owned()],
                block_heavy_updates: true,
            },
            true,
        );
        assert!(matches!(
            p.evaluate("l1", "SELLER-US.TIKTOK.COM.:443"),
            DomainGuardDecision::Block { .. }
        ));
        assert!(matches!(
            p.evaluate("l1", "160.79.105.42"),
            DomainGuardDecision::Block { .. }
        ));
        assert!(matches!(
            p.evaluate("l1", "dl.google.com"),
            DomainGuardDecision::Block { .. }
        ));
        assert_eq!(p.evaluate("l1", "api.anthropic.com"), DomainGuardDecision::Allow);
        // Suffix boundary check: `not-tiktok.com` must NOT match `tiktok.com`
        assert_eq!(p.evaluate("l1", "not-tiktok.com"), DomainGuardDecision::Allow);
    }

    #[test]
    fn strict_whitelist_blocks_unlisted_and_allows_listed_including_cidr() {
        let p = policies_with(
            "l1",
            LineDomainGuard {
                mode: DomainGuardMode::StrictWhitelist,
                rules: vec![
                    "https://claude.ai/chat".to_owned(),
                    "anthropic.com".to_owned(),
                    "160.79.104.0/23".to_owned(),
                ],
                block_heavy_updates: false,
            },
            true,
        );
        assert_eq!(p.evaluate("l1", "claude.ai"), DomainGuardDecision::Allow);
        assert_eq!(p.evaluate("l1", "API.ANTHROPIC.COM."), DomainGuardDecision::Allow);
        assert_eq!(p.evaluate("l1", "160.79.104.10"), DomainGuardDecision::Allow);
        assert!(matches!(
            p.evaluate("l1", "amazon.com"),
            DomainGuardDecision::Block { .. }
        ));
        assert!(matches!(
            p.evaluate("l1", "160.79.106.1"),
            DomainGuardDecision::Block { .. }
        ));
    }

    #[test]
    fn off_mode_with_heavy_update_toggle_still_saves_bandwidth() {
        let p = policies_with(
            "l1",
            LineDomainGuard {
                mode: DomainGuardMode::Off,
                rules: Vec::new(),
                block_heavy_updates: true,
            },
            true,
        );
        assert!(p.is_active_for_line("l1"));
        assert!(matches!(
            p.evaluate("l1", "edgedl.gvt1.com"),
            DomainGuardDecision::Block { .. }
        ));
        assert_eq!(p.evaluate("l1", "claude.ai"), DomainGuardDecision::Allow);
    }

    #[test]
    fn unwraps_ipv4_mapped_ipv6_for_cidr_loopback_and_blocks_empty_host_in_whitelist() {
        assert_eq!(normalize_target_host("::ffff:160.79.104.10"), "160.79.104.10");
        assert_eq!(normalize_target_host("[::FFFF:127.0.0.1]:18199"), "127.0.0.1");
        assert_eq!(normalize_target_host("0:0:0:0:0:ffff:a04f:680a"), "160.79.104.10");
        assert!(is_loopback_host(&normalize_target_host("[::ffff:127.0.0.1]")));

        let wl = policies_with(
            "l1",
            LineDomainGuard {
                mode: DomainGuardMode::StrictWhitelist,
                rules: vec!["160.79.104.0/23".to_owned()],
                block_heavy_updates: false,
            },
            true,
        );
        assert_eq!(wl.evaluate("l1", "::ffff:160.79.104.10"), DomainGuardDecision::Allow);
        assert_eq!(wl.evaluate("l1", "[::ffff:127.0.0.1]:18199"), DomainGuardDecision::Allow);
        assert!(matches!(
            wl.evaluate("l1", "::ffff:198.51.100.7"),
            DomainGuardDecision::Block { .. }
        ));
        assert!(matches!(
            wl.evaluate("l1", ""),
            DomainGuardDecision::Block { .. }
        ));
        assert!(matches!(
            wl.evaluate("l1", "   .  "),
            DomainGuardDecision::Block { .. }
        ));

        let bl = policies_with(
            "l1",
            LineDomainGuard {
                mode: DomainGuardMode::Blacklist,
                rules: vec!["160.79.104.0/23".to_owned()],
                block_heavy_updates: false,
            },
            true,
        );
        assert!(matches!(
            bl.evaluate("l1", "[::ffff:160.79.105.9]:443"),
            DomainGuardDecision::Block { .. }
        ));
    }

    #[test]
    fn rejects_spoofed_bracket_authority_and_fails_closed_when_whitelist_rules_invalid() {
        let wl = policies_with(
            "l1",
            LineDomainGuard {
                mode: DomainGuardMode::StrictWhitelist,
                rules: vec!["claude.ai".to_owned()],
                block_heavy_updates: false,
            },
            true,
        );
        assert!(matches!(
            wl.evaluate("l1", "[claude.ai]@evil.com:443"),
            DomainGuardDecision::Block { .. }
        ));
        assert!(matches!(
            wl.evaluate("l1", "claude.ai:443\r\nHost: evil.com"),
            DomainGuardDecision::Block { .. }
        ));
        assert!(validate_socks_domain("[claude.ai]@evil.com").is_err());

        // StrictWhitelist with non-empty but malformed rules (e.g. IPv6 CIDR) must fail closed, never open!
        let malformed_wl = policies_with(
            "l1",
            LineDomainGuard {
                mode: DomainGuardMode::StrictWhitelist,
                rules: vec!["[2001:db8::]/32".to_owned()],
                block_heavy_updates: false,
            },
            true,
        );
        assert!(matches!(
            malformed_wl.evaluate("l1", "example.com"),
            DomainGuardDecision::Block { .. }
        ));
        // Valid `host:port/path` URL rules must NOT be dropped by the IPv6 CIDR guard!
        assert_eq!(
            normalize_rule_pattern("https://app.example.com:8443/login"),
            "app.example.com"
        );
        assert_eq!(
            normalize_rule_pattern("https://[2001:db8::1]:8443/chat"),
            "2001:db8::1"
        );
        assert_eq!(
            normalize_rule_pattern("https://[2001:db8::1]/chat"),
            "2001:db8::1"
        );
        assert_eq!(normalize_rule_pattern("2001:db8::/32"), "");
        assert_eq!(normalize_rule_pattern("[2001:db8::]/32"), "");
    }

    #[test]
    fn cn_ipv4_excludes_overseas_apnic_and_specificity_orders_correctly() {
        // JP/TW/HK IPs that previously overlapped coarse /8-/10 supernets must NOT match CN
        assert!(!is_likely_domestic_cn_ipv4("111.240.1.1".parse().unwrap())); // TW
        assert!(!is_likely_domestic_cn_ipv4("106.104.1.1".parse().unwrap())); // TW
        assert!(!is_likely_domestic_cn_ipv4("113.32.1.1".parse().unwrap()));  // JP
        assert!(!is_likely_domestic_cn_ipv4("112.118.1.1".parse().unwrap())); // HK
        // Core CN public DNS & carrier blocks still match
        assert!(is_likely_domestic_cn_ipv4("223.5.5.5".parse().unwrap()));
        assert!(is_likely_domestic_cn_ipv4("119.29.29.29".parse().unwrap()));
        assert!(match_domestic_direct_domain("intl.alibabacloud.com", &[]).is_none());
        assert!(
            rule_pattern_specificity("aws.amazon.com") > rule_pattern_specificity("amazon.com")
        );
        assert!(
            rule_pattern_specificity("203.0.113.10") > rule_pattern_specificity("203.0.113.0/24")
        );
        assert!(
            rule_pattern_specificity("203.0.113.10/32") > rule_pattern_specificity("203.0.113.0/24")
        );
    }

    #[test]
    fn domestic_direct_matches_cn_and_qq_without_false_matching_overseas_sites() {
        assert_eq!(
            match_domestic_direct_domain("www.qq.com", &[]).as_deref(),
            Some("qq.com")
        );
        assert_eq!(
            match_domestic_direct_domain("open.feishu.cn", &[]).as_deref(),
            Some("cn")
        );
        assert_eq!(
            match_domestic_direct_domain("corp.internal.example", &["internal.example".to_owned()]).as_deref(),
            Some("internal.example")
        );
        assert!(match_domestic_direct_domain("edition.cnn.com", &[]).is_none());
        assert!(match_domestic_direct_domain("api.openai.com", &[]).is_none());
        assert!(match_domestic_direct_domain("claude.ai", &[]).is_none());
        assert!(match_domestic_direct_domain("www.tiktok.com", &[]).is_none());
        assert!(is_likely_domestic_cn_ipv4("114.114.114.114".parse().unwrap()));
        assert!(is_likely_domestic_cn_ipv4("223.5.5.5".parse().unwrap()));
        assert!(!is_likely_domestic_cn_ipv4("1.1.1.1".parse().unwrap()));
        assert!(!is_likely_domestic_cn_ipv4("8.8.8.8".parse().unwrap()));
        assert!(!is_likely_domestic_cn_ipv4("160.79.104.10".parse().unwrap()));
        assert!(!is_likely_domestic_cn_ipv4("127.0.0.1".parse().unwrap()));
    }
}
