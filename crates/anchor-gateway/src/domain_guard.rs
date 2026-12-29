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
            return format!("{v4}/{prefix}");
        }
        // Reject unsupported IPv6 CIDR notation (`2001:db8::/32` or `[2001:db8::]/32`) instead of truncating to single IP,
        // without rejecting `https://host:port/path` rules that contain a single port colon.
        if bare_ip.parse::<std::net::Ipv6Addr>().is_ok() {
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
    }
}
