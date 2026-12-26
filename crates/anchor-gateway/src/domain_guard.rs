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
            DomainGuardMode::Blacklist | DomainGuardMode::StrictWhitelist => {
                has_clean_rule || self.block_heavy_updates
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
                // Fail-safe: if user enabled StrictWhitelist without any valid rule entries
                // (e.g. hand-edited JSON), do not brick the whole line unless heavy-update block hits.
                if clean_rules.is_empty() {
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

/// Normalizes an inbound proxy target host (from SOCKS5 ATYP or HTTP CONNECT/URL)
/// to defeat case, port-suffix, IPv6 bracket, IPv4-mapped IPv6 (`::ffff:x.x.x.x`), and
/// trailing FQDN dot (`claude.ai.`) bypasses.
pub fn normalize_target_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let unbracketed = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if trimmed.parse::<IpAddr>().is_ok() {
        trimmed
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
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
    candidate
}

/// Normalizes a user-configured rule entry (domain, wildcard `*.example.com`, URL, IP, or IPv4 CIDR).
pub fn normalize_rule_pattern(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/')
        && !prefix_part.contains('/')
        && let Ok(v4) = ip_part.trim().parse::<Ipv4Addr>()
        && let Ok(prefix) = prefix_part.trim().parse::<u8>()
        && prefix <= 32
    {
        return format!("{v4}/{prefix}");
    }
    let host_part = trimmed.split('/').next().unwrap_or("");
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
        .is_ok_and(|ip| ip.is_loopback())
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
}
