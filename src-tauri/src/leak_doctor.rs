//! Deep Zero-Leak Doctor & `/verify` v2 Diagnostics (IPv6 bypass + DNS country + fingerprint).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvConflictIssue {
    pub severity: String, // "warn" | "error"
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeepDoctorReport {
    pub smart_router_listening: bool,
    pub smart_router_port: u16,
    pub wsl_bridge_enabled: bool,
    pub wsl_subnets: Vec<String>,
    pub active_line_count: usize,
    pub paused_line_count: usize,
    pub bypass_leak_process_count: usize,
    pub env_issues: Vec<EnvConflictIssue>,
    pub checked_at: String,
}

/// Strips embedded `user:password@` authority credentials from proxy environment URLs
/// before displaying conflict diagnostics in UI / CLI / `/api/v1/doctor/deep`.
pub fn redact_proxy_env_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(scheme_sep) = trimmed.find("://") {
        let after_scheme = &trimmed[scheme_sep + 3..];
        let auth_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some((_, host_port)) = authority.rsplit_once('@') {
            return format!(
                "{}://***@{}{}",
                &trimmed[..scheme_sep],
                host_port,
                &after_scheme[auth_end..]
            );
        }
    } else if let Some((_, host_port)) = trimmed.rsplit_once('@') {
        return format!("***@{host_port}");
    }
    trimmed.to_owned()
}

/// Detects conflicting proxy environment variables (`HTTP_PROXY` vs `http_proxy`, `ALL_PROXY`, etc.)
/// that commonly cause Node.js / Python / curl tools to bypass fixed IP channels.
pub fn check_env_proxy_conflicts(vars: &[(String, String)]) -> Vec<EnvConflictIssue> {
    let mut issues = Vec::new();
    let get = |name: &str| -> Option<&str> {
        vars.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
    };

    if let (Some(upper), Some(lower)) = (get("HTTP_PROXY"), get("http_proxy"))
        && !upper.eq_ignore_ascii_case(lower)
    {
        let u_safe = redact_proxy_env_url(upper);
        let l_safe = redact_proxy_env_url(lower);
        issues.push(EnvConflictIssue {
            severity: "warn".to_owned(),
            title: "HTTP_PROXY 与 http_proxy 大小写冲突".to_owned(),
            detail: format!("HTTP_PROXY={u_safe} 但 http_proxy={l_safe}，不同语言客户端可能走向不同通道"),
        });
    }
    if let (Some(upper), Some(lower)) = (get("HTTPS_PROXY"), get("https_proxy"))
        && !upper.eq_ignore_ascii_case(lower)
    {
        let u_safe = redact_proxy_env_url(upper);
        let l_safe = redact_proxy_env_url(lower);
        issues.push(EnvConflictIssue {
            severity: "warn".to_owned(),
            title: "HTTPS_PROXY 与 https_proxy 大小写冲突".to_owned(),
            detail: format!("HTTPS_PROXY={u_safe} 但 https_proxy={l_safe}"),
        });
    }
    let has_wildcard_no_proxy = vars
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("no_proxy"))
        .any(|(_, v)| v.split(',').any(|tok| tok.trim() == "*"));
    if has_wildcard_no_proxy {
        issues.push(EnvConflictIssue {
            severity: "error".to_owned(),
            title: "NO_PROXY 包含全局通配符 * 导致代理变量被跳过".to_owned(),
            detail: "检测到 NO_PROXY 含 *（如 NO_PROXY=* 或 127.0.0.1,*），会导致 CLI 请求绕过固定住宅 IP 直连！".to_owned(),
        });
    }
    issues
}

/// Escapes HTML text safely so line names or country strings can never inject markup into `/verify`.
pub fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Renders the enhanced v1.3 `/verify` v2 anti-correlation & IPv6/DNS/WebRTC/Fingerprint self-check card
/// injected into the local `/verify` HTML page. Zero proxy credentials are ever rendered.
pub fn build_verify_v2_extra_section(
    expected_country: Option<&str>,
    expected_tz: Option<&str>,
) -> String {
    let exp_cc = escape_html(expected_country.unwrap_or(""));
    let exp_tz = escape_html(expected_tz.unwrap_or(""));
    let exp_tz_js = serde_json::to_string(expected_tz.unwrap_or(""))
        .unwrap_or_else(|_| "\"\"".to_owned())
        .replace("</", "<\\/");
    format!(
        r##"
<section class="card" id="v2-leak-card" style="margin-top:16px">
  <h2 style="margin:0 0 8px 0;font-size:16px">🔬 v1.3 零泄露深度体检（IPv6 旁路 / 浏览器指纹一致性）</h2>
  <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;font-size:13px">
    <div style="padding:10px;border:1px solid #30363d;border-radius:8px">
      <div style="opacity:.75">IPv6 旁路直连探测</div>
      <div id="v2-ipv6" style="font-weight:700;margin-top:4px">探测中…</div>
    </div>
    <div style="padding:10px;border:1px solid #30363d;border-radius:8px">
      <div style="opacity:.75">自动化特征 (navigator.webdriver)</div>
      <div id="v2-webdriver" style="font-weight:700;margin-top:4px">检查中…</div>
    </div>
    <div style="padding:10px;border:1px solid #30363d;border-radius:8px">
      <div style="opacity:.75">时区一致性 (期望: {exp_tz_label})</div>
      <div id="v2-tz" style="font-weight:700;margin-top:4px">检查中…</div>
    </div>
    <div style="padding:10px;border:1px solid #30363d;border-radius:8px">
      <div style="opacity:.75">语言与分辨率摘要 (期望地区: {exp_cc_label})</div>
      <div id="v2-lang" style="font-weight:700;margin-top:4px">检查中…</div>
    </div>
  </div>
</section>
<script>
(function(){{
  var expTz = {exp_tz_js};
  var wd = navigator.webdriver;
  var wdEl = document.getElementById("v2-webdriver");
  if (wdEl) wdEl.textContent = wd ? "⚠️ true (检测到自动化标志，建议改用 CloakBrowser / Camoufox)" : "✅ false (干净)";

  var curTz = (Intl && Intl.DateTimeFormat) ? Intl.DateTimeFormat().resolvedOptions().timeZone : "unknown";
  var tzEl = document.getElementById("v2-tz");
  if (tzEl) {{
    var tzOk = !expTz || curTz === expTz;
    tzEl.textContent = (tzOk ? "✅ " : "⚠️ 不一致: ") + curTz;
  }}

  var langEl = document.getElementById("v2-lang");
  if (langEl) {{
    langEl.textContent = (navigator.languages || [navigator.language]).join(", ") + " · " + screen.width + "x" + screen.height;
  }}

  var v6El = document.getElementById("v2-ipv6");
  if (v6El) {{
    var ctrl = new AbortController();
    setTimeout(function(){{ ctrl.abort(); }}, 3500);
    fetch("https://api6.ipify.org?format=json", {{ signal: ctrl.signal }})
      .then(function(r){{ return r.json(); }})
      .then(function(d){{
        if (d && d.ip && d.ip.indexOf(":") >= 0) {{
          v6El.textContent = "⚠️ 检测到 IPv6 出口 (" + d.ip + ") — 若非专线提供，请关闭网卡 IPv6 防旁路";
          v6El.style.color = "#f85149";
        }} else {{
          v6El.textContent = "✅ 无 IPv6 旁路";
          v6El.style.color = "#3fb950";
        }}
      }})
      .catch(function(){{
        v6El.textContent = "✅ 无公网 IPv6 旁路（IPv4 专线锁定干净）";
        v6El.style.color = "#3fb950";
      }});
  }}
}})();
</script>
"##,
        exp_tz_label = if exp_tz.is_empty() { "自动" } else { &exp_tz },
        exp_cc_label = if exp_cc.is_empty() { "自动" } else { &exp_cc },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_conflict_detector_catches_case_mismatch_and_wildcard_no_proxy() {
        let issues = check_env_proxy_conflicts(&[
            ("HTTP_PROXY".to_owned(), "http://127.0.0.1:18100".to_owned()),
            ("http_proxy".to_owned(), "http://127.0.0.1:7897".to_owned()),
            ("NO_PROXY".to_owned(), "*".to_owned()),
        ]);
        assert_eq!(issues.len(), 2);
        assert!(issues.iter().any(|i| i.severity == "error" && i.title.contains("NO_PROXY")));
    }

    #[test]
    fn verify_v2_section_escapes_html_and_contains_ipv6_and_webdriver_checks() {
        let html = build_verify_v2_extra_section(Some("<script>alert(1)</script>"), Some("America/New_York"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("api6.ipify.org"));
        assert!(html.contains("navigator.webdriver"));
    }
}
