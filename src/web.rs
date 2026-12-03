//! The public home page: a usage guide filled in with this deployment's prefix and URL, plus an
//! address maker that works entirely in the browser. It loads nothing from third parties and is served
//! with a strict Content-Security-Policy (no inline scripts or styles).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use axum::body::Bytes;
use axum::extract::Query;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::config::AppConfig;
use crate::encoding::{bcd_to_3digits, encode_all_modes, parse_mcc_bcd, parse_mnc_bcd};

const INDEX_TEMPLATE: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLE_CSS: &str = include_str!("../web/style.css");

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Each asset is linked as `/static/<file>?v=<hash of its contents>`, so a new build is always
/// fetched while an unchanged file stays cached. The page itself is revalidated on every visit.
static JS_VERSION: LazyLock<String> = LazyLock::new(|| content_version(APP_JS));
static CSS_VERSION: LazyLock<String> = LazyLock::new(|| content_version(STYLE_CSS));

const PAGE_CACHE: &str = "no-cache";
const VERSIONED_ASSET_CACHE: &str = "public, max-age=31536000, immutable";

const EXAMPLE_MCC: &str = "001";
const EXAMPLE_MNC: &str = "01";
const EXAMPLE_IPV4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

/// Renders the home page once at startup.
pub fn render_index(cfg: &AppConfig) -> Bytes {
    let prefix = cfg.dns.routed_prefix;
    let seg = prefix.network().segments();
    let mcc_bcd = parse_mcc_bcd(EXAMPLE_MCC).expect("valid example MCC");
    let mnc_bcd = parse_mnc_bcd(EXAMPLE_MNC).expect("valid example MNC");
    let examples = encode_all_modes(prefix, mcc_bcd, mnc_bcd, EXAMPLE_IPV4)
        .expect("example listener encodes in any /64");
    let aaaa = &cfg.aaaa;
    // The same addresses in plain hex (RFC 5952, as `Ipv6Addr` prints them).
    let hex = |mixed: &str| {
        mixed
            .parse::<Ipv6Addr>()
            .expect("listener parses")
            .to_string()
    };

    // Notes are fixed HTML with only numbers filled in; every other value is escaped.
    let aaaa_note = if cfg.dns.enable_epdg_aaaa {
        String::new()
    } else {
        "<p class=\"error\">AAAA answers are turned off on this server, so modes <code>6</code> \
         and <code>a</code> never return a registered address.</p>"
            .to_string()
    };
    let ecs_note = if cfg.upstream.enable_ecs {
        format!(
            "<li>For nearby CDN answers, forwarded lookups include your network prefix \
             (<code>/{}</code> for IPv4, <code>/{}</code> for IPv6) as EDNS Client Subnet. \
             Private addresses are never sent.</li>",
            cfg.upstream.ecs_ipv4_prefix_len, cfg.upstream.ecs_ipv6_prefix_len
        )
    } else {
        String::new()
    };

    let vars = [
        (
            "{{PUBLIC_URL}}",
            esc(cfg.http.public_url.trim_end_matches('/')),
        ),
        ("{{PREFIX}}", esc(&prefix.to_string())),
        (
            "{{PREFIX_HEAD}}",
            format!("{:x}:{:x}:{:x}:{:x}", seg[0], seg[1], seg[2], seg[3]),
        ),
        ("{{EX_0}}", esc(&examples.ipv4_only)),
        ("{{EX_6}}", esc(&examples.ipv6_only)),
        ("{{EX_A}}", esc(&examples.dual_stack)),
        ("{{EX_0_HEX}}", hex(&examples.ipv4_only)),
        ("{{EX_6_HEX}}", hex(&examples.ipv6_only)),
        ("{{EX_A_HEX}}", hex(&examples.dual_stack)),
        (
            "{{FQDN}}",
            format!(
                "epdg.epc.mnc{}.mcc{}.pub.3gppnetwork.org",
                bcd_to_3digits(mnc_bcd),
                bcd_to_3digits(mcc_bcd)
            ),
        ),
        ("{{MIN_VALID_SECS}}", aaaa.min_valid_secs.to_string()),
        ("{{MAX_VALID_SECS}}", aaaa.max_valid_secs.to_string()),
        (
            "{{DEFAULT_VALID_SECS}}",
            aaaa.default_valid_secs.to_string(),
        ),
        (
            "{{DEFAULT_VALID}}",
            human_duration(aaaa.default_valid_secs.into()),
        ),
        ("{{MAX_VALID}}", human_duration(aaaa.max_valid_secs.into())),
        ("{{MIN_TTL}}", aaaa.min_ttl.to_string()),
        ("{{MAX_TTL}}", aaaa.max_ttl.to_string()),
        ("{{DEFAULT_TTL}}", aaaa.default_ttl.to_string()),
        (
            "{{MAX_PER_SUBNET}}",
            aaaa.max_active_records_per_subnet.to_string(),
        ),
        ("{{JS_VERSION}}", JS_VERSION.clone()),
        ("{{CSS_VERSION}}", CSS_VERSION.clone()),
        ("{{AAAA_NOTE}}", aaaa_note),
        ("{{ECS_NOTE}}", ecs_note),
    ];
    let mut html = INDEX_TEMPLATE.to_string();
    for (key, value) in vars {
        html = html.replace(key, &value);
    }
    Bytes::from(html)
}

pub fn index_response(html: Bytes) -> Response {
    asset("text/html; charset=utf-8", PAGE_CACHE, html)
}

#[derive(Debug, Deserialize)]
pub struct AssetQuery {
    v: Option<String>,
}

pub async fn app_js(Query(q): Query<AssetQuery>) -> Response {
    asset(
        "text/javascript; charset=utf-8",
        cache_for(q.v.as_deref(), &JS_VERSION),
        Bytes::from_static(APP_JS.as_bytes()),
    )
}

pub async fn style_css(Query(q): Query<AssetQuery>) -> Response {
    asset(
        "text/css; charset=utf-8",
        cache_for(q.v.as_deref(), &CSS_VERSION),
        Bytes::from_static(STYLE_CSS.as_bytes()),
    )
}

/// Long-lived caching only for the URL of the current version; a request without `v` or with an
/// old one (from a stale page) gets this build's file but must not keep it.
fn cache_for(requested: Option<&str>, current: &str) -> &'static str {
    if requested == Some(current) {
        VERSIONED_ASSET_CACHE
    } else {
        PAGE_CACHE
    }
}

/// FNV-1a 64-bit of the file, as 12 hex digits: stable across builds and platforms.
fn content_version(data: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in data.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")[..12].to_string()
}

fn asset(content_type: &'static str, cache_control: &'static str, body: Bytes) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, cache_control),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CONTENT_SECURITY_POLICY, CSP),
        ],
        body,
    )
        .into_response()
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn human_duration(secs: u64) -> String {
    let (n, unit) = match secs {
        s if s % 86_400 == 0 => (s / 86_400, "day"),
        s if s % 3_600 == 0 => (s / 3_600, "hour"),
        s if s % 60 == 0 => (s / 60, "minute"),
        s => (s, "second"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"
[dns]
routed_prefix = "2406:840:f990:e9d6::/64"

[database]
url = "mysql://u:p@127.0.0.1/db"

[http]
public_url = "https://easyepdg-dns.example/"
"#;

    #[test]
    fn home_page_is_filled_in_for_the_deployment() {
        let cfg = AppConfig::from_toml_str(CONFIG).unwrap();
        let html = String::from_utf8(render_index(&cfg).to_vec()).unwrap();
        assert!(
            !html.contains("{{"),
            "unfilled placeholder left in the page"
        );
        assert!(html.contains("<title>Easy ePDG DNS</title>"));
        assert!(html.contains(">2406:840:f990:e9d6:6001:1:cb00:7107</code>"));
        assert!(html.contains(&format!("src=\"/static/app.js?v={}\"", *JS_VERSION)));
        assert!(html.contains(&format!("href=\"/static/style.css?v={}\"", *CSS_VERSION)));
        assert!(html.contains("<code>2406:840:f990:e9d6::/64</code>"));
        assert!(html.contains(">2406:840:f990:e9d6</span>"));
        assert!(html.contains("2406:840:f990:e9d6:6001:1:203.0.113.7"));
        assert!(html.contains("epdg.epc.mnc001.mcc001.pub.3gppnetwork.org"));
        assert!(html.contains("data-public-url=\"https://easyepdg-dns.example\""));
        assert!(html.contains("up to 7 days"));
        assert!(html.contains("href=\"https://github.com/cyyself/easyepdg-dns\""));
        assert!(!html.contains("<script>") && !html.contains("style="));
    }

    #[test]
    fn asset_versions_follow_content_and_only_the_current_one_is_cached_long() {
        assert_eq!(content_version(""), "cbf29ce48422"); // FNV-1a offset basis
        assert_ne!(content_version("a"), content_version("b"));
        assert_eq!(JS_VERSION.len(), 12);
        assert_eq!(
            cache_for(Some(&JS_VERSION), &JS_VERSION),
            VERSIONED_ASSET_CACHE
        );
        assert_eq!(cache_for(Some("000000000000"), &JS_VERSION), PAGE_CACHE);
        assert_eq!(cache_for(None, &JS_VERSION), PAGE_CACHE);
    }

    #[test]
    fn values_are_escaped_and_durations_read_naturally() {
        assert_eq!(esc("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&#39;");
        assert_eq!(human_duration(604_800), "7 days");
        assert_eq!(human_duration(86_400), "1 day");
        assert_eq!(human_duration(7_200), "2 hours");
        assert_eq!(human_duration(90), "90 seconds");
    }
}
