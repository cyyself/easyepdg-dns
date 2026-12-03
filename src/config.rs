use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result, ensure};
use ipnet::{IpNet, Ipv6Net};
use serde::{Deserialize, Serialize};

pub const MAX_ALLOWED_VALID_SECS: u32 = 7 * 24 * 60 * 60; // 7 days = 604_800s
pub const MAX_RFC2181_TTL: u32 = i32::MAX as u32; // 2_147_483_647

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub dns: DnsConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub aaaa: AaaaConfig,
    pub database: DatabaseConfig,
    #[serde(default)]
    pub ratelimit: RateLimitConfig,
    #[serde(default)]
    pub http: HttpConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    pub routed_prefix: Ipv6Net,
    /// Enables `:6<mcc>:...` (AAAA-only) and `:a<mcc>:...` (mixed A+AAAA) registered ePDG IPv6 responses.
    /// When false, no ePDG query ever returns an AAAA record.
    #[serde(default = "default_true")]
    pub enable_epdg_aaaa: bool,
    #[serde(default = "default_listen_ipv6")]
    pub listen_ipv6: Option<SocketAddr>,
    #[serde(default = "default_listen_ipv4")]
    pub listen_ipv4: Option<SocketAddr>,
    #[serde(default = "default_true")]
    pub enable_ipv6: bool,
    #[serde(default = "default_true")]
    pub enable_ipv4: bool,
    #[serde(default = "default_true")]
    pub freebind: bool,
    #[serde(default = "default_epdg_ttl")]
    pub epdg_ttl: u32,
    #[serde(default = "default_aaaa_cache_ttl_ms")]
    pub aaaa_cache_ttl_ms: u64,
    /// Incoming UDP queries larger than this threshold immediately receive `TC=1` so the client
    /// re-sends the large query over TCP.
    #[serde(default = "default_max_udp_query_bytes")]
    pub max_udp_query_bytes: usize,
    /// Upper bound for any UDP response (further capped by the client's EDNS buffer size, and
    /// 512 bytes for non-EDNS clients). Larger answers are replaced by `TC=1` so the client
    /// fetches them over TCP, which keeps UDP amplification small.
    #[serde(default = "default_max_udp_response_bytes")]
    pub max_udp_response_bytes: usize,
    /// Maximum concurrent DNS-over-TCP connections in total.
    #[serde(default = "default_tcp_max_connections")]
    pub tcp_max_connections: usize,
    /// Maximum concurrent DNS-over-TCP connections per client /48 (IPv6) or /24 (IPv4).
    #[serde(default = "default_tcp_max_connections_per_subnet")]
    pub tcp_max_connections_per_subnet: usize,
    /// How long an idle TCP connection may wait for its next query before it is closed. Short
    /// values make it expensive to hold connection slots open.
    #[serde(default = "default_tcp_idle_timeout_ms")]
    pub tcp_idle_timeout_ms: u64,
}

impl DnsConfig {
    pub fn effective_listen_ipv6(&self) -> Option<SocketAddr> {
        if self.enable_ipv6 {
            self.listen_ipv6
        } else {
            None
        }
    }

    pub fn effective_listen_ipv4(&self) -> Option<SocketAddr> {
        if self.enable_ipv4 {
            self.listen_ipv4
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    #[serde(default = "default_upstreams")]
    pub servers: Vec<SocketAddr>,
    #[serde(default = "default_upstream_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_overall_timeout_ms")]
    pub overall_timeout_ms: u64,
    #[serde(default = "default_max_inflight")]
    pub max_inflight: usize,
    #[serde(default = "default_true")]
    pub forward_only_on_encoded_dst: bool,
    /// Upstream queries (after ECS rewriting) larger than this many bytes are sent to the upstream
    /// over TCP even when the client asked over UDP. A truncated (`TC=1`) upstream UDP answer is
    /// passed to the client as-is; the client then retries over TCP, which is forwarded over TCP.
    #[serde(default = "default_tcp_query_threshold_bytes")]
    pub tcp_query_threshold_bytes: usize,
    /// Attach RFC 7871 EDNS Client Subnet (ECS) option to upstream queries for nearest CDN routing.
    #[serde(default = "default_true")]
    pub enable_ecs: bool,
    #[serde(default = "default_ecs_v4_prefix")]
    pub ecs_ipv4_prefix_len: u8,
    #[serde(default = "default_ecs_v6_prefix")]
    pub ecs_ipv6_prefix_len: u8,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            servers: default_upstreams(),
            timeout_ms: default_upstream_timeout_ms(),
            overall_timeout_ms: default_overall_timeout_ms(),
            max_inflight: default_max_inflight(),
            forward_only_on_encoded_dst: true,
            tcp_query_threshold_bytes: default_tcp_query_threshold_bytes(),
            enable_ecs: true,
            ecs_ipv4_prefix_len: default_ecs_v4_prefix(),
            ecs_ipv6_prefix_len: default_ecs_v6_prefix(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AaaaConfig {
    #[serde(default = "default_true")]
    pub allow_ula_target: bool,
    #[serde(default = "default_min_valid_secs")]
    pub min_valid_secs: u32,
    #[serde(default = "default_max_valid_secs")]
    pub max_valid_secs: u32,
    #[serde(default = "default_valid_secs")]
    pub default_valid_secs: u32,
    #[serde(default = "default_min_ttl")]
    pub min_ttl: u32,
    #[serde(default = "default_max_ttl")]
    pub max_ttl: u32,
    #[serde(default = "default_ttl")]
    pub default_ttl: u32,
    #[serde(default = "default_max_active_records")]
    pub max_active_records: u64,
    /// Maximum active records created from one client /24 (records are registered over IPv4), so
    /// a single network cannot fill the global `max_active_records` quota.
    #[serde(default = "default_max_active_records_per_subnet")]
    pub max_active_records_per_subnet: u64,
    #[serde(default = "default_cleanup_interval_secs")]
    pub cleanup_interval_secs: u64,
    /// A record always belongs to the IPv4 address the client connects from. By default that
    /// must be a public address, which also catches a reverse proxy that hides the real client
    /// (for example one on a Docker bridge). Set true for a LAN/lab deployment.
    #[serde(default)]
    pub allow_private_client_ipv4: bool,
}

impl Default for AaaaConfig {
    fn default() -> Self {
        Self {
            allow_ula_target: true,
            min_valid_secs: default_min_valid_secs(),
            max_valid_secs: default_max_valid_secs(),
            default_valid_secs: default_valid_secs(),
            min_ttl: default_min_ttl(),
            max_ttl: default_max_ttl(),
            default_ttl: default_ttl(),
            max_active_records: default_max_active_records(),
            max_active_records_per_subnet: default_max_active_records_per_subnet(),
            cleanup_interval_secs: default_cleanup_interval_secs(),
            allow_private_client_ipv4: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    pub url: String,
    #[serde(default = "default_pool_min")]
    pub pool_min: usize,
    #[serde(default = "default_pool_max")]
    pub pool_max: usize,
    #[serde(default = "default_true")]
    pub auto_migrate: bool,
}

/// What to do with a UDP query that exceeded its rate limit. Replies are never larger than the
/// query, so none of these can be used for amplification.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ExceedAction {
    /// Silently drop. The only choice that sends nothing at all for over-limit (possibly spoofed)
    /// queries, so the server can never relay a flood toward a third party.
    #[default]
    Drop,
    /// Reply `TC=1` (no answer) to every `udp_slip`-th over-limit query and drop the rest, so a
    /// real client whose prefix is being flooded with spoofed queries can retry over TCP, which
    /// has its own budget. These replies are not rate-limited (they are only query-sized).
    Truncate,
    /// Reply `REFUSED` (query-sized, not rate-limited).
    Refused,
}

/// Per-prefix DNS query rate-limit rule (`[[ratelimit.rules]]` in `config.toml`, or `--limit`).
///
/// Every DNS query (UDP or TCP) from a client inside `cidr` consumes one token. With
/// `grouping_prefix_len` unset, the whole `cidr` shares one bucket; otherwise each
/// `/grouping_prefix_len` sub-prefix of `cidr` gets its own bucket.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitRule {
    pub cidr: IpNet,
    pub qps: f64,
    #[serde(default)]
    pub burst: Option<f64>,
    #[serde(default)]
    pub grouping_prefix_len: Option<u8>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

impl RateLimitRule {
    pub fn effective_burst(&self) -> f64 {
        self.burst.unwrap_or_else(|| default_burst_for(self.qps))
    }
}

/// Parses the `--limit` command-line syntax: `CIDR=QPS[,BURST[,GROUPING_PREFIX_LEN]]`.
///
/// Examples: `2001:db8::/32=50`, `2001:db8::/32=50,100`, `::/0=100,200,48`.
impl FromStr for RateLimitRule {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        const SYNTAX: &str = "expected CIDR=QPS[,BURST[,GROUPING_PREFIX_LEN]]";
        let (cidr_s, params) = raw
            .trim()
            .split_once('=')
            .ok_or_else(|| format!("invalid rate-limit rule '{raw}': {SYNTAX}"))?;
        let cidr: IpNet = cidr_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid CIDR '{}' in rate-limit rule", cidr_s.trim()))?;
        let mut parts = params.split(',').map(str::trim);
        let qps: f64 = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("missing QPS in rate-limit rule '{raw}': {SYNTAX}"))?
            .parse()
            .map_err(|_| format!("invalid QPS in rate-limit rule '{raw}'"))?;
        let burst = parts
            .next()
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<f64>())
            .transpose()
            .map_err(|_| format!("invalid BURST in rate-limit rule '{raw}'"))?;
        let grouping_prefix_len = parts
            .next()
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_start_matches('/').parse::<u8>())
            .transpose()
            .map_err(|_| format!("invalid GROUPING_PREFIX_LEN in rate-limit rule '{raw}'"))?;
        if parts.next().is_some() {
            return Err(format!(
                "too many fields in rate-limit rule '{raw}': {SYNTAX}"
            ));
        }
        Ok(Self {
            cidr: cidr.trunc(),
            qps,
            burst,
            grouping_prefix_len,
            enabled: true,
            description: "command line".to_string(),
        })
    }
}

/// Default token-bucket burst when only a QPS is given: two seconds worth of queries.
pub fn default_burst_for(qps: f64) -> f64 {
    if qps == 0.0 {
        0.0
    } else {
        (qps * 2.0).max(1.0)
    }
}

/// DNS query rate limiting. Configured only here (and via command-line overrides), never via
/// the HTTP API or MariaDB. Changes take effect on restart.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Global DNS queries per second across all clients; `0` disables the global limit.
    #[serde(default = "default_global_qps", alias = "default_global_qps")]
    pub global_qps: f64,
    #[serde(default = "default_global_burst", alias = "default_global_burst")]
    pub global_burst: f64,
    #[serde(default = "default_v6_prefix_len")]
    pub fallback_ipv6_prefix_len: u8,
    #[serde(default = "default_subnet_qps")]
    pub fallback_ipv6_qps: Option<f64>,
    #[serde(default = "default_subnet_burst")]
    pub fallback_ipv6_burst: f64,
    #[serde(default = "default_v4_prefix_len")]
    pub fallback_ipv4_prefix_len: u8,
    #[serde(default = "default_subnet_qps")]
    pub fallback_ipv4_qps: Option<f64>,
    #[serde(default = "default_subnet_burst")]
    pub fallback_ipv4_burst: f64,
    #[serde(default = "default_max_buckets")]
    pub max_buckets: usize,
    #[serde(default)]
    pub udp_exceed_action: ExceedAction,
    /// For `udp_exceed_action = "truncate"`: one in every `udp_slip` over-limit UDP queries gets a
    /// `TC=1` reply (1 = all of them).
    #[serde(default = "default_udp_slip")]
    pub udp_slip: u32,
    /// Anti-reflection budget: bytes per second by which UDP replies to one client /48 (IPv6) or
    /// /24 (IPv4) may be larger than the queries that caused them (burst: 4 seconds' worth).
    /// Once used up, replies become `TC=1` (never larger than the query) and the client must
    /// switch to TCP, which cannot be spoofed. 0 disables this check.
    #[serde(default = "default_udp_amplification_bytes_per_sec")]
    pub udp_amplification_bytes_per_sec: f64,
    /// The same budget summed over all clients, so spreading a reflection attack across many
    /// victim prefixes is capped too. 0 disables this check.
    #[serde(default = "default_udp_global_amplification_bytes_per_sec")]
    pub udp_global_amplification_bytes_per_sec: f64,
    /// Per-prefix DNS query rules (`[[ratelimit.rules]]`); the longest matching prefix wins.
    #[serde(default)]
    pub rules: Vec<RateLimitRule>,
}

impl RateLimitConfig {
    /// Applies command-line overrides on top of `config.toml`. A `--limit` rule replaces any
    /// configured rule for the same CIDR. Call `AppConfig::normalize_and_validate` afterwards.
    pub fn apply_overrides(
        &mut self,
        global_qps: Option<f64>,
        global_burst: Option<f64>,
        rules: &[RateLimitRule],
    ) {
        if let Some(qps) = global_qps {
            self.global_qps = qps;
            self.global_burst = global_burst.unwrap_or_else(|| default_burst_for(qps));
        } else if let Some(burst) = global_burst {
            self.global_burst = burst;
        }
        for rule in rules {
            let cidr = rule.cidr.trunc();
            self.rules.retain(|r| r.cidr.trunc() != cidr);
            self.rules.push(rule.clone());
        }
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            global_qps: default_global_qps(),
            global_burst: default_global_burst(),
            fallback_ipv6_prefix_len: default_v6_prefix_len(),
            fallback_ipv6_qps: default_subnet_qps(),
            fallback_ipv6_burst: default_subnet_burst(),
            fallback_ipv4_prefix_len: default_v4_prefix_len(),
            fallback_ipv4_qps: default_subnet_qps(),
            fallback_ipv4_burst: default_subnet_burst(),
            max_buckets: default_max_buckets(),
            udp_exceed_action: ExceedAction::default(),
            udp_slip: default_udp_slip(),
            udp_amplification_bytes_per_sec: default_udp_amplification_bytes_per_sec(),
            udp_global_amplification_bytes_per_sec: default_udp_global_amplification_bytes_per_sec(
            ),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    #[serde(default = "default_public_url")]
    pub public_url: String,
    #[serde(default = "default_http_listen")]
    pub listen: SocketAddr,
    #[serde(default = "default_true")]
    pub trust_loopback_proxy_headers: bool,
    #[serde(default = "default_api_write_rps")]
    pub api_write_rps: f64,
    #[serde(default = "default_api_write_burst")]
    pub api_write_burst: f64,
    #[serde(default = "default_global_write_rps")]
    pub global_write_rps: f64,
    #[serde(default = "default_global_write_burst")]
    pub global_write_burst: f64,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            public_url: default_public_url(),
            listen: default_http_listen(),
            trust_loopback_proxy_headers: true,
            api_write_rps: default_api_write_rps(),
            api_write_burst: default_api_write_burst(),
            global_write_rps: default_global_write_rps(),
            global_write_burst: default_global_write_burst(),
        }
    }
}

impl AppConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        Self::from_toml_str(&raw)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let mut cfg: Self = toml::from_str(raw).context("failed to parse TOML configuration")?;
        cfg.normalize_and_validate()?;
        Ok(cfg)
    }

    pub fn normalize_and_validate(&mut self) -> Result<()> {
        ensure!(
            self.dns.routed_prefix.prefix_len() == 64,
            "dns.routed_prefix must be a /64 prefix, got /{}",
            self.dns.routed_prefix.prefix_len()
        );
        ensure!(
            self.dns.routed_prefix.addr() == self.dns.routed_prefix.network(),
            "dns.routed_prefix host bits must be zero (expected {})",
            self.dns.routed_prefix.trunc()
        );
        ensure!(
            self.dns.effective_listen_ipv6().is_some()
                || self.dns.effective_listen_ipv4().is_some(),
            "at least one active DNS listener (IPv6 or IPv4) must be enabled"
        );
        if let Some(addr) = self.dns.effective_listen_ipv6() {
            ensure!(addr.is_ipv6(), "dns.listen_ipv6 must be an IPv6 SocketAddr");
        }
        if let Some(addr) = self.dns.effective_listen_ipv4() {
            ensure!(addr.is_ipv4(), "dns.listen_ipv4 must be an IPv4 SocketAddr");
        }
        ensure!(
            (1..=MAX_RFC2181_TTL).contains(&self.dns.epdg_ttl),
            "dns.epdg_ttl must be in 1..={MAX_RFC2181_TTL}"
        );
        ensure!(
            (64..=4096).contains(&self.dns.max_udp_query_bytes),
            "dns.max_udp_query_bytes must be between 64 and 4096"
        );
        ensure!(
            (512..=4096).contains(&self.dns.max_udp_response_bytes),
            "dns.max_udp_response_bytes must be between 512 and 4096"
        );
        ensure!(
            (1..=60_000).contains(&self.dns.tcp_max_connections),
            "dns.tcp_max_connections must be between 1 and 60000"
        );
        ensure!(
            (1..=self.dns.tcp_max_connections).contains(&self.dns.tcp_max_connections_per_subnet),
            "dns.tcp_max_connections_per_subnet must be between 1 and dns.tcp_max_connections"
        );
        ensure!(
            (100..=60_000).contains(&self.dns.tcp_idle_timeout_ms),
            "dns.tcp_idle_timeout_ms must be between 100 and 60000"
        );

        ensure!(
            (50..=30_000).contains(&self.upstream.timeout_ms),
            "upstream.timeout_ms must be between 50 and 30000"
        );
        ensure!(
            (50..=60_000).contains(&self.upstream.overall_timeout_ms),
            "upstream.overall_timeout_ms must be between 50 and 60000"
        );
        ensure!(
            self.upstream.max_inflight >= 1,
            "upstream.max_inflight must be >= 1"
        );
        ensure!(
            (64..=4096).contains(&self.upstream.tcp_query_threshold_bytes),
            "upstream.tcp_query_threshold_bytes must be between 64 and 4096"
        );
        ensure!(
            (1..=32).contains(&self.upstream.ecs_ipv4_prefix_len),
            "upstream.ecs_ipv4_prefix_len must be in 1..=32"
        );
        ensure!(
            (1..=128).contains(&self.upstream.ecs_ipv6_prefix_len),
            "upstream.ecs_ipv6_prefix_len must be in 1..=128"
        );
        for &up in &self.upstream.servers {
            if let IpAddr::V6(v6) = up.ip().to_canonical() {
                ensure!(
                    !self.dns.routed_prefix.contains(&v6) && !v6.is_unspecified(),
                    "upstream server {up} cannot lie inside dns.routed_prefix or be unspecified"
                );
            }
        }

        ensure!(
            self.aaaa.min_valid_secs >= 1,
            "aaaa.min_valid_secs must be >= 1"
        );
        ensure!(
            self.aaaa.max_valid_secs <= MAX_ALLOWED_VALID_SECS,
            "aaaa.max_valid_secs ({}) cannot exceed 7 days ({}s)",
            self.aaaa.max_valid_secs,
            MAX_ALLOWED_VALID_SECS
        );
        ensure!(
            self.aaaa.min_valid_secs <= self.aaaa.default_valid_secs
                && self.aaaa.default_valid_secs <= self.aaaa.max_valid_secs,
            "aaaa valid_secs must satisfy min_valid_secs <= default_valid_secs <= max_valid_secs"
        );
        ensure!(
            self.aaaa.min_ttl >= 1
                && self.aaaa.min_ttl <= self.aaaa.default_ttl
                && self.aaaa.default_ttl <= self.aaaa.max_ttl
                && self.aaaa.max_ttl <= MAX_RFC2181_TTL,
            "aaaa ttl must satisfy 1 <= min_ttl <= default_ttl <= max_ttl <= {MAX_RFC2181_TTL}"
        );
        ensure!(
            self.aaaa.max_active_records >= 1,
            "aaaa.max_active_records must be >= 1"
        );
        ensure!(
            self.aaaa.max_active_records_per_subnet >= 1,
            "aaaa.max_active_records_per_subnet must be >= 1"
        );
        ensure!(
            self.aaaa.cleanup_interval_secs >= 1,
            "aaaa.cleanup_interval_secs must be >= 1"
        );

        ensure!(
            self.database.pool_min >= 1
                && self.database.pool_min <= self.database.pool_max
                && self.database.pool_max >= 2,
            "database pool bounds must satisfy 1 <= pool_min <= pool_max and pool_max >= 2 \
             (connections are split between DNS lookups and the HTTP API)"
        );

        ensure!(
            self.ratelimit.global_qps >= 0.0
                && self.ratelimit.global_qps.is_finite()
                && self.ratelimit.global_burst.is_finite()
                && (self.ratelimit.global_qps == 0.0 || self.ratelimit.global_burst >= 1.0),
            "ratelimit.global_qps must be finite and >= 0 (0 disables), and global_burst must be >= 1 when enabled"
        );
        if let Some(q) = self.ratelimit.fallback_ipv6_qps {
            ensure!(
                q >= 0.0 && q.is_finite(),
                "ratelimit.fallback_ipv6_qps must be finite and >= 0"
            );
        }
        ensure!(
            self.ratelimit.fallback_ipv6_burst >= 1.0
                && self.ratelimit.fallback_ipv6_burst.is_finite(),
            "ratelimit.fallback_ipv6_burst must be finite and >= 1"
        );
        if let Some(q) = self.ratelimit.fallback_ipv4_qps {
            ensure!(
                q >= 0.0 && q.is_finite(),
                "ratelimit.fallback_ipv4_qps must be finite and >= 0"
            );
        }
        ensure!(
            self.ratelimit.fallback_ipv4_burst >= 1.0
                && self.ratelimit.fallback_ipv4_burst.is_finite(),
            "ratelimit.fallback_ipv4_burst must be finite and >= 1"
        );
        ensure!(
            self.ratelimit.fallback_ipv6_prefix_len <= 128,
            "ratelimit.fallback_ipv6_prefix_len must be <= 128"
        );
        ensure!(
            self.ratelimit.fallback_ipv4_prefix_len <= 32,
            "ratelimit.fallback_ipv4_prefix_len must be <= 32"
        );
        ensure!(
            self.ratelimit.max_buckets >= 64,
            "ratelimit.max_buckets must be >= 64"
        );
        ensure!(
            self.ratelimit.udp_slip >= 1,
            "ratelimit.udp_slip must be >= 1"
        );
        for (name, v) in [
            (
                "udp_amplification_bytes_per_sec",
                self.ratelimit.udp_amplification_bytes_per_sec,
            ),
            (
                "udp_global_amplification_bytes_per_sec",
                self.ratelimit.udp_global_amplification_bytes_per_sec,
            ),
        ] {
            ensure!(
                v.is_finite() && v >= 0.0,
                "ratelimit.{name} must be finite and >= 0 (0 disables)"
            );
        }

        let mut seen_cidrs = HashSet::new();
        for rule in &mut self.ratelimit.rules {
            rule.cidr = rule.cidr.trunc();
            ensure!(
                rule.qps.is_finite() && rule.qps >= 0.0,
                "ratelimit.rules qps must be finite and >= 0 for {}",
                rule.cidr
            );
            let burst = rule.effective_burst();
            ensure!(
                burst.is_finite() && burst >= 0.0 && (rule.qps == 0.0 || burst >= 1.0),
                "ratelimit.rules burst must be >= 1.0 when qps > 0 for {}",
                rule.cidr
            );
            let max_plen = match rule.cidr {
                IpNet::V4(_) => 32u8,
                IpNet::V6(_) => 128u8,
            };
            // Clients are matched on their canonical address (IPv4-mapped peers become IPv4), so a
            // rule spelled as ::ffff:a.b.c.d/N would never match anything.
            if let IpNet::V6(v6) = rule.cidr
                && v6.prefix_len() >= 96
                && let Some(v4) = v6.network().to_ipv4_mapped()
            {
                anyhow::bail!(
                    "ratelimit.rules {} is an IPv4-mapped IPv6 prefix that can never match; write it as {v4}/{}",
                    rule.cidr,
                    v6.prefix_len() - 96
                );
            }
            if let Some(g) = rule.grouping_prefix_len {
                ensure!(
                    g >= rule.cidr.prefix_len() && g <= max_plen,
                    "ratelimit.rules grouping_prefix_len ({g}) must be in {}..={max_plen} for {}",
                    rule.cidr.prefix_len(),
                    rule.cidr
                );
            }
            ensure!(
                seen_cidrs.insert(rule.cidr),
                "duplicate ratelimit.rules entry for {}",
                rule.cidr
            );
        }

        ensure!(
            self.http.api_write_rps > 0.0
                && self.http.api_write_rps.is_finite()
                && self.http.api_write_burst >= 1.0
                && self.http.api_write_burst.is_finite()
                && self.http.global_write_rps > 0.0
                && self.http.global_write_rps.is_finite()
                && self.http.global_write_burst >= 1.0
                && self.http.global_write_burst.is_finite(),
            "http write rate limits must have finite rps > 0 and burst >= 1"
        );

        Ok(())
    }
}

fn default_true() -> bool {
    true
}
fn default_listen_ipv6() -> Option<SocketAddr> {
    Some("[::]:53".parse().expect("valid socket addr"))
}
fn default_listen_ipv4() -> Option<SocketAddr> {
    Some("0.0.0.0:53".parse().expect("valid socket addr"))
}
fn default_epdg_ttl() -> u32 {
    60
}
fn default_aaaa_cache_ttl_ms() -> u64 {
    2_000
}
fn default_max_udp_query_bytes() -> usize {
    512
}
fn default_max_udp_response_bytes() -> usize {
    1232
}
fn default_tcp_max_connections() -> usize {
    4096
}
fn default_tcp_max_connections_per_subnet() -> usize {
    16
}
fn default_tcp_idle_timeout_ms() -> u64 {
    3_000
}
fn default_udp_slip() -> u32 {
    2
}
fn default_udp_amplification_bytes_per_sec() -> f64 {
    8_192.0
}
fn default_udp_global_amplification_bytes_per_sec() -> f64 {
    1_048_576.0
}
fn default_max_active_records_per_subnet() -> u64 {
    32
}
fn default_upstreams() -> Vec<SocketAddr> {
    vec![
        "8.8.8.8:53".parse().expect("valid"),
        "1.1.1.1:53".parse().expect("valid"),
    ]
}
fn default_upstream_timeout_ms() -> u64 {
    2_000
}
fn default_overall_timeout_ms() -> u64 {
    3_500
}
fn default_max_inflight() -> usize {
    512
}
fn default_tcp_query_threshold_bytes() -> usize {
    512
}
fn default_ecs_v4_prefix() -> u8 {
    24
}
fn default_ecs_v6_prefix() -> u8 {
    56
}
fn default_min_valid_secs() -> u32 {
    60
}
fn default_max_valid_secs() -> u32 {
    MAX_ALLOWED_VALID_SECS
}
fn default_valid_secs() -> u32 {
    86_400
}
fn default_min_ttl() -> u32 {
    10
}
fn default_max_ttl() -> u32 {
    86_400
}
fn default_ttl() -> u32 {
    60
}
fn default_max_active_records() -> u64 {
    100_000
}
fn default_cleanup_interval_secs() -> u64 {
    60
}
fn default_pool_min() -> usize {
    2
}
fn default_pool_max() -> usize {
    16
}
fn default_global_qps() -> f64 {
    5_000.0
}
fn default_global_burst() -> f64 {
    10_000.0
}
fn default_v6_prefix_len() -> u8 {
    48
}
fn default_v4_prefix_len() -> u8 {
    24
}
fn default_subnet_qps() -> Option<f64> {
    Some(100.0)
}
fn default_subnet_burst() -> f64 {
    200.0
}
fn default_max_buckets() -> usize {
    65_536
}
fn default_public_url() -> String {
    "https://easyepdg-dns.cyyself.name".to_string()
}
fn default_http_listen() -> SocketAddr {
    "127.0.0.1:8080".parse().expect("valid")
}
fn default_api_write_rps() -> f64 {
    5.0
}
fn default_api_write_burst() -> f64 {
    15.0
}
fn default_global_write_rps() -> f64 {
    100.0
}
fn default_global_write_burst() -> f64 {
    200.0
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
[dns]
routed_prefix = "2406:840:f990:e9d6::/64"

[database]
url = "mysql://u:p@127.0.0.1/db"

[[ratelimit.rules]]
cidr = "2001:db8::/32"
qps = 10.0

[[ratelimit.rules]]
cidr = "198.51.100.0/24"
qps = 5.0
burst = 7.0
"#;

    #[test]
    fn parses_cli_limit_syntax() {
        let r: RateLimitRule = "2001:db8::1/32=50".parse().unwrap();
        assert_eq!(r.cidr, "2001:db8::/32".parse::<IpNet>().unwrap());
        assert_eq!((r.qps, r.burst, r.grouping_prefix_len), (50.0, None, None));
        assert_eq!(r.effective_burst(), 100.0);

        let r: RateLimitRule = "::/0=100,200,48".parse().unwrap();
        assert_eq!(
            (r.qps, r.burst, r.grouping_prefix_len),
            (100.0, Some(200.0), Some(48))
        );
        let r: RateLimitRule = "10.0.0.0/8 = 0".parse().unwrap();
        assert_eq!((r.qps, r.effective_burst()), (0.0, 0.0));

        for bad in [
            "2001:db8::/32",
            "nonsense=1",
            "10.0.0.0/8=",
            "10.0.0.0/8=x",
            "10.0.0.0/8=1,2,3,4",
        ] {
            assert!(
                bad.parse::<RateLimitRule>().is_err(),
                "{bad} should be rejected"
            );
        }
    }

    #[test]
    fn cli_overrides_replace_same_cidr_and_validate() {
        let mut cfg = AppConfig::from_toml_str(MINIMAL).unwrap();
        assert_eq!(cfg.ratelimit.global_qps, 5_000.0);

        let cli_rules: Vec<RateLimitRule> = vec![
            "2001:db8::/32=1".parse().unwrap(),
            "203.0.113.0/24=3".parse().unwrap(),
        ];
        cfg.ratelimit
            .apply_overrides(Some(20_000.0), None, &cli_rules);
        cfg.normalize_and_validate().unwrap();

        assert_eq!(cfg.ratelimit.global_qps, 20_000.0);
        assert_eq!(cfg.ratelimit.global_burst, 40_000.0);
        assert_eq!(cfg.ratelimit.rules.len(), 3);
        let v6: Vec<_> = cfg
            .ratelimit
            .rules
            .iter()
            .filter(|r| r.cidr == "2001:db8::/32".parse::<IpNet>().unwrap())
            .collect();
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].qps, 1.0);

        // IPv4-mapped IPv6 spellings would never match (peers are canonicalized to IPv4).
        let mut mapped = AppConfig::from_toml_str(MINIMAL).unwrap();
        mapped
            .ratelimit
            .apply_overrides(None, None, &["::ffff:192.0.2.0/120=0".parse().unwrap()]);
        let err = mapped.normalize_and_validate().unwrap_err().to_string();
        assert!(err.contains("192.0.2.0/24"), "{err}");
        // ...while ::/0 (all IPv6 clients) stays valid.
        mapped.ratelimit.rules.pop();
        mapped
            .ratelimit
            .apply_overrides(None, None, &["::/0=100,200,48".parse().unwrap()]);
        mapped.normalize_and_validate().unwrap();

        // Bad grouping prefix from the CLI is rejected by validation.
        cfg.ratelimit
            .apply_overrides(None, None, &["2001:db8::/32=1,2,16".parse().unwrap()]);
        assert!(cfg.normalize_and_validate().is_err());
    }

    #[test]
    fn rejects_duplicate_rules_and_legacy_db_keys() {
        let dup = format!("{MINIMAL}\n[[ratelimit.rules]]\ncidr = \"2001:db8::5/32\"\nqps = 1.0\n");
        assert!(AppConfig::from_toml_str(&dup).is_err());

        // Old MariaDB-era key names still parse as aliases...
        let legacy = MINIMAL.replace(
            "[[ratelimit.rules]]\ncidr = \"2001:db8::/32\"",
            "[ratelimit]\ndefault_global_qps = 7.0\ndefault_global_burst = 9.0\n\n[[ratelimit.rules]]\ncidr = \"2001:db8::/32\"",
        );
        let cfg = AppConfig::from_toml_str(&legacy).unwrap();
        assert_eq!(
            (cfg.ratelimit.global_qps, cfg.ratelimit.global_burst),
            (7.0, 9.0)
        );

        // ...but HTTP admin settings for limits no longer exist.
        let admin = format!("{MINIMAL}\n[http]\nadmin_token = \"x\"\n");
        assert!(AppConfig::from_toml_str(&admin).is_err());
    }
}
