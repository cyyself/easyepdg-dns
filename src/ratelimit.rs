//! DNS query rate limiting (every UDP/TCP DNS query consumes one token) plus the small HTTP
//! write limiter. DNS limits come only from `config.toml` / command-line overrides.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use lru::LruCache;
use parking_lot::Mutex;

use crate::config::{RateLimitConfig, RateLimitRule};
use crate::dns::server::Transport;

const NUM_SHARDS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    LimitedByPrefix,
    LimitedByGlobal,
}

impl RateLimitDecision {
    #[inline]
    pub fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

#[derive(Debug, Clone, Copy)]
struct RuleSpec {
    rule_id: u32,
    qps: f64,
    burst: f64,
    matched_prefix_len: u8,
    grouping_prefix_len: Option<u8>,
}

#[derive(Debug, Default, Clone)]
struct TrieNode {
    children: [Option<u32>; 2],
    rule: Option<RuleSpec>,
}

#[derive(Debug, Clone)]
struct PrefixTrie {
    nodes: Vec<TrieNode>,
}

impl PrefixTrie {
    fn new() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
        }
    }

    fn insert_bits(&mut self, bits: u128, total_bits: u8, prefix_len: u8, spec: RuleSpec) {
        let mut idx = 0usize;
        for step in 0..prefix_len {
            let shift = total_bits - 1 - step;
            let bit = ((bits >> shift) & 1) as usize;
            let next = match self.nodes[idx].children[bit] {
                Some(child) => child as usize,
                None => {
                    let child = self.nodes.len();
                    self.nodes.push(TrieNode::default());
                    self.nodes[idx].children[bit] = Some(child as u32);
                    child
                }
            };
            idx = next;
        }
        self.nodes[idx].rule = Some(spec);
    }

    #[inline]
    fn longest_match(&self, bits: u128, total_bits: u8) -> Option<RuleSpec> {
        let mut idx = 0usize;
        let mut best = self.nodes[0].rule;
        for step in 0..total_bits {
            let shift = total_bits - 1 - step;
            let bit = ((bits >> shift) & 1) as usize;
            let Some(next) = self.nodes[idx].children[bit] else {
                break;
            };
            idx = next as usize;
            if let Some(rule) = self.nodes[idx].rule {
                best = Some(rule);
            }
        }
        best
    }
}

#[derive(Debug, Clone)]
struct CompiledPolicy {
    /// `(qps, burst)`; `None` when the global limit is disabled (`global_qps = 0`).
    global: Option<(f64, f64)>,
    v4_trie: PrefixTrie,
    v6_trie: PrefixTrie,
    fallback_v4: Option<(u8, f64, f64)>,
    fallback_v6: Option<(u8, f64, f64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BucketKey {
    Rule {
        rule_id: u32,
        ip_version: u8,
        prefix_len: u8,
        network_bits: u128,
    },
    Fallback {
        ip_version: u8,
        prefix_len: u8,
        network_bits: u128,
    },
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    /// Strictly enforces `burst` (never inflating `burst` to `qps`) and advances `last_refill`
    /// monotonically under the bucket mutex so out-of-order timestamps never double-refill.
    fn try_consume(&mut self, now: Instant, qps: f64, burst: f64, cost: f64) -> bool {
        if qps <= 0.0 || burst < cost {
            return false;
        }
        let mono_now = now.max(self.last_refill);
        let elapsed = mono_now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = mono_now;
        self.tokens = (self.tokens + elapsed * qps).min(burst);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Default)]
pub struct RateLimiterMetrics {
    pub allowed: AtomicU64,
    pub dropped_prefix: AtomicU64,
    pub dropped_global: AtomicU64,
    pub send_errors: AtomicU64,
    /// UDP replies turned into `TC=1` because the amplification budget was used up.
    pub amplification_truncated: AtomicU64,
}

/// Seconds of budget a fresh amplification bucket starts with (and can save up).
const AMPLIFICATION_BURST_SECS: f64 = 4.0;

/// Anti-reflection byte budgets: how many bytes UDP replies may add on top of their queries,
/// per client /48 (IPv6) or /24 (IPv4) and in total.
struct AmplificationBudget {
    per_subnet_rate: f64,
    global_rate: f64,
    global: Mutex<TokenBucket>,
    shards: Vec<Mutex<LruCache<(u8, u128), TokenBucket>>>,
}

/// One complete set of token buckets (global, per-rule, per-subnet).
struct BucketSet {
    global: Mutex<TokenBucket>,
    /// Fixed buckets for ungrouped rules (indexed by rule id). They live outside the LRU so
    /// bucket churn from other clients can never evict an exhausted rule and refill it.
    rules: Vec<Option<Mutex<TokenBucket>>>,
    /// Per-subnet buckets for grouped rules and fallback limits (bounded by `max_buckets`).
    shards: Vec<Mutex<LruCache<BucketKey, TokenBucket>>>,
}

impl BucketSet {
    fn new(cfg: &RateLimitConfig, compiled: &CompiledPolicy, now: Instant) -> Self {
        let per_shard = cfg.max_buckets.div_ceil(NUM_SHARDS).max(1);
        let cap = NonZeroUsize::new(per_shard).expect("non-zero");
        Self {
            global: Mutex::new(TokenBucket {
                tokens: compiled.global.map_or(0.0, |(_, burst)| burst),
                last_refill: now,
            }),
            rules: cfg
                .rules
                .iter()
                .map(|rule| {
                    has_dedicated_bucket(rule).then(|| {
                        Mutex::new(TokenBucket {
                            tokens: rule.effective_burst(),
                            last_refill: now,
                        })
                    })
                })
                .collect(),
            shards: (0..NUM_SHARDS)
                .map(|_| Mutex::new(LruCache::new(cap)))
                .collect(),
        }
    }
}

/// Per-client-prefix and global token buckets applied to every incoming DNS query.
///
/// UDP and TCP use the same configured limits but separate buckets: UDP source addresses can be
/// spoofed, so a flood of forged UDP queries in a victim's name must not use up the victim's TCP
/// budget (TCP sources are verified by the handshake).
pub struct DnsRateLimiter {
    policy: CompiledPolicy,
    udp: BucketSet,
    tcp: BucketSet,
    amplification: AmplificationBudget,
    hasher_state: RandomState,
    pub metrics: RateLimiterMetrics,
}

impl DnsRateLimiter {
    pub fn new(cfg: &RateLimitConfig) -> Arc<Self> {
        let compiled = compile_policy(cfg);
        let now = Instant::now();
        let per_shard = cfg.max_buckets.div_ceil(NUM_SHARDS).max(1);
        let cap = NonZeroUsize::new(per_shard).expect("non-zero");
        let amplification = AmplificationBudget {
            per_subnet_rate: cfg.udp_amplification_bytes_per_sec,
            global_rate: cfg.udp_global_amplification_bytes_per_sec,
            global: Mutex::new(TokenBucket {
                tokens: cfg.udp_global_amplification_bytes_per_sec * AMPLIFICATION_BURST_SECS,
                last_refill: now,
            }),
            shards: (0..NUM_SHARDS)
                .map(|_| Mutex::new(LruCache::new(cap)))
                .collect(),
        };
        Arc::new(Self {
            udp: BucketSet::new(cfg, &compiled, now),
            tcp: BucketSet::new(cfg, &compiled, now),
            amplification,
            policy: compiled,
            hasher_state: RandomState::new(),
            metrics: RateLimiterMetrics::default(),
        })
    }

    /// Charges `extra_bytes` (how much larger a UDP reply is than its query) to the client
    /// network's and the global amplification budgets. `false` means the budget is used up and
    /// the reply must not be sent as is.
    pub fn consume_udp_amplification(&self, client_ip: IpAddr, extra_bytes: usize) -> bool {
        self.consume_udp_amplification_at(client_ip, extra_bytes, Instant::now())
    }

    pub fn consume_udp_amplification_at(
        &self,
        client_ip: IpAddr,
        extra_bytes: usize,
        now: Instant,
    ) -> bool {
        let budget = &self.amplification;
        let cost = extra_bytes as f64;
        let mut ok = true;
        if budget.per_subnet_rate > 0.0 {
            let rate = budget.per_subnet_rate;
            let burst = rate * AMPLIFICATION_BURST_SECS;
            let key = subnet_key_for(client_ip);
            let shard_idx = (self.hasher_state.hash_one(key) as usize) % NUM_SHARDS;
            let mut cache = budget.shards[shard_idx].lock();
            let bucket = cache.get_or_insert_mut(key, || TokenBucket {
                tokens: burst,
                last_refill: now,
            });
            ok = bucket.try_consume(now, rate, burst, cost);
        }
        if ok && budget.global_rate > 0.0 {
            let rate = budget.global_rate;
            ok = budget
                .global
                .lock()
                .try_consume(now, rate, rate * AMPLIFICATION_BURST_SECS, cost);
        }
        if !ok {
            self.metrics
                .amplification_truncated
                .fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    /// Accounts one DNS query from `client_ip` received over `transport`.
    pub fn check(&self, client_ip: IpAddr, transport: Transport) -> RateLimitDecision {
        self.check_at(client_ip, transport, Instant::now())
    }

    pub fn check_at(
        &self,
        client_ip: IpAddr,
        transport: Transport,
        now: Instant,
    ) -> RateLimitDecision {
        let canonical = client_ip.to_canonical();
        let policy = &self.policy;
        let set = match transport {
            Transport::Udp => &self.udp,
            Transport::Tcp => &self.tcp,
        };

        let prefix_allowed = match canonical {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4) as u128;
                if let Some(spec) = policy.v4_trie.longest_match(bits, 32) {
                    self.consume_rule(set, spec, 4, bits, 32, now)
                } else if let Some((plen, qps, burst)) = policy.fallback_v4 {
                    let key = BucketKey::Fallback {
                        ip_version: 4,
                        prefix_len: plen,
                        network_bits: mask_bits(bits, 32, plen),
                    };
                    self.consume_sharded(set, key, now, qps, burst)
                } else {
                    true
                }
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                if let Some(spec) = policy.v6_trie.longest_match(bits, 128) {
                    self.consume_rule(set, spec, 6, bits, 128, now)
                } else if let Some((plen, qps, burst)) = policy.fallback_v6 {
                    let key = BucketKey::Fallback {
                        ip_version: 6,
                        prefix_len: plen,
                        network_bits: mask_bits(bits, 128, plen),
                    };
                    self.consume_sharded(set, key, now, qps, burst)
                } else {
                    true
                }
            }
        };

        if !prefix_allowed {
            self.metrics.dropped_prefix.fetch_add(1, Ordering::Relaxed);
            return RateLimitDecision::LimitedByPrefix;
        }

        if let Some((global_qps, global_burst)) = policy.global {
            let mut gb = set.global.lock();
            if !gb.try_consume(now, global_qps, global_burst, 1.0) {
                self.metrics.dropped_global.fetch_add(1, Ordering::Relaxed);
                return RateLimitDecision::LimitedByGlobal;
            }
        }

        self.metrics.allowed.fetch_add(1, Ordering::Relaxed);
        RateLimitDecision::Allowed
    }

    fn consume_rule(
        &self,
        set: &BucketSet,
        spec: RuleSpec,
        ip_version: u8,
        bits: u128,
        total_bits: u8,
        now: Instant,
    ) -> bool {
        if let Some(Some(bucket)) = set.rules.get(spec.rule_id as usize) {
            return bucket.lock().try_consume(now, spec.qps, spec.burst, 1.0);
        }
        let eff_plen = spec
            .grouping_prefix_len
            .unwrap_or(spec.matched_prefix_len)
            .clamp(spec.matched_prefix_len, total_bits);
        let key = BucketKey::Rule {
            rule_id: spec.rule_id,
            ip_version,
            prefix_len: eff_plen,
            network_bits: mask_bits(bits, total_bits, eff_plen),
        };
        self.consume_sharded(set, key, now, spec.qps, spec.burst)
    }

    fn consume_sharded(
        &self,
        set: &BucketSet,
        key: BucketKey,
        now: Instant,
        qps: f64,
        burst: f64,
    ) -> bool {
        if qps <= 0.0 || burst < 1.0 {
            return false;
        }
        let shard_idx = (self.hasher_state.hash_one(key) as usize) % NUM_SHARDS;
        let mut cache = set.shards[shard_idx].lock();
        if let Some(bucket) = cache.get_mut(&key) {
            bucket.try_consume(now, qps, burst, 1.0)
        } else {
            let mut bucket = TokenBucket {
                tokens: burst,
                last_refill: now,
            };
            let ok = bucket.try_consume(now, qps, burst, 1.0);
            cache.put(key, bucket);
            ok
        }
    }
}

/// Per-subnet (/48 IPv6, /24 IPv4) AND global HTTP write rate limiter using process-seeded SipHash.
pub struct HttpWriteRateLimiter {
    subnet_qps: f64,
    subnet_burst: f64,
    global_qps: f64,
    global_burst: f64,
    global_bucket: Mutex<TokenBucket>,
    shards: Vec<Mutex<LruCache<(u8, u128), TokenBucket>>>,
    hasher_state: RandomState,
}

impl HttpWriteRateLimiter {
    pub fn new(subnet_qps: f64, subnet_burst: f64, global_qps: f64, global_burst: f64) -> Self {
        let cap = NonZeroUsize::new(512).expect("non-zero");
        let shards = (0..16).map(|_| Mutex::new(LruCache::new(cap))).collect();
        Self {
            subnet_qps,
            subnet_burst,
            global_qps,
            global_burst,
            global_bucket: Mutex::new(TokenBucket {
                tokens: global_burst,
                last_refill: Instant::now(),
            }),
            shards,
            hasher_state: RandomState::new(),
        }
    }

    pub fn shard_index(&self, client_ip: IpAddr) -> usize {
        let key = subnet_key_for(client_ip);
        (self.hasher_state.hash_one(key) as usize) % self.shards.len()
    }

    pub fn check(&self, client_ip: IpAddr) -> bool {
        let key = subnet_key_for(client_ip);
        let idx = (self.hasher_state.hash_one(key) as usize) % self.shards.len();
        let now = Instant::now();

        let subnet_ok = {
            let mut shard = self.shards[idx].lock();
            if let Some(bucket) = shard.get_mut(&key) {
                bucket.try_consume(now, self.subnet_qps, self.subnet_burst, 1.0)
            } else {
                let mut bucket = TokenBucket {
                    tokens: self.subnet_burst,
                    last_refill: now,
                };
                let ok = bucket.try_consume(now, self.subnet_qps, self.subnet_burst, 1.0);
                shard.put(key, bucket);
                ok
            }
        };
        if !subnet_ok {
            return false;
        }

        let mut gb = self.global_bucket.lock();
        gb.try_consume(now, self.global_qps, self.global_burst, 1.0)
    }
}

/// Tracks active TCP connections per client subnet (`/48` IPv6, `/24` IPv4) so a single host
/// cannot monopolize all TCP listener slots.
pub struct SubnetConnTracker {
    max_per_subnet: usize,
    counts: Mutex<HashMap<(u8, u128), usize>>,
}

pub struct SubnetConnGuard {
    tracker: Arc<SubnetConnTracker>,
    key: (u8, u128),
}

impl Drop for SubnetConnGuard {
    fn drop(&mut self) {
        let mut map = self.tracker.counts.lock();
        if let Some(c) = map.get_mut(&self.key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.key);
            }
        }
    }
}

impl SubnetConnTracker {
    pub fn new(max_per_subnet: usize) -> Arc<Self> {
        Arc::new(Self {
            max_per_subnet,
            counts: Mutex::new(HashMap::new()),
        })
    }

    pub fn try_acquire(self: &Arc<Self>, peer_ip: IpAddr) -> Option<SubnetConnGuard> {
        let key = subnet_key_for(peer_ip);
        let mut map = self.counts.lock();
        let entry = map.entry(key).or_insert(0);
        if *entry >= self.max_per_subnet {
            return None;
        }
        *entry += 1;
        Some(SubnetConnGuard {
            tracker: self.clone(),
            key,
        })
    }
}

/// The client network used for per-subnet accounting: the /48 for IPv6, the /24 for IPv4
/// (IPv4-mapped IPv6 addresses count as IPv4).
pub fn client_subnet(client_ip: IpAddr) -> IpNet {
    match client_ip.to_canonical() {
        IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 24).expect("valid prefix length").trunc()),
        IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 48).expect("valid prefix length").trunc()),
    }
}

fn subnet_key_for(client_ip: IpAddr) -> (u8, u128) {
    match client_ip.to_canonical() {
        IpAddr::V4(v4) => (4, mask_bits(u32::from(v4) as u128, 32, 24)),
        IpAddr::V6(v6) => (6, mask_bits(u128::from(v6), 128, 48)),
    }
}

/// Ungrouped rules (no `grouping_prefix_len`, or one equal to the CIDR length) share a single
/// bucket for the whole CIDR, so they get a fixed bucket instead of an LRU entry.
fn has_dedicated_bucket(rule: &RateLimitRule) -> bool {
    rule.enabled
        && rule
            .grouping_prefix_len
            .is_none_or(|g| g <= rule.cidr.prefix_len())
}

fn compile_policy(cfg: &RateLimitConfig) -> CompiledPolicy {
    let mut v4_trie = PrefixTrie::new();
    let mut v6_trie = PrefixTrie::new();

    // Rules are validated to have unique CIDRs, so insertion order does not matter; the trie's
    // longest-prefix match picks the most specific rule for each client address.
    for (idx, rule) in cfg.rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        let net = rule.cidr.trunc();
        let spec = RuleSpec {
            rule_id: idx as u32,
            qps: rule.qps,
            burst: rule.effective_burst(),
            matched_prefix_len: net.prefix_len(),
            grouping_prefix_len: rule.grouping_prefix_len,
        };
        match net {
            IpNet::V4(n) => {
                v4_trie.insert_bits(u32::from(n.network()) as u128, 32, n.prefix_len(), spec)
            }
            IpNet::V6(n) => v6_trie.insert_bits(u128::from(n.network()), 128, n.prefix_len(), spec),
        }
    }

    let fallback_v4 = cfg
        .fallback_ipv4_qps
        .filter(|q| *q > 0.0)
        .map(|q| (cfg.fallback_ipv4_prefix_len, q, cfg.fallback_ipv4_burst));
    let fallback_v6 = cfg
        .fallback_ipv6_qps
        .filter(|q| *q > 0.0)
        .map(|q| (cfg.fallback_ipv6_prefix_len, q, cfg.fallback_ipv6_burst));

    CompiledPolicy {
        global: (cfg.global_qps > 0.0).then_some((cfg.global_qps, cfg.global_burst)),
        v4_trie,
        v6_trie,
        fallback_v4,
        fallback_v6,
    }
}

#[inline]
fn mask_bits(bits: u128, total_bits: u8, prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= total_bits {
        bits
    } else {
        let host_bits = total_bits - prefix_len;
        (bits >> host_bits) << host_bits
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::Duration;

    use super::*;
    use crate::config::RateLimitRule;
    use crate::dns::server::Transport::{Tcp, Udp};

    fn cfg_with(global_qps: f64, global_burst: f64, rules: &[&str]) -> RateLimitConfig {
        RateLimitConfig {
            global_qps,
            global_burst,
            rules: rules
                .iter()
                .map(|r| r.parse::<RateLimitRule>().unwrap())
                .collect(),
            ..RateLimitConfig::default()
        }
    }

    #[test]
    fn enforces_burst_strictly_below_qps_and_handles_reordered_timestamps() {
        // qps = 100, burst = 2 MUST allow only 2 at t0.
        let limiter =
            DnsRateLimiter::new(&cfg_with(10_000.0, 10_000.0, &["2001:db8:abcd::/48=100,2"]));
        let t0 = Instant::now();
        let t_later = t0 + Duration::from_millis(20);
        let ip: IpAddr = "2001:db8:abcd::1".parse().unwrap();

        assert_eq!(
            limiter.check_at(ip, Udp, t_later),
            RateLimitDecision::Allowed
        );
        // Out-of-order earlier timestamp t0 must NOT move last_refill backwards
        assert_eq!(limiter.check_at(ip, Udp, t0), RateLimitDecision::Allowed);
        assert_eq!(
            limiter.check_at(ip, Udp, t_later),
            RateLimitDecision::LimitedByPrefix
        );
    }

    #[test]
    fn longest_prefix_rule_wins_and_grouping_splits_buckets() {
        let limiter = DnsRateLimiter::new(&cfg_with(
            0.0,
            0.0,
            &["2001:db8::/32=1,1,48", "2001:db8:ffff::/48=1,3"],
        ));
        let t0 = Instant::now();
        // /32 rule grouped per /48: each /48 gets its own single-token bucket.
        let a1: IpAddr = "2001:db8:1::1".parse().unwrap();
        let a2: IpAddr = "2001:db8:1::2".parse().unwrap();
        let b: IpAddr = "2001:db8:2::1".parse().unwrap();
        assert!(limiter.check_at(a1, Udp, t0).is_allowed());
        assert!(!limiter.check_at(a2, Udp, t0).is_allowed());
        assert!(limiter.check_at(b, Udp, t0).is_allowed());
        // More specific /48 rule overrides the /32 rule (burst 3).
        let c: IpAddr = "2001:db8:ffff::9".parse().unwrap();
        for _ in 0..3 {
            assert!(limiter.check_at(c, Udp, t0).is_allowed());
        }
        assert!(!limiter.check_at(c, Udp, t0).is_allowed());
    }

    #[test]
    fn lru_churn_cannot_refill_an_exhausted_ungrouped_rule() {
        // max_buckets = 64 -> one LRU slot per shard, so any other client evicts everything.
        let mut cfg = cfg_with(0.0, 0.0, &["2001:db8:ffff::/48=0.001,2"]);
        cfg.max_buckets = 64;
        let limiter = DnsRateLimiter::new(&cfg);
        let t0 = Instant::now();
        let limited: IpAddr = "2001:db8:ffff::1".parse().unwrap();
        assert!(limiter.check_at(limited, Udp, t0).is_allowed());
        assert!(limiter.check_at(limited, Udp, t0).is_allowed());
        assert!(!limiter.check_at(limited, Udp, t0).is_allowed());

        // Thousands of other /48s (fallback buckets) churn every LRU shard.
        for i in 0..4096u32 {
            let ip: IpAddr = format!("2001:db9:{i:x}::1").parse().unwrap();
            assert!(limiter.check_at(ip, Udp, t0).is_allowed());
        }
        assert_eq!(
            limiter.check_at(limited, Udp, t0),
            RateLimitDecision::LimitedByPrefix
        );
    }

    #[test]
    fn udp_and_tcp_have_separate_budgets() {
        // Spoofed UDP in a victim's name must not use up the victim's (verified) TCP budget.
        let limiter = DnsRateLimiter::new(&cfg_with(2.0, 2.0, &["2001:db8:1::/48=0.001,2"]));
        let t0 = Instant::now();
        let victim: IpAddr = "2001:db8:1::53".parse().unwrap();
        assert!(limiter.check_at(victim, Udp, t0).is_allowed());
        assert!(limiter.check_at(victim, Udp, t0).is_allowed());
        assert!(!limiter.check_at(victim, Udp, t0).is_allowed());
        // Prefix and global buckets are both untouched for TCP.
        assert!(limiter.check_at(victim, Tcp, t0).is_allowed());
        assert!(limiter.check_at(victim, Tcp, t0).is_allowed());
        assert_eq!(
            limiter.check_at(victim, Tcp, t0),
            RateLimitDecision::LimitedByPrefix
        );
        assert_eq!(
            limiter.check_at("2001:db8:2::1".parse().unwrap(), Tcp, t0),
            RateLimitDecision::LimitedByGlobal
        );
    }

    #[test]
    fn amplification_budget_is_per_subnet_and_global() {
        let mut cfg = cfg_with(0.0, 0.0, &[]);
        cfg.udp_amplification_bytes_per_sec = 1000.0; // burst 4000 bytes per /48 or /24
        cfg.udp_global_amplification_bytes_per_sec = 2000.0; // burst 8000 bytes in total
        let limiter = DnsRateLimiter::new(&cfg);
        let t0 = Instant::now();
        let victim: IpAddr = "2001:db8:1::1".parse().unwrap();
        let same_48: IpAddr = "2001:db8:1:ffff::9".parse().unwrap();
        assert!(limiter.consume_udp_amplification_at(victim, 3000, t0));
        // The whole /48 shares the budget: 1000 left.
        assert!(!limiter.consume_udp_amplification_at(same_48, 1200, t0));
        assert!(limiter.consume_udp_amplification_at(same_48, 1000, t0));
        // It refills at the configured rate (500 ms -> 500 bytes).
        let t1 = t0 + Duration::from_millis(500);
        assert!(limiter.consume_udp_amplification_at(victim, 500, t1));
        assert!(!limiter.consume_udp_amplification_at(victim, 100, t1));
        // Other networks have their own budget until the global one runs out: 4500 used so far,
        // +1000 refilled globally by t1 -> 4500 left; two more /48s use 2000, a 3000 one fails.
        assert!(limiter.consume_udp_amplification_at("2001:db8:2::1".parse().unwrap(), 1000, t1));
        assert!(limiter.consume_udp_amplification_at("2001:db8:3::1".parse().unwrap(), 1000, t1));
        assert!(!limiter.consume_udp_amplification_at("2001:db8:4::1".parse().unwrap(), 3000, t1));
        assert_eq!(
            limiter
                .metrics
                .amplification_truncated
                .load(Ordering::Relaxed),
            3
        );

        // 0 disables both checks.
        cfg.udp_amplification_bytes_per_sec = 0.0;
        cfg.udp_global_amplification_bytes_per_sec = 0.0;
        let off = DnsRateLimiter::new(&cfg);
        assert!(off.consume_udp_amplification_at(victim, 1_000_000, t0));
    }

    #[test]
    fn client_subnet_is_48_or_24() {
        assert_eq!(
            client_subnet("2001:db8:aa:bb::1".parse().unwrap()).to_string(),
            "2001:db8:aa::/48"
        );
        assert_eq!(
            client_subnet("::ffff:198.51.100.77".parse().unwrap()).to_string(),
            "198.51.100.0/24"
        );
    }

    #[test]
    fn global_limit_applies_across_prefixes_and_zero_disables_it() {
        let mut cfg = cfg_with(1.0, 2.0, &[]);
        cfg.fallback_ipv6_qps = None;
        let limiter = DnsRateLimiter::new(&cfg);
        let t0 = Instant::now();
        assert!(
            limiter
                .check_at("2001:db8:1::1".parse().unwrap(), Udp, t0)
                .is_allowed()
        );
        assert!(
            limiter
                .check_at("2001:db8:2::1".parse().unwrap(), Udp, t0)
                .is_allowed()
        );
        assert_eq!(
            limiter.check_at("2001:db8:3::1".parse().unwrap(), Udp, t0),
            RateLimitDecision::LimitedByGlobal
        );

        cfg.global_qps = 0.0;
        let unlimited = DnsRateLimiter::new(&cfg);
        for i in 0..1000u16 {
            let ip: IpAddr = format!("2001:db8:{i:x}::1").parse().unwrap();
            assert!(unlimited.check_at(ip, Udp, t0).is_allowed());
        }
    }

    #[test]
    fn http_write_limiter_distributes_across_shards_and_enforces_global_cap() {
        let http_lim = HttpWriteRateLimiter::new(5.0, 5.0, 3.0, 3.0);
        let mut seen_v4 = HashSet::new();
        let mut seen_v6 = HashSet::new();
        for i in 0u8..128 {
            seen_v4.insert(http_lim.shard_index(format!("198.51.{i}.1").parse().unwrap()));
            seen_v6.insert(http_lim.shard_index(format!("2001:db8:{i:x}::1").parse().unwrap()));
        }
        assert!(seen_v4.len() >= 10, "IPv4 /24s must spread across shards");
        assert!(seen_v6.len() >= 10, "IPv6 /48s must spread across shards");

        // Rotating /48s still hits global write burst = 3
        assert!(http_lim.check("2001:db8:1::1".parse().unwrap()));
        assert!(http_lim.check("2001:db8:2::1".parse().unwrap()));
        assert!(http_lim.check("2001:db8:3::1".parse().unwrap()));
        assert!(!http_lim.check("2001:db8:4::1".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapped_ipv6_cannot_bypass_ipv4_rule() {
        let limiter = DnsRateLimiter::new(&cfg_with(1000.0, 1000.0, &["198.51.100.0/24=1,1"]));
        let t0 = Instant::now();

        assert_eq!(
            limiter.check_at("198.51.100.7".parse().unwrap(), Udp, t0),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at("::ffff:198.51.100.8".parse().unwrap(), Udp, t0),
            RateLimitDecision::LimitedByPrefix
        );
    }
}
