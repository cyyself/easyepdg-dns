use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use lru::LruCache;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;

use crate::config::{AppConfig, DnsConfig, ExceedAction};
use crate::db::{Database, DbOpError};
use crate::dns::pktinfo::{PktInfoUdpSocket, RecvDatagramMeta, bind_tcp_listener};
use crate::dns::upstream::{UpstreamForwarder, UpstreamUdpOutcome};
use crate::dns::wire::{
    CLASS_ANY, CLASS_IN, ParseOutcome, ParsedQuery, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP,
    RCODE_REFUSED, RCODE_SERVFAIL, RData, ResourceRecord, ResponseSpec, TYPE_A, TYPE_AAAA,
    TYPE_ANY, TYPE_AXFR, TYPE_IXFR, TYPE_SOA, build_badvers_response, build_header_error,
    build_response, build_truncated_response, max_udp_size_for_query, parse_dns_packet,
};
use crate::encoding::{
    DecodedEpdgTarget, EpdgAddressMode, EpdgSlotKey, decode_epdg_ipv6, is_3gpp_pub_domain,
    parse_epdg_qname_labels,
};
use crate::ratelimit::{DnsRateLimiter, SubnetConnTracker};

const MAX_CONCURRENT_UDP_TASKS: usize = 4096;
/// Writing one response must finish within this time (reads use `dns.tcp_idle_timeout_ms`).
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// At most one "MariaDB ePDG AAAA lookup failed" warning per this interval (the rest are counted).
const DB_WARN_INTERVAL: Duration = Duration::from_secs(10);
const TCP_MAX_CONN_LIFETIME: Duration = Duration::from_secs(30);
const MAX_QUERIES_PER_TCP_CONN: usize = 64;
/// Largest possible UDP payload. The receive buffer must hold any datagram so oversized queries
/// are still rate-limited and answered with `TC=1` instead of failing as truncated reads.
const MAX_UDP_DATAGRAM: usize = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone)]
struct PositiveSlotEntry {
    epdg_ipv6: Ipv6Addr,
    ttl: u32,
    record_expires_at: Instant,
    cache_expires_at: Instant,
}

/// Generation-guarded split positive/negative LRU caches keyed by `EpdgSlotKey`.
/// Keeping positive and negative entries in separate LRUs prevents random-slot `:6...` floods
/// from evicting active registered ePDG AAAA records.
pub struct EpdgAaaaCache {
    ttl: Duration,
    neg_ttl: Duration,
    mutation_gen: AtomicU64,
    pos_cache: Mutex<LruCache<EpdgSlotKey, PositiveSlotEntry>>,
    neg_cache: Mutex<LruCache<EpdgSlotKey, Instant>>,
}

impl EpdgAaaaCache {
    pub fn new(ttl_ms: u64) -> Self {
        let cap = NonZeroUsize::new(16_384).expect("non-zero");
        let ttl = Duration::from_millis(ttl_ms);
        let neg_ttl = ttl.min(Duration::from_millis(500));
        Self {
            ttl,
            neg_ttl,
            mutation_gen: AtomicU64::new(1),
            pos_cache: Mutex::new(LruCache::new(cap)),
            neg_cache: Mutex::new(LruCache::new(cap)),
        }
    }

    pub fn current_gen(&self) -> u64 {
        self.mutation_gen.load(Ordering::Acquire)
    }

    pub fn invalidate(&self, slot: EpdgSlotKey) {
        self.mutation_gen.fetch_add(1, Ordering::AcqRel);
        if self.ttl.is_zero() {
            return;
        }
        self.pos_cache.lock().pop(&slot);
        self.neg_cache.lock().pop(&slot);
    }

    fn get(&self, slot: &EpdgSlotKey) -> Option<Option<(Ipv6Addr, u32)>> {
        if self.ttl.is_zero() {
            return None;
        }
        let now = Instant::now();
        {
            let mut pos = self.pos_cache.lock();
            if let Some(entry) = pos.get(slot) {
                if now >= entry.record_expires_at || now >= entry.cache_expires_at {
                    pos.pop(slot);
                } else {
                    let rem_secs = entry
                        .record_expires_at
                        .saturating_duration_since(now)
                        .as_secs()
                        .min(u32::MAX as u64) as u32;
                    return Some(Some((entry.epdg_ipv6, entry.ttl.min(rem_secs))));
                }
            }
        }
        if !self.neg_ttl.is_zero() {
            let mut neg = self.neg_cache.lock();
            if let Some(&exp) = neg.get(slot) {
                if now >= exp {
                    neg.pop(slot);
                } else {
                    return Some(None);
                }
            }
        }
        None
    }

    fn put_present(
        &self,
        slot: EpdgSlotKey,
        epdg_ipv6: Ipv6Addr,
        ttl: u32,
        remaining_ms: u64,
        observed_gen: u64,
    ) {
        if self.ttl.is_zero() || remaining_ms == 0 {
            return;
        }
        let now = Instant::now();
        let rec_exp = now + Duration::from_millis(remaining_ms);
        let cache_exp = (now + self.ttl).min(rec_exp);
        let mut pos = self.pos_cache.lock();
        if self.mutation_gen.load(Ordering::Acquire) == observed_gen {
            pos.put(
                slot,
                PositiveSlotEntry {
                    epdg_ipv6,
                    ttl,
                    record_expires_at: rec_exp,
                    cache_expires_at: cache_exp,
                },
            );
        }
    }

    fn put_absent(&self, slot: EpdgSlotKey, observed_gen: u64) {
        if self.neg_ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut neg = self.neg_cache.lock();
        if self.mutation_gen.load(Ordering::Acquire) == observed_gen {
            neg.put(slot, now + self.neg_ttl);
        }
    }
}

/// Lets one log line through per interval and counts what it suppressed, so per-query failures
/// during an attack cannot flood the journal.
pub struct LogThrottle {
    origin: Instant,
    /// Milliseconds since `origin` of the last emitted line (`u64::MAX` = never).
    last_ms: AtomicU64,
    suppressed: AtomicU64,
}

impl Default for LogThrottle {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            last_ms: AtomicU64::new(u64::MAX),
            suppressed: AtomicU64::new(0),
        }
    }
}

impl LogThrottle {
    /// `Some(suppressed_since_last_line)` if a line may be logged now, otherwise `None`.
    pub fn allow(&self, every: Duration) -> Option<u64> {
        let now_ms = self.origin.elapsed().as_millis() as u64;
        let last = self.last_ms.load(Ordering::Relaxed);
        let due = last == u64::MAX || now_ms.saturating_sub(last) >= every.as_millis() as u64;
        if due
            && self
                .last_ms
                .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            return Some(self.suppressed.swap(0, Ordering::Relaxed));
        }
        self.suppressed.fetch_add(1, Ordering::Relaxed);
        None
    }
}

pub struct DnsEngine {
    pub cfg: AppConfig,
    pub db: Database,
    pub rate_limiter: Arc<DnsRateLimiter>,
    pub upstream: UpstreamForwarder,
    pub aaaa_cache: Arc<EpdgAaaaCache>,
    /// Counts over-limit UDP queries for `udp_exceed_action = "truncate"` (every `udp_slip`-th).
    slip_counter: AtomicU64,
    db_warn_throttle: LogThrottle,
}

impl DnsEngine {
    pub fn new(
        cfg: AppConfig,
        db: Database,
        rate_limiter: Arc<DnsRateLimiter>,
        aaaa_cache: Arc<EpdgAaaaCache>,
    ) -> Arc<Self> {
        let upstream = UpstreamForwarder::new(&cfg.upstream);
        Arc::new(Self {
            cfg,
            db,
            rate_limiter,
            upstream,
            aaaa_cache,
            slip_counter: AtomicU64::new(0),
            db_warn_throttle: LogThrottle::default(),
        })
    }

    pub async fn handle_packet(
        &self,
        raw_pkt: &[u8],
        peer_ip: IpAddr,
        local_dst_ip: IpAddr,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        self.handle_packet_inner(raw_pkt, peer_ip, local_dst_ip, transport, true)
            .await
    }

    async fn handle_packet_inner(
        &self,
        raw_pkt: &[u8],
        peer_ip: IpAddr,
        local_dst_ip: IpAddr,
        transport: Transport,
        check_rate_limit: bool,
    ) -> Option<Vec<u8>> {
        let resp = self
            .respond(raw_pkt, peer_ip, local_dst_ip, transport, check_rate_limit)
            .await?;
        match transport {
            Transport::Udp => self.limit_udp_amplification(raw_pkt, peer_ip, local_dst_ip, resp),
            Transport::Tcp => Some(resp),
        }
    }

    /// Anti-reflection: the bytes a UDP reply adds on top of its query are charged to the client
    /// network's (and the global) amplification budget. Once that is used up the reply becomes
    /// `TC=1`, which is never larger than the query, so a spoofed query can no longer make this
    /// server send more toward the forged source than the attacker sent; a real client simply
    /// retries over TCP, which cannot be spoofed.
    fn limit_udp_amplification(
        &self,
        raw_pkt: &[u8],
        peer_ip: IpAddr,
        local_dst_ip: IpAddr,
        resp: Vec<u8>,
    ) -> Option<Vec<u8>> {
        let extra = resp.len().saturating_sub(raw_pkt.len());
        if extra == 0 || self.rate_limiter.consume_udp_amplification(peer_ip, extra) {
            return Some(resp);
        }
        match parse_dns_packet(raw_pkt) {
            ParseOutcome::Query(q) => {
                let (_, ra_advertised) = self.listener_context(local_dst_ip);
                Some(build_truncated_response(&q, false, ra_advertised))
            }
            _ => None,
        }
    }

    async fn respond(
        &self,
        raw_pkt: &[u8],
        peer_ip: IpAddr,
        local_dst_ip: IpAddr,
        transport: Transport,
        check_rate_limit: bool,
    ) -> Option<Vec<u8>> {
        if check_rate_limit && !self.rate_limiter.check(peer_ip, transport).is_allowed() {
            return match transport {
                Transport::Udp => self.over_limit_udp_reply(raw_pkt, local_dst_ip),
                Transport::Tcp => {
                    build_refused_if_valid_query(raw_pkt, self.cfg.dns.max_udp_response_bytes)
                }
            };
        }

        // Large queries must use TCP: an oversized UDP query only gets `TC=1` (a tiny reply), so
        // the client re-sends it over TCP where the source address is verified by the handshake.
        // Checked before any other handling (BADVERS, AXFR, ...) so it applies to every query.
        if transport == Transport::Udp && raw_pkt.len() > self.cfg.dns.max_udp_query_bytes {
            return self.oversized_udp_reply(raw_pkt, local_dst_ip);
        }

        let query = match parse_dns_packet(raw_pkt) {
            ParseOutcome::Ignore => return None,
            ParseOutcome::NotImp { id, opcode, rd } => {
                return Some(build_header_error(id, opcode, rd, RCODE_NOTIMP));
            }
            ParseOutcome::FormErr { id, rd } => {
                return Some(build_header_error(id, 0, rd, RCODE_FORMERR));
            }
            ParseOutcome::BadVers { query } => {
                return Some(build_badvers_response(&query));
            }
            ParseOutcome::Query(q) => q,
        };

        let udp_cap = match transport {
            Transport::Udp => Some(max_udp_size_for_query(
                &query,
                self.cfg.dns.max_udp_response_bytes,
            )),
            Transport::Tcp => None,
        };

        let (decoded_dst, ra_advertised) = self.listener_context(local_dst_ip);

        if query.qtype == TYPE_AXFR || query.qtype == TYPE_IXFR {
            let spec = ResponseSpec {
                rcode: RCODE_REFUSED,
                authoritative: false,
                recursion_available: false,
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
            };
            return Some(build_response(&query, &spec, udp_cap));
        }

        // 1. Routed /64 BCD-encoded 3GPP VoWiFi ePDG resolver:
        //    - Mode 0 (`:0<mcc>:<mnc>:<ipv4>`): IPv4 A-only, AAAA -> NODATA
        //    - Mode 6 (`:6<mcc>:<mnc>:<ipv4>`): IPv6 AAAA-only (registered in MariaDB), A -> NODATA
        //    - Mode a (`:a<mcc>:<mnc>:<ipv4>`): Mixed Dual-Stack (A + registered AAAA)
        if let Some(target) = decoded_dst {
            if let Some(q_plmn) = parse_epdg_qname_labels(&query.qname_labels)
                && q_plmn.mcc_bcd == target.mcc_bcd
                && q_plmn.mnc_bcd == target.mnc_bcd
            {
                let spec = self
                    .resolve_matched_epdg(&query, target, ra_advertised)
                    .await;
                return Some(build_response(&query, &spec, udp_cap));
            }

            // Never forward mismatched *.pub.3gppnetwork.org queries upstream from an encoded
            // listener so test handsets never leak to a live carrier's ePDG.
            if is_3gpp_pub_domain(&query.qname_labels) {
                let spec = ResponseSpec {
                    rcode: RCODE_NOERROR,
                    authoritative: true,
                    recursion_available: ra_advertised,
                    answers: vec![],
                    authorities: vec![self.epdg_soa_rr()],
                    additionals: vec![],
                };
                return Some(build_response(&query, &spec, udp_cap));
            }
        }

        // 2. Upstream recursive forwarding with RFC 7871 EDNS Client Subnet (ECS)
        if !ra_advertised || query.qtype == TYPE_ANY || query.qclass != CLASS_IN {
            let spec = ResponseSpec {
                rcode: RCODE_REFUSED,
                authoritative: false,
                recursion_available: false,
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
            };
            return Some(build_response(&query, &spec, udp_cap));
        }

        match transport {
            Transport::Udp => {
                let max_len = udp_cap.unwrap_or(512);
                match self
                    .upstream
                    .forward_udp(raw_pkt, &query, peer_ip, max_len)
                    .await
                {
                    Ok(UpstreamUdpOutcome::Payload(resp)) => Some(resp),
                    Ok(UpstreamUdpOutcome::Truncated) => {
                        Some(build_truncated_response(&query, false, true))
                    }
                    Err(err) => {
                        tracing::debug!(
                            qname = %query.qname_display(),
                            qtype = query.qtype,
                            error = %err,
                            "upstream UDP DNS resolution failed"
                        );
                        let spec = ResponseSpec {
                            rcode: RCODE_SERVFAIL,
                            authoritative: false,
                            recursion_available: true,
                            answers: vec![],
                            authorities: vec![],
                            additionals: vec![],
                        };
                        Some(build_response(&query, &spec, udp_cap))
                    }
                }
            }
            Transport::Tcp => match self.upstream.forward_tcp(raw_pkt, &query, peer_ip).await {
                Ok(resp) => Some(resp),
                Err(err) => {
                    tracing::debug!(
                        qname = %query.qname_display(),
                        qtype = query.qtype,
                        error = %err,
                        "upstream TCP DNS resolution failed"
                    );
                    let spec = ResponseSpec {
                        rcode: RCODE_SERVFAIL,
                        authoritative: false,
                        recursion_available: true,
                        answers: vec![],
                        authorities: vec![],
                        additionals: vec![],
                    };
                    Some(build_response(&query, &spec, None))
                }
            },
        }
    }

    /// Decodes the encoded ePDG target of the listener address (if any) and whether recursion
    /// is offered on it.
    fn listener_context(&self, local_dst_ip: IpAddr) -> (Option<DecodedEpdgTarget>, bool) {
        let decoded_dst = match local_dst_ip.to_canonical() {
            IpAddr::V6(dst_v6) => decode_epdg_ipv6(self.cfg.dns.routed_prefix, dst_v6),
            IpAddr::V4(_) => None,
        };
        let ra = self.upstream.is_enabled()
            && (!self.cfg.upstream.forward_only_on_encoded_dst || decoded_dst.is_some());
        (decoded_dst, ra)
    }

    /// Reply (if any) to a UDP query that exceeded its rate limit, per `ratelimit.udp_exceed_action`.
    /// It is never larger than the query, so it cannot be used for amplification. Synchronous so
    /// the UDP loop can build it straight from its receive buffer.
    fn over_limit_udp_reply(&self, raw_pkt: &[u8], local_dst_ip: IpAddr) -> Option<Vec<u8>> {
        match self.cfg.ratelimit.udp_exceed_action {
            ExceedAction::Drop => None,
            ExceedAction::Refused => {
                build_refused_if_valid_query(raw_pkt, self.cfg.dns.max_udp_response_bytes)
            }
            ExceedAction::Truncate => {
                let n = self.slip_counter.fetch_add(1, Ordering::Relaxed);
                if !n.is_multiple_of(u64::from(self.cfg.ratelimit.udp_slip.max(1))) {
                    return None;
                }
                match parse_dns_packet(raw_pkt) {
                    ParseOutcome::Query(q) | ParseOutcome::BadVers { query: q } => {
                        let (_, ra_advertised) = self.listener_context(local_dst_ip);
                        Some(build_truncated_response(&q, false, ra_advertised))
                    }
                    _ => None,
                }
            }
        }
    }

    /// Reply to a UDP query larger than `dns.max_udp_query_bytes`: a small `TC=1` (or a header-only
    /// error for unparseable input), never an answer. Synchronous on purpose so the UDP loop can
    /// build it straight from its receive buffer without copying the datagram into a task.
    fn oversized_udp_reply(&self, raw_pkt: &[u8], local_dst_ip: IpAddr) -> Option<Vec<u8>> {
        let query = match parse_dns_packet(raw_pkt) {
            ParseOutcome::Query(q) | ParseOutcome::BadVers { query: q } => q,
            ParseOutcome::NotImp { id, opcode, rd } => {
                return Some(build_header_error(id, opcode, rd, RCODE_NOTIMP));
            }
            ParseOutcome::FormErr { id, rd } => {
                return Some(build_header_error(id, 0, rd, RCODE_FORMERR));
            }
            ParseOutcome::Ignore => return None,
        };
        let (_, ra_advertised) = self.listener_context(local_dst_ip);
        Some(build_truncated_response(&query, false, ra_advertised))
    }

    async fn resolve_matched_epdg(
        &self,
        query: &ParsedQuery,
        target: DecodedEpdgTarget,
        ra: bool,
    ) -> ResponseSpec {
        if query.qclass != CLASS_IN && query.qclass != CLASS_ANY {
            return ResponseSpec {
                rcode: RCODE_REFUSED,
                authoritative: false,
                recursion_available: ra,
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
            };
        }

        // When `dns.enable_epdg_aaaa` is disabled, pure IPv6-only (`:6<mcc>:...`) listeners
        // return REFUSED so operators immediately see that AAAA mode is disabled.
        if !self.cfg.dns.enable_epdg_aaaa && target.mode == EpdgAddressMode::Ipv6Only {
            return ResponseSpec {
                rcode: RCODE_REFUSED,
                authoritative: false,
                recursion_available: ra,
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
            };
        }

        let mut answers = Vec::with_capacity(2);

        if (query.qtype == TYPE_A || query.qtype == TYPE_ANY) && target.mode.serves_ipv4() {
            answers.push(ResourceRecord {
                owner: None,
                rtype: TYPE_A,
                rclass: CLASS_IN,
                ttl: self.cfg.dns.epdg_ttl,
                rdata: RData::A(target.ipv4),
            });
        }

        if (query.qtype == TYPE_AAAA || query.qtype == TYPE_ANY)
            && self.cfg.dns.enable_epdg_aaaa
            && target.mode.serves_ipv6()
        {
            match self.lookup_slot_aaaa(target.slot_key()).await {
                Ok(Some((epdg_v6, eff_ttl))) => {
                    answers.push(ResourceRecord {
                        owner: None,
                        rtype: TYPE_AAAA,
                        rclass: CLASS_IN,
                        ttl: eff_ttl,
                        rdata: RData::AAAA(epdg_v6),
                    });
                }
                Ok(None) => {}
                Err(err) => {
                    if let Some(suppressed) = self.db_warn_throttle.allow(DB_WARN_INTERVAL) {
                        tracing::warn!(
                            slot = ?target.slot_key(),
                            error = %err,
                            suppressed,
                            "MariaDB ePDG AAAA lookup failed (similar failures since the last line are counted in `suppressed`)"
                        );
                    }
                    return ResponseSpec {
                        rcode: RCODE_SERVFAIL,
                        authoritative: false,
                        recursion_available: ra,
                        answers: vec![],
                        authorities: vec![],
                        additionals: vec![],
                    };
                }
            }
        }

        let authorities = if answers.is_empty() {
            let neg_ttl = if target.mode.serves_ipv6() && query.qtype == TYPE_AAAA {
                self.cfg.dns.epdg_ttl.min(10)
            } else {
                self.cfg.dns.epdg_ttl
            };
            vec![self.epdg_soa_rr_with_ttl(neg_ttl)]
        } else {
            vec![]
        };

        ResponseSpec {
            rcode: RCODE_NOERROR,
            authoritative: true,
            recursion_available: ra,
            answers,
            authorities,
            additionals: vec![],
        }
    }

    async fn lookup_slot_aaaa(
        &self,
        slot: EpdgSlotKey,
    ) -> std::result::Result<Option<(Ipv6Addr, u32)>, DbOpError> {
        if let Some(cached) = self.aaaa_cache.get(&slot) {
            return Ok(cached);
        }
        let gen_before = self.aaaa_cache.current_gen();
        match self.db.get_active_epdg_aaaa_for_dns(slot).await? {
            Some(rec) => {
                let eff_ttl = rec.ttl.min(rec.remaining_secs);
                self.aaaa_cache.put_present(
                    slot,
                    rec.epdg_ipv6,
                    rec.ttl,
                    rec.remaining_ms,
                    gen_before,
                );
                Ok(Some((rec.epdg_ipv6, eff_ttl)))
            }
            None => {
                self.aaaa_cache.put_absent(slot, gen_before);
                Ok(None)
            }
        }
    }

    fn epdg_soa_rr(&self) -> ResourceRecord {
        self.epdg_soa_rr_with_ttl(self.cfg.dns.epdg_ttl)
    }

    fn epdg_soa_rr_with_ttl(&self, ttl: u32) -> ResourceRecord {
        ResourceRecord {
            owner: Some("pub.3gppnetwork.org".to_string()),
            rtype: TYPE_SOA,
            rclass: CLASS_IN,
            ttl,
            rdata: RData::SOA {
                mname: "ns.pub.3gppnetwork.org".to_string(),
                rname: "hostmaster.pub.3gppnetwork.org".to_string(),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: ttl,
            },
        }
    }
}

fn build_refused_if_valid_query(raw_pkt: &[u8], max_udp_response_bytes: usize) -> Option<Vec<u8>> {
    match parse_dns_packet(raw_pkt) {
        ParseOutcome::Query(q) => {
            let spec = ResponseSpec {
                rcode: RCODE_REFUSED,
                authoritative: false,
                recursion_available: false,
                answers: vec![],
                authorities: vec![],
                additionals: vec![],
            };
            Some(build_response(
                &q,
                &spec,
                Some(max_udp_size_for_query(&q, max_udp_response_bytes)),
            ))
        }
        _ => None,
    }
}

pub async fn serve_udp_loop(
    sock: Arc<PktInfoUdpSocket>,
    engine: Arc<DnsEngine>,
    sem: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM];

    loop {
        let meta = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            res = sock.recv_pkt(&mut buf) => {
                match res {
                    Ok(m) => m,
                    Err(err) => {
                        tracing::debug!(error = %err, "UDP recvmsg error");
                        // A malformed datagram is already consumed; only back off on socket errors
                        // so bad input can never stall the listener for other clients.
                        if err.kind() != std::io::ErrorKind::InvalidData {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        continue;
                    }
                }
            }
        };

        if meta.len < 12 || (buf[2] & 0x80) != 0 {
            continue;
        }

        // Over-limit and oversized queries only ever get a tiny reply (or none). Build it straight
        // from the receive buffer and send it from a task, so floods neither copy whole datagrams
        // nor block this receive loop on a full send buffer.
        let small_reply = if !engine
            .rate_limiter
            .check(meta.peer.ip(), Transport::Udp)
            .is_allowed()
        {
            Some(engine.over_limit_udp_reply(&buf[..meta.len], meta.local_ip))
        } else if meta.len > engine.cfg.dns.max_udp_query_bytes {
            Some(engine.oversized_udp_reply(&buf[..meta.len], meta.local_ip))
        } else {
            None
        };
        if let Some(reply) = small_reply {
            let Some(resp) = reply else {
                continue;
            };
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                continue;
            };
            let (sock_clone, eng_clone) = (sock.clone(), engine.clone());
            tokio::spawn(async move {
                let _permit = permit;
                send_udp_reply(&sock_clone, &eng_clone, &resp, &meta).await;
            });
            continue;
        }

        let Ok(permit) = sem.clone().try_acquire_owned() else {
            continue;
        };

        let pkt_bytes = buf[..meta.len].to_vec();
        let sock_clone = sock.clone();
        let eng_clone = engine.clone();

        tokio::spawn(async move {
            let _permit = permit;
            if let Some(resp) = eng_clone
                .handle_packet_inner(
                    &pkt_bytes,
                    meta.peer.ip(),
                    meta.local_ip,
                    Transport::Udp,
                    false,
                )
                .await
            {
                send_udp_reply(&sock_clone, &eng_clone, &resp, &meta).await;
            }
        });
    }
}

async fn send_udp_reply(
    sock: &PktInfoUdpSocket,
    engine: &DnsEngine,
    resp: &[u8],
    meta: &RecvDatagramMeta,
) {
    if let Err(err) = sock
        .send_pkt(resp, meta.peer, meta.local_ip, meta.ifindex)
        .await
    {
        engine
            .rate_limiter
            .metrics
            .send_errors
            .fetch_add(1, Ordering::Relaxed);
        tracing::debug!(peer = %meta.peer, local = %meta.local_ip, error = %err, "UDP sendmsg failed");
    }
}

pub async fn serve_tcp_loop(
    listener: TcpListener,
    engine: Arc<DnsEngine>,
    sem: Arc<Semaphore>,
    subnet_tracker: Arc<SubnetConnTracker>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    loop {
        let (stream, peer) = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            res = listener.accept() => {
                match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::debug!(error = %err, "TCP accept transient error");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                }
            }
        };

        let Ok(permit) = sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let Some(subnet_guard) = subnet_tracker.try_acquire(peer.ip()) else {
            drop(stream);
            continue;
        };

        let eng_clone = engine.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _subnet_guard = subnet_guard;
            let _ = timeout(
                TCP_MAX_CONN_LIFETIME,
                handle_tcp_conn(stream, peer.ip(), eng_clone),
            )
            .await;
        });
    }
}

pub async fn handle_tcp_conn(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    engine: Arc<DnsEngine>,
) -> Result<()> {
    let local_ip = stream.local_addr()?.ip();
    let _ = stream.set_nodelay(true);
    let idle_timeout = Duration::from_millis(engine.cfg.dns.tcp_idle_timeout_ms);

    for _ in 0..MAX_QUERIES_PER_TCP_CONN {
        let mut len_buf = [0u8; 2];
        let Ok(Ok(_)) = timeout(idle_timeout, stream.read_exact(&mut len_buf)).await else {
            break;
        };
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len < 12 {
            break;
        }
        let mut msg = vec![0u8; msg_len];
        let Ok(Ok(_)) = timeout(idle_timeout, stream.read_exact(&mut msg)).await else {
            break;
        };

        let Some(resp) = engine
            .handle_packet(&msg, peer_ip, local_ip, Transport::Tcp)
            .await
        else {
            break;
        };
        if resp.len() > u16::MAX as usize {
            break;
        }

        let out_len = (resp.len() as u16).to_be_bytes();
        let Ok(Ok(_)) = timeout(TCP_WRITE_TIMEOUT, async {
            stream.write_all(&out_len).await?;
            stream.write_all(&resp).await?;
            stream.flush().await
        })
        .await
        else {
            break;
        };
    }
    Ok(())
}

pub fn shared_dns_budgets(
    dns: &DnsConfig,
) -> (Arc<Semaphore>, Arc<Semaphore>, Arc<SubnetConnTracker>) {
    (
        Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_TASKS)),
        Arc::new(Semaphore::new(dns.tcp_max_connections)),
        SubnetConnTracker::new(dns.tcp_max_connections_per_subnet),
    )
}

pub fn bind_configured_listeners(
    cfg: &AppConfig,
) -> Result<(Vec<Arc<PktInfoUdpSocket>>, Vec<TcpListener>)> {
    let mut udp_socks = Vec::new();
    let mut tcp_listeners = Vec::new();

    if let Some(addr6) = cfg.dns.effective_listen_ipv6() {
        udp_socks.push(Arc::new(PktInfoUdpSocket::bind(addr6, cfg.dns.freebind)?));
        tcp_listeners.push(bind_tcp_listener(addr6, cfg.dns.freebind)?);
    }
    if let Some(addr4) = cfg.dns.effective_listen_ipv4() {
        udp_socks.push(Arc::new(PktInfoUdpSocket::bind(addr4, cfg.dns.freebind)?));
        tcp_listeners.push(bind_tcp_listener(addr4, cfg.dns.freebind)?);
    }

    Ok((udp_socks, tcp_listeners))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_throttle_emits_once_per_interval_and_counts_the_rest() {
        let t = LogThrottle::default();
        let every = Duration::from_secs(3600);
        assert_eq!(t.allow(every), Some(0));
        for _ in 0..5 {
            assert_eq!(t.allow(every), None);
        }
        // Force the interval to have elapsed: the next line reports the 5 suppressed ones.
        t.last_ms.store(0, Ordering::Relaxed);
        let t2 = LogThrottle {
            origin: Instant::now() - Duration::from_secs(7200),
            last_ms: AtomicU64::new(0),
            suppressed: AtomicU64::new(t.suppressed.load(Ordering::Relaxed)),
        };
        assert_eq!(t2.allow(every), Some(5));
        assert_eq!(t2.allow(every), None);
    }
}
