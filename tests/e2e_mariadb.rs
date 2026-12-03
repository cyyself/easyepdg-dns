use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;
use tower::ServiceExt;

use easyepdg_dns::config::{AppConfig, ExceedAction};
use easyepdg_dns::db::Database;
use easyepdg_dns::dns::pktinfo::PktInfoUdpSocket;
use easyepdg_dns::dns::server::{
    DnsEngine, EpdgAaaaCache, Transport, handle_tcp_conn, serve_tcp_loop, serve_udp_loop,
    shared_dns_budgets,
};
use easyepdg_dns::dns::wire::{
    CLASS_IN, ParseOutcome, RCODE_NOERROR, RCODE_REFUSED, RData, ResourceRecord, ResponseSpec,
    TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_AXFR, build_query_packet, build_response,
    extract_ecs_from_message, parse_dns_packet,
};
use easyepdg_dns::http::{ApiState, build_router};
use easyepdg_dns::ratelimit::DnsRateLimiter;

type ObservedEcs = Arc<Mutex<Option<(u16, u8, u8, Vec<u8>)>>>;

struct EphemeralMariaDb {
    base_dir: PathBuf,
    child: Child,
    port: u16,
}

impl EphemeralMariaDb {
    fn start() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base_dir = std::env::temp_dir().join(format!("easyepdg-mariadb-test-{nanos}"));
        let data_dir = base_dir.join("data");
        let tmp_dir = base_dir.join("tmp");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&tmp_dir).unwrap();
        fs::set_permissions(&base_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        let status = Command::new("/usr/bin/mariadb-install-db")
            .arg("--no-defaults")
            .arg("--auth-root-authentication-method=normal")
            .arg("--skip-test-db")
            .arg(format!("--datadir={}", data_dir.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .status()
            .expect("failed to execute mariadb-install-db");
        assert!(status.success(), "mariadb-install-db failed");

        let sock_path = base_dir.join("mysqld.sock");
        let pid_path = base_dir.join("mysqld.pid");

        let child = Command::new("/usr/sbin/mariadbd")
            .arg("--no-defaults")
            .arg(format!("--datadir={}", data_dir.display()))
            .arg(format!("--tmpdir={}", tmp_dir.display()))
            .arg(format!("--socket={}", sock_path.display()))
            .arg(format!("--pid-file={}", pid_path.display()))
            .arg("--bind-address=127.0.0.1")
            .arg(format!("--port={port}"))
            .arg("--innodb-buffer-pool-size=16M")
            .arg("--skip-name-resolve")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn mariadbd");

        let guard = Self {
            base_dir,
            child,
            port,
        };

        let root_url = format!("mysql://root@127.0.0.1:{}/", guard.port);
        let mut ready = false;
        for _ in 0..80 {
            if let Ok(pool) = mysql::Pool::new(root_url.as_str())
                && let Ok(mut conn) = pool.get_conn()
            {
                use mysql::prelude::Queryable;
                conn.query_drop("CREATE DATABASE IF NOT EXISTS easyepdg_test")
                    .unwrap();
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(ready, "ephemeral mariadbd did not become ready in time");
        guard
    }

    fn db_url(&self) -> String {
        format!("mysql://root@127.0.0.1:{}/easyepdg_test", self.port)
    }
}

impl Drop for EphemeralMariaDb {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.base_dir);
    }
}

async fn spawn_mock_upstream_dns() -> (SocketAddr, ObservedEcs) {
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let last_ecs: ObservedEcs = Arc::new(Mutex::new(None));
    let ecs_udp = last_ecs.clone();

    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            *ecs_udp.lock() = extract_ecs_from_message(&buf[..n]);
            if let ParseOutcome::Query(q) = parse_dns_packet(&buf[..n]) {
                let answers = if q.qname_display() == "huge.example.com" {
                    // ~4.8 KiB: larger than any 4 KiB receive buffer, ignoring the EDNS size.
                    (0..300u16)
                        .map(|i| ResourceRecord {
                            owner: None,
                            rtype: TYPE_A,
                            rclass: CLASS_IN,
                            ttl: 300,
                            rdata: RData::A(Ipv4Addr::new(198, 51, (i >> 8) as u8, i as u8)),
                        })
                        .collect()
                } else if q.qname_display() == "big.example.com" {
                    (0..40u8)
                        .map(|i| ResourceRecord {
                            owner: None,
                            rtype: TYPE_A,
                            rclass: CLASS_IN,
                            ttl: 300,
                            rdata: RData::A(Ipv4Addr::new(198, 51, 100, i)),
                        })
                        .collect()
                } else if q.qtype == TYPE_A {
                    // Return different CDN IP based on ECS IPv6 /56 vs IPv4 /24!
                    let cdn_ip = match *ecs_udp.lock() {
                        Some((2, 56, _, ref b)) if b.starts_with(&[0x24, 0x08, 0x40, 0x0a]) => {
                            Ipv4Addr::new(112, 65, 1, 88) // Unicom CDN node
                        }
                        Some((1, 24, _, ref b)) if b.as_slice() == [8, 8, 8] => {
                            Ipv4Addr::new(8, 8, 4, 4)
                        }
                        _ => Ipv4Addr::new(203, 0, 113, 77),
                    };
                    vec![ResourceRecord {
                        owner: None,
                        rtype: TYPE_A,
                        rclass: CLASS_IN,
                        ttl: 300,
                        rdata: RData::A(cdn_ip),
                    }]
                } else {
                    vec![]
                };
                let resp = build_response(
                    &q,
                    &ResponseSpec {
                        rcode: RCODE_NOERROR,
                        authoritative: false,
                        recursion_available: true,
                        answers,
                        authorities: vec![],
                        additionals: vec![],
                    },
                    None,
                );
                let _ = udp.send_to(&resp, peer).await;
            }
        }
    });

    let ecs_tcp = last_ecs.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp.accept().await {
            let ecs_store = ecs_tcp.clone();
            tokio::spawn(async move {
                let mut lb = [0u8; 2];
                if s.read_exact(&mut lb).await.is_ok() {
                    let len = u16::from_be_bytes(lb) as usize;
                    let mut pkt = vec![0u8; len];
                    if s.read_exact(&mut pkt).await.is_ok() {
                        *ecs_store.lock() = extract_ecs_from_message(&pkt);
                        if let ParseOutcome::Query(q) = parse_dns_packet(&pkt) {
                            let resp = build_response(
                                &q,
                                &ResponseSpec {
                                    rcode: RCODE_NOERROR,
                                    authoritative: false,
                                    recursion_available: true,
                                    answers: vec![ResourceRecord {
                                        owner: None,
                                        rtype: TYPE_A,
                                        rclass: CLASS_IN,
                                        ttl: 300,
                                        rdata: RData::A(Ipv4Addr::new(203, 0, 113, 88)),
                                    }],
                                    authorities: vec![],
                                    additionals: vec![],
                                },
                                None,
                            );
                            let _ = s.write_all(&(resp.len() as u16).to_be_bytes()).await;
                            let _ = s.write_all(&resp).await;
                        }
                    }
                }
            });
        }
    });

    (addr, last_ecs)
}

/// Grows a query built with `build_query_packet(.., with_edns = true)` (which ends in an empty OPT
/// RR) to exactly `total_len` bytes using an RFC 7830 EDNS PADDING option.
fn pad_query(mut pkt: Vec<u8>, total_len: usize) -> Vec<u8> {
    let pad = total_len - pkt.len() - 4;
    let rdlen_pos = pkt.len() - 2;
    pkt[rdlen_pos..].copy_from_slice(&((4 + pad) as u16).to_be_bytes());
    pkt.extend_from_slice(&12u16.to_be_bytes());
    pkt.extend_from_slice(&(pad as u16).to_be_bytes());
    pkt.extend(std::iter::repeat_n(0u8, pad));
    assert_eq!(pkt.len(), total_len);
    pkt
}

#[test]
fn example_config_parses_strictly() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
    AppConfig::from_file(&example).expect("config.example.toml must parse cleanly");
}

#[tokio::test]
async fn full_modes_0_6_a_ecs_and_mariadb_e2e() {
    let mariadb = EphemeralMariaDb::start();
    let (upstream_addr, observed_ecs) = spawn_mock_upstream_dns().await;

    let toml_cfg = format!(
        r#"
[dns]
routed_prefix = "2406:840:f990:e9d6::/64"
enable_epdg_aaaa = true
epdg_ttl = 60
aaaa_cache_ttl_ms = 5000

[upstream]
servers = ["{upstream_addr}"]
timeout_ms = 2000
overall_timeout_ms = 3000
forward_only_on_encoded_dst = true
enable_ecs = true
ecs_ipv4_prefix_len = 24
ecs_ipv6_prefix_len = 56

[aaaa]
allow_ula_target = true
min_valid_secs = 1
max_valid_secs = 604800
default_valid_secs = 3600
min_ttl = 10
max_ttl = 86400
default_ttl = 60
max_active_records_per_subnet = 3

[database]
url = "{}"
auto_migrate = true

[ratelimit]
global_qps = 1000.0
global_burst = 1000.0
fallback_ipv6_prefix_len = 48
fallback_ipv6_qps = 200.0
fallback_ipv6_burst = 200.0
udp_exceed_action = "drop"

# Per-prefix DNS query limit from the config file: one bucket for the whole /48. Slow refill so
# a scheduling pause cannot refill a token mid-test (refill timing is unit-tested via check_at).
[[ratelimit.rules]]
cidr = "2406:840:9999::/48"
qps = 0.5
burst = 2.0

# Budget of 4 queries for the real-socket test client (::1), shared by UDP and TCP.
[[ratelimit.rules]]
cidr = "::1/128"
qps = 0.01
burst = 4.0

[http]
api_write_rps = 100.0
api_write_burst = 100.0
global_write_rps = 500.0
global_write_burst = 500.0
"#,
        mariadb.db_url()
    );

    let cfg = AppConfig::from_toml_str(&toml_cfg).unwrap();
    let db = Database::connect(&cfg.database).await.unwrap();
    let limiter = DnsRateLimiter::new(&cfg.ratelimit);
    let cache = Arc::new(EpdgAaaaCache::new(cfg.dns.aaaa_cache_ttl_ms));
    let engine = DnsEngine::new(cfg.clone(), db.clone(), limiter.clone(), cache.clone());
    let api_state = ApiState::new(cfg.clone(), db.clone(), limiter.clone(), cache.clone());
    let router = build_router(api_state);

    let unicom_client: IpAddr = "2408:400a:e2:b4ff::99".parse().unwrap();
    let dst_v4_only: IpAddr = "2406:840:f990:e9d6:0001:01:203.0.113.1".parse().unwrap();
    let dst_v6_only: IpAddr = "2406:840:f990:e9d6:6001:01:203.0.113.1".parse().unwrap();
    let dst_mixed: IpAddr = "2406:840:f990:e9d6:a001:01:203.0.113.1".parse().unwrap();
    let base_ip: IpAddr = "2406:840:f990:e9d6::1".parse().unwrap();

    let q_a = build_query_packet(
        0x1001,
        "epdg.epc.mnc01.mcc001.pub.3gppnetwork.org",
        TYPE_A,
        true,
    );
    let q_aaaa = build_query_packet(
        0x1002,
        "epdg.epc.mnc01.mcc001.pub.3gppnetwork.org",
        TYPE_AAAA,
        true,
    );
    let q_any = build_query_packet(
        0x1003,
        "epdg.epc.mnc01.mcc001.pub.3gppnetwork.org",
        TYPE_ANY,
        true,
    );

    // -----------------------------------------------------------------------
    // 1. Before registering in MariaDB:
    //    - :0001:... returns A=203.0.113.1, AAAA=NODATA
    //    - :6001:... returns A=NODATA, AAAA=NODATA (not yet registered!)
    //    - :a001:... returns A=203.0.113.1, AAAA=NODATA
    // -----------------------------------------------------------------------
    let r = engine
        .handle_packet(&q_a, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
    assert_eq!(&r[r.len() - 15..r.len() - 11], &[203, 0, 113, 1]);

    let r_v6_unreg = engine
        .handle_packet(&q_aaaa, unicom_client, dst_v6_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(r_v6_unreg[3] & 0x0f, RCODE_NOERROR);
    assert_eq!(u16::from_be_bytes([r_v6_unreg[6], r_v6_unreg[7]]), 0); // NODATA

    // -----------------------------------------------------------------------
    // 2. Register ePDG IPv6 address (2409:8a00:1234::epdg -> 2409:8a00:1234::1) via HTTP API
    // -----------------------------------------------------------------------
    {
        // The home page is a usage guide for this deployment, with its assets and a strict CSP. The
        // page is revalidated on every visit; assets are linked by content version and cached long
        // only under the current version's URL.
        let get = |uri: String| {
            let router = router.clone();
            async move {
                let res = router
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::OK, "{uri}");
                assert!(
                    res.headers()["content-security-policy"]
                        .to_str()
                        .unwrap()
                        .contains("script-src 'self'")
                );
                let header = |name: &str| res.headers()[name].to_str().unwrap().to_string();
                let (kind, cache) = (header("content-type"), header("cache-control"));
                let body = res.into_body().collect().await.unwrap().to_bytes();
                (kind, cache, String::from_utf8(body.to_vec()).unwrap())
            }
        };
        let (kind, cache, html) = get("/".to_string()).await;
        assert!(kind.starts_with("text/html"));
        assert_eq!(cache, "no-cache");
        assert!(html.contains("2406:840:f990:e9d6:6001:1:203.0.113.7"));
        for (attr, file, kind) in [
            ("src=\"", "/static/app.js?v=", "text/javascript"),
            ("href=\"", "/static/style.css?v=", "text/css"),
        ] {
            let start = html.find(&format!("{attr}{file}")).expect(file) + attr.len();
            let url = &html[start..start + html[start..].find('"').unwrap()];
            let (got_kind, cache, _) = get(url.to_string()).await;
            assert!(got_kind.starts_with(kind), "{url}");
            assert!(cache.contains("immutable"), "{url}: {cache}");
            let unversioned = url.split('?').next().unwrap().to_string();
            assert_eq!(get(unversioned).await.1, "no-cache");
            let (_, cache, _) = get(format!("{file}000000000000")).await;
            assert_eq!(cache, "no-cache", "an old version must not be cached long");
        }
    }

    // Records belong to the IPv4 address the client connects from (X-Real-IP from the loopback
    // proxy here). Anything else is refused before touching MariaDB.
    let registered_epdg_v6: Ipv6Addr = "2409:8a00:1234::99".parse().unwrap();
    let listener_6 = "/api/v1/records/2406:840:f990:e9d6:6001:1:203.0.113.1";
    let reg_body = json!({
        "epdg_ipv6": registered_epdg_v6.to_string(),
        "valid_duration_secs": 604_800,
        "ttl": 90
    });
    for (real_ip, why, expected) in [
        (
            Some("203.0.113.9"),
            "listener of another IPv4",
            StatusCode::FORBIDDEN,
        ),
        (Some("2001:db8::1"), "IPv6 client", StatusCode::BAD_REQUEST),
        (None, "loopback without X-Real-IP", StatusCode::BAD_REQUEST),
        (
            Some("192.168.1.1"),
            "private IPv4 client",
            StatusCode::FORBIDDEN,
        ),
        (
            Some("100.64.0.1"),
            "CGNAT IPv4 client",
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (st, err) = api(
            &router,
            Method::PUT,
            listener_6,
            real_ip,
            Some(reg_body.clone()),
        )
        .await;
        assert_eq!(st, expected, "{why}: {err}");
    }
    let (st, err) = api(
        &router,
        Method::POST,
        "/api/v1/records",
        Some("203.0.113.1"),
        Some(json!({"mcc": "001", "mnc": "01", "ipv4": "203.0.113.1", "epdg_ipv6": "2409:8a00:1234::99"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "'ipv4' must be refused: {err}");

    // The owner registers it (IPv4-mapped X-Real-IP from a dual-stack proxy counts as IPv4).
    let (st, rec) = api(
        &router,
        Method::PUT,
        listener_6,
        Some("::ffff:203.0.113.1"),
        Some(reg_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rec}");
    assert_eq!(rec["ipv4"], "203.0.113.1");

    // Anyone can read it; `?mcc&mnc` without ipv4 looks up the caller's own record.
    let (st, rec) = api(&router, Method::GET, listener_6, None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rec["epdg_ipv6"], registered_epdg_v6.to_string());
    let (st, rec) = api(
        &router,
        Method::GET,
        "/api/v1/records?mcc=001&mnc=01",
        Some("203.0.113.1"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rec["epdg_ipv6"], registered_epdg_v6.to_string());
    let (st, _) = api(
        &router,
        Method::GET,
        "/api/v1/records?mcc=001&mnc=01",
        Some("2001:db8::1"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "no IPv4 to default to");

    // Mode 0 (`:0001:...`): STILL never returns AAAA even when registered in MariaDB!
    let r_mode0_aaaa = engine
        .handle_packet(&q_aaaa, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([r_mode0_aaaa[6], r_mode0_aaaa[7]]), 0);

    // Mode 6 (`:6001:...`): returns AAAA = 2409:8a00:1234::99 ONLY, and A = NODATA!
    let r_mode6_a = engine
        .handle_packet(&q_a, unicom_client, dst_v6_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([r_mode6_a[6], r_mode6_a[7]]), 0); // NO A on :6!

    let r_mode6_aaaa = engine
        .handle_packet(&q_aaaa, unicom_client, dst_v6_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([r_mode6_aaaa[6], r_mode6_aaaa[7]]), 1);
    let opt_pos = r_mode6_aaaa.len() - 11;
    assert_eq!(
        &r_mode6_aaaa[opt_pos - 16..opt_pos],
        &registered_epdg_v6.octets()
    );

    // Mode a (`:a001:...`): Mixed Dual-Stack — returns BOTH A=203.0.113.1 AND AAAA=2409:8a00:1234::99!
    let r_mode_a_v4 = engine
        .handle_packet(&q_a, unicom_client, dst_mixed, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([r_mode_a_v4[6], r_mode_a_v4[7]]), 1);
    let r_mode_a_v6 = engine
        .handle_packet(&q_aaaa, unicom_client, dst_mixed, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([r_mode_a_v6[6], r_mode_a_v6[7]]), 1);
    let r_mode_a_any = engine
        .handle_packet(&q_any, unicom_client, dst_mixed, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([r_mode_a_any[6], r_mode_a_any[7]]), 2); // BOTH A + AAAA!

    // -----------------------------------------------------------------------
    // 3. Config option `enable_epdg_aaaa = false`:
    //    - `:6...` returns REFUSED (clear diagnostic)
    //    - `:a...` returns NODATA for AAAA while still serving IPv4 A!
    // -----------------------------------------------------------------------
    let mut cfg_no_v6 = cfg.clone();
    cfg_no_v6.dns.enable_epdg_aaaa = false;
    let engine_no_v6 = DnsEngine::new(cfg_no_v6, db.clone(), limiter.clone(), cache.clone());
    let r_disabled_6 = engine_no_v6
        .handle_packet(&q_aaaa, unicom_client, dst_v6_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(r_disabled_6[3] & 0x0f, RCODE_REFUSED);
    let r_disabled_a = engine_no_v6
        .handle_packet(&q_aaaa, unicom_client, dst_mixed, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(r_disabled_a[3] & 0x0f, RCODE_NOERROR);
    assert_eq!(u16::from_be_bytes([r_disabled_a[6], r_disabled_a[7]]), 0);
    let r_disabled_a_v4 = engine_no_v6
        .handle_packet(&q_a, unicom_client, dst_mixed, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(
        u16::from_be_bytes([r_disabled_a_v4[6], r_disabled_a_v4[7]]),
        1
    );

    // Records take no update token: one sent by an old client is refused rather than silently
    // ignored, and the record is left as it was.
    let (st, err) = api(
        &router,
        Method::PUT,
        listener_6,
        Some("203.0.113.1"),
        Some(json!({"epdg_ipv6": "2409:8a00:1234::aa", "token": "old-client-token"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    let (_, rec) = api(&router, Method::GET, listener_6, None, None).await;
    assert_eq!(rec["epdg_ipv6"], registered_epdg_v6.to_string());
    assert!(rec.get("token_protected").is_none());

    // Per-network record cap (aaaa.max_active_records_per_subnet = 3): 203.0.113.0/24 already
    // has 203.0.113.1; two more fit, a fourth is refused.
    let post_from = |real_ip: &'static str| {
        let router = router.clone();
        async move {
            api(
                &router,
                Method::POST,
                "/api/v1/records",
                Some(real_ip),
                Some(json!({"mcc": "001", "mnc": "01", "epdg_ipv6": "2409:8a00:1234::bb"})),
            )
            .await
        }
    };
    for ip in ["203.0.113.2", "203.0.113.3"] {
        let (st, rec) = post_from(ip).await;
        assert_eq!(st, StatusCode::OK, "{ip}: {rec}");
        assert_eq!(rec["ipv4"], ip, "the record belongs to the caller's IPv4");
        assert_eq!(
            rec["listeners"]["ipv6_only"],
            format!("2406:840:f990:e9d6:6001:1:{ip}")
        );
    }
    assert_eq!(
        post_from("203.0.113.4").await.0,
        StatusCode::TOO_MANY_REQUESTS,
        "4th active record from one /24 must be refused"
    );
    // Updating an existing slot is not a new record, so it is still allowed...
    assert_eq!(post_from("203.0.113.2").await.0, StatusCode::OK);
    // ...and another client network has its own allowance.
    assert_eq!(post_from("198.51.100.4").await.0, StatusCode::OK);
    // Deletes only reach the caller's own record: no `ipv4` parameter, no foreign listener.
    let (st, _) = api(
        &router,
        Method::DELETE,
        "/api/v1/records?mcc=001&mnc=01&ipv4=203.0.113.1",
        Some("203.0.113.3"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = api(
        &router,
        Method::DELETE,
        listener_6,
        Some("203.0.113.3"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = api(&router, Method::GET, listener_6, None, None).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "a refused delete must not remove the record"
    );
    // Deleting a record frees one place again.
    let (st, _) = api(
        &router,
        Method::DELETE,
        "/api/v1/records?mcc=001&mnc=01",
        Some("203.0.113.3"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(post_from("203.0.113.5").await.0, StatusCode::OK);

    // A LAN/lab deployment can allow private client addresses.
    let mut cfg_lab = cfg.clone();
    cfg_lab.aaaa.allow_private_client_ipv4 = true;
    let router_lab = build_router(ApiState::new(
        cfg_lab,
        db.clone(),
        limiter.clone(),
        cache.clone(),
    ));
    let (st, rec) = api(
        &router_lab,
        Method::POST,
        "/api/v1/records",
        Some("192.168.1.1"),
        Some(json!({"mcc": "001", "mnc": "01", "epdg_ipv6": "2409:8a00:1234::cc"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rec}");
    assert_eq!(rec["ipv4"], "192.168.1.1");

    // -----------------------------------------------------------------------
    // 4. Upstream RFC 7871 EDNS Client Subnet (ECS) nearest-CDN forwarding
    // -----------------------------------------------------------------------
    // Public IPv6 client 2408:400a:e2:b4ff::99 -> truncated /56 [24, 08, 40, 0a, 00, e2, b4]
    let q_cdn_legacy = build_query_packet(0x4001, "cdn.example.com", TYPE_A, false);
    let resp_cdn = engine
        .handle_packet(&q_cdn_legacy, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    // Legacy client did not send EDNS0, so synthetic OPT was stripped cleanly on return!
    assert_eq!(u16::from_be_bytes([resp_cdn[10], resp_cdn[11]]), 0);
    // Mock upstream returned Unicom CDN node 112.65.1.88 because ECS matched 2408:400a:e2:b4::/56!
    assert_eq!(&resp_cdn[resp_cdn.len() - 4..], &[112, 65, 1, 88]);
    assert_eq!(
        *observed_ecs.lock(),
        Some((2, 56, 0, vec![0x24, 0x08, 0x40, 0x0a, 0x00, 0xe2, 0xb4]))
    );

    // Private client 192.168.1.50 must NOT leak private subnet in ECS
    let resp_priv = engine
        .handle_packet(
            &q_cdn_legacy,
            "192.168.1.50".parse().unwrap(),
            dst_v4_only,
            Transport::Udp,
        )
        .await
        .unwrap();
    assert_eq!(&resp_priv[resp_priv.len() - 4..], &[203, 0, 113, 77]);
    assert_eq!(*observed_ecs.lock(), None);

    // Base unencoded IP refuses open forwarding (`forward_only_on_encoded_dst = true`)
    let resp_refused = engine
        .handle_packet(&q_cdn_legacy, unicom_client, base_ip, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(resp_refused[3] & 0x0f, RCODE_REFUSED);

    // Oversize UDP reply sets TC=1
    let q_big = build_query_packet(0x4009, "big.example.com", TYPE_A, false);
    let resp_tc = engine
        .handle_packet(&q_big, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_ne!(resp_tc[2] & 0x02, 0);

    // Incomplete TCP frame dropped cleanly
    let tcp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_l.local_addr().unwrap();
    let eng_tcp = engine.clone();
    let srv_handle = tokio::spawn(async move {
        let (s, peer) = tcp_l.accept().await.unwrap();
        handle_tcp_conn(s, peer.ip(), eng_tcp).await.unwrap();
    });
    let mut cli_s = TcpStream::connect(tcp_addr).await.unwrap();
    cli_s.write_all(&40u16.to_be_bytes()).await.unwrap();
    cli_s.write_all(&[1, 2, 3, 4, 5]).await.unwrap();
    drop(cli_s);
    srv_handle.await.unwrap();

    // -----------------------------------------------------------------------
    // 5. Large queries go over TCP
    // -----------------------------------------------------------------------
    // 5a. A UDP query larger than dns.max_udp_query_bytes (512) only gets TC=1 (no answer),
    //     while the very same query over TCP is answered normally.
    let q_large = pad_query(
        build_query_packet(
            0x5001,
            "epdg.epc.mnc01.mcc001.pub.3gppnetwork.org",
            TYPE_A,
            true,
        ),
        600,
    );
    assert!(matches!(parse_dns_packet(&q_large), ParseOutcome::Query(_)));
    let r_large_udp = engine
        .handle_packet(&q_large, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_ne!(
        r_large_udp[2] & 0x02,
        0,
        "oversized UDP query must get TC=1"
    );
    assert_eq!(u16::from_be_bytes([r_large_udp[6], r_large_udp[7]]), 0);
    assert!(
        r_large_udp.len() < q_large.len(),
        "TC reply must not amplify"
    );
    // The size policy applies before qtype handling: an oversized UDP AXFR also gets TC=1.
    let q_large_axfr = pad_query(
        build_query_packet(0x5004, "pub.3gppnetwork.org", TYPE_AXFR, true),
        600,
    );
    let r_large_axfr = engine
        .handle_packet(&q_large_axfr, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_ne!(
        r_large_axfr[2] & 0x02,
        0,
        "oversized UDP AXFR must get TC=1"
    );
    assert_eq!(r_large_axfr[3] & 0x0f, RCODE_NOERROR);
    // Same for an unsupported EDNS version: oversized -> TC=1; normal size -> BADVERS (no TC).
    let mut q_v1 = build_query_packet(0x5006, "example.com", TYPE_A, true);
    let ver = q_v1.len() - 5; // OPT RR TTL = [ext-rcode, VERSION, flags(2)], then RDLEN(2)
    q_v1[ver] = 1;
    let r_v1_small = engine
        .handle_packet(&q_v1, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(r_v1_small[2] & 0x02, 0);
    assert_eq!(
        r_v1_small[r_v1_small.len() - 6],
        1,
        "BADVERS extended rcode"
    );
    let r_v1_large = engine
        .handle_packet(
            &pad_query(q_v1, 600),
            unicom_client,
            dst_v4_only,
            Transport::Udp,
        )
        .await
        .unwrap();
    assert_ne!(
        r_v1_large[2] & 0x02,
        0,
        "oversized EDNS v1 query must get TC=1"
    );
    let r_large_tcp = engine
        .handle_packet(&q_large, unicom_client, dst_v4_only, Transport::Tcp)
        .await
        .unwrap();
    assert_eq!(r_large_tcp[2] & 0x02, 0);
    assert_eq!(u16::from_be_bytes([r_large_tcp[6], r_large_tcp[7]]), 1);
    assert_eq!(
        &r_large_tcp[r_large_tcp.len() - 15..r_large_tcp.len() - 11],
        &[203, 0, 113, 1]
    );

    // 5b. UDP answers larger than dns.max_udp_response_bytes get TC=1 even when the client
    //     advertises a bigger EDNS buffer (~680-byte answer: fits 1232, not 512).
    let q_big_edns = build_query_packet(0x5002, "big.example.com", TYPE_A, true);
    let r_big_default = engine
        .handle_packet(&q_big_edns, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(r_big_default[2] & 0x02, 0);
    assert_eq!(u16::from_be_bytes([r_big_default[6], r_big_default[7]]), 40);
    let mut cfg_small_udp = cfg.clone();
    cfg_small_udp.dns.max_udp_response_bytes = 512;
    let engine_small_udp =
        DnsEngine::new(cfg_small_udp, db.clone(), limiter.clone(), cache.clone());
    let r_big_capped = engine_small_udp
        .handle_packet(&q_big_edns, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_ne!(
        r_big_capped[2] & 0x02,
        0,
        "answer above UDP cap must get TC=1"
    );
    assert_eq!(u16::from_be_bytes([r_big_capped[6], r_big_capped[7]]), 0);

    // 5b'. Anti-reflection byte budget: what UDP replies add on top of their queries is charged
    //      per client /48 (here 500 B/s, burst 2000 B). The ~680-byte answer to a ~45-byte query
    //      adds ~635 B, so three fit; the fourth becomes a query-sized TC=1 for that network only.
    let mut cfg_amp = cfg.clone();
    cfg_amp.ratelimit.udp_amplification_bytes_per_sec = 500.0;
    let limiter_amp = DnsRateLimiter::new(&cfg_amp.ratelimit);
    let engine_amp = DnsEngine::new(cfg_amp, db.clone(), limiter_amp.clone(), cache.clone());
    let spoofed_victim: IpAddr = "2001:db8:abcd::1".parse().unwrap();
    for _ in 0..3 {
        let r = engine_amp
            .handle_packet(&q_big_edns, spoofed_victim, dst_v4_only, Transport::Udp)
            .await
            .unwrap();
        assert_eq!(r[2] & 0x02, 0);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 40);
    }
    let r_budget = engine_amp
        .handle_packet(&q_big_edns, spoofed_victim, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_ne!(r_budget[2] & 0x02, 0, "over the byte budget must get TC=1");
    assert_eq!(u16::from_be_bytes([r_budget[6], r_budget[7]]), 0);
    assert!(
        r_budget.len() <= q_big_edns.len(),
        "TC reply ({} B) must not exceed the query ({} B)",
        r_budget.len(),
        q_big_edns.len()
    );
    assert_eq!(
        limiter_amp
            .metrics
            .amplification_truncated
            .load(Ordering::Relaxed),
        1
    );
    // Another client network has its own budget...
    let r_other = engine_amp
        .handle_packet(
            &q_big_edns,
            "2001:db8:beef::1".parse().unwrap(),
            dst_v4_only,
            Transport::Udp,
        )
        .await
        .unwrap();
    assert_eq!(u16::from_be_bytes([r_other[6], r_other[7]]), 40);
    // ...and TCP (unspoofable) is never charged.
    let r_tcp = engine_amp
        .handle_packet(&q_big_edns, spoofed_victim, dst_v4_only, Transport::Tcp)
        .await
        .unwrap();
    assert_eq!(r_tcp[2] & 0x02, 0);

    // 5c'. An upstream UDP answer larger than 4 KiB (upstream ignoring our EDNS size) becomes a
    //      small TC=1 even when both the client EDNS size and the server cap are 4096; it must
    //      never be clipped and relayed as a partial message.
    let mut cfg_4k = cfg.clone();
    cfg_4k.dns.max_udp_response_bytes = 4096;
    let engine_4k = DnsEngine::new(cfg_4k, db.clone(), limiter.clone(), cache.clone());
    let mut q_huge_answer = build_query_packet(0x5005, "huge.example.com", TYPE_A, true);
    let opt_class = q_huge_answer.len() - 8; // OPT RR CLASS = advertised UDP payload size
    q_huge_answer[opt_class..opt_class + 2].copy_from_slice(&4096u16.to_be_bytes());
    let r_huge = engine_4k
        .handle_packet(&q_huge_answer, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_ne!(r_huge[2] & 0x02, 0, "answer above 4096 bytes must get TC=1");
    assert_eq!(u16::from_be_bytes([r_huge[6], r_huge[7]]), 0);
    assert!(r_huge.len() < 100, "got {} bytes", r_huge.len());

    // 5c. Upstream queries above upstream.tcp_query_threshold_bytes are sent to the upstream
    //     over TCP (the mock answers 203.0.113.88 only on TCP).
    let q_long_name = build_query_packet(
        0x5003,
        "large-upstream-query-goes-over-tcp.example.com",
        TYPE_A,
        false,
    );
    let r_via_udp = engine
        .handle_packet(&q_long_name, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(&r_via_udp[r_via_udp.len() - 4..], &[112, 65, 1, 88]);
    let mut cfg_tcp_upstream = cfg.clone();
    cfg_tcp_upstream.upstream.tcp_query_threshold_bytes = 64;
    let engine_tcp_upstream =
        DnsEngine::new(cfg_tcp_upstream, db.clone(), limiter.clone(), cache.clone());
    let r_via_tcp = engine_tcp_upstream
        .handle_packet(&q_long_name, unicom_client, dst_v4_only, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(&r_via_tcp[r_via_tcp.len() - 4..], &[203, 0, 113, 88]);
    assert_eq!(u16::from_be_bytes([r_via_tcp[10], r_via_tcp[11]]), 0);

    // -----------------------------------------------------------------------
    // 6. DNS query rate limits come from config.toml ([[ratelimit.rules]] /48 rule with
    //    strict burst < qps); the HTTP API exposes no way to change them.
    // -----------------------------------------------------------------------
    for (method, uri) in [
        (Method::POST, "/api/v1/limits/rules"),
        (Method::PUT, "/api/v1/limits/global"),
        (Method::GET, "/api/v1/limits"),
        // Addresses are made in the browser; there is no encode endpoint.
        (
            Method::GET,
            "/api/v1/encode?mcc=001&mnc=01&ipv4=203.0.113.1",
        ),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(json!({"qps": 1.0}).to_string()))
            .unwrap();
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::NOT_FOUND,
            "{uri} must not exist"
        );
    }
    let sub_a: IpAddr = "2406:840:9999:1::10".parse().unwrap();
    let sub_b: IpAddr = "2406:840:9999:2::20".parse().unwrap();
    assert!(
        engine
            .handle_packet(&q_a, sub_a, dst_v4_only, Transport::Udp)
            .await
            .is_some()
    );
    assert!(
        engine
            .handle_packet(&q_a, sub_b, dst_v4_only, Transport::Udp)
            .await
            .is_some()
    );
    assert!(
        engine
            .handle_packet(&q_a, sub_a, dst_v4_only, Transport::Udp)
            .await
            .is_none()
    );

    // -----------------------------------------------------------------------
    // 7. Real UDP/TCP listeners (the production receive loops, not just the engine):
    //    - a 5000-byte UDP datagram (bigger than any fixed 4 KiB buffer) gets TC=1,
    //    - UDP and TCP have separate budgets (4 queries each for ::1): spoofed UDP can never
    //      use up a client's TCP budget,
    //    - over-limit UDP with udp_exceed_action = "truncate", udp_slip = 2: every 2nd
    //      over-limit query gets a small TC=1 (so real clients can move to TCP), the rest drop.
    // -----------------------------------------------------------------------
    let mut cfg_sock = cfg.clone();
    cfg_sock.upstream.forward_only_on_encoded_dst = false;
    cfg_sock.ratelimit.udp_exceed_action = ExceedAction::Truncate;
    cfg_sock.ratelimit.udp_slip = 2;
    let engine_sock = DnsEngine::new(cfg_sock.clone(), db.clone(), limiter.clone(), cache.clone());
    let (udp_sem, tcp_sem, subnet_tracker) = shared_dns_budgets(&cfg_sock.dns);
    let (stop_tx, stop_rx) = watch::channel(false);
    let udp_srv = Arc::new(PktInfoUdpSocket::bind("[::1]:0".parse().unwrap(), false).unwrap());
    let udp_addr = udp_srv.local_addr().unwrap();
    tokio::spawn(serve_udp_loop(
        udp_srv,
        engine_sock.clone(),
        udp_sem,
        stop_rx.clone(),
    ));
    let tcp_srv = TcpListener::bind("[::1]:0").await.unwrap();
    let tcp_addr = tcp_srv.local_addr().unwrap();
    tokio::spawn(serve_tcp_loop(
        tcp_srv,
        engine_sock,
        tcp_sem,
        subnet_tracker,
        stop_rx,
    ));
    let udp_cli = UdpSocket::bind("[::1]:0").await.unwrap();
    let dropped_before = limiter.metrics.dropped_prefix.load(Ordering::Relaxed);

    // UDP #1 (UDP budget 4 -> 3): 5000 bytes -> tiny TC=1 reply.
    let q_huge = pad_query(
        build_query_packet(0x7001, "cdn.example.com", TYPE_A, true),
        5000,
    );
    let r = udp_exchange(&udp_cli, udp_addr, &q_huge)
        .await
        .expect("5000-byte UDP query must get a reply, not be dropped");
    assert_eq!(u16::from_be_bytes([r[0], r[1]]), 0x7001);
    assert_ne!(r[2] & 0x02, 0, "5000-byte UDP query must get TC=1");
    assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
    assert!(
        r.len() < 100,
        "TC reply must stay small, got {} bytes",
        r.len()
    );

    // UDP #2..#4 (budget 3 -> 0): answered normally.
    for i in 0..3u16 {
        let q = build_query_packet(0x7010 + i, "cdn.example.com", TYPE_A, true);
        let r = udp_exchange(&udp_cli, udp_addr, &q)
            .await
            .expect("in-budget UDP query must be answered");
        assert_eq!(r[2] & 0x02, 0);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
    }

    // UDP #5, #6 are over budget: slip 2 -> the first gets TC=1 (no answer), the second drops.
    let q_over = build_query_packet(0x7020, "cdn.example.com", TYPE_A, true);
    let r_slip = udp_exchange(&udp_cli, udp_addr, &q_over)
        .await
        .expect("first over-limit UDP query must get a TC=1 slip reply");
    assert_ne!(r_slip[2] & 0x02, 0);
    assert_eq!(u16::from_be_bytes([r_slip[6], r_slip[7]]), 0);
    assert!(r_slip.len() <= q_over.len(), "slip reply must not amplify");
    assert!(
        udp_exchange(&udp_cli, udp_addr, &q_over).await.is_none(),
        "second over-limit UDP query must be dropped"
    );
    assert_eq!(
        limiter.metrics.dropped_prefix.load(Ordering::Relaxed),
        dropped_before + 2
    );

    // TCP has its own budget: even with UDP exhausted, 4 frames on one connection are answered
    // (the first being the same 5000-byte query, forwarded to the upstream over TCP).
    let mut tcp_cli = TcpStream::connect(tcp_addr).await.unwrap();
    for i in 0..4u16 {
        let q = if i == 0 {
            q_huge.clone()
        } else {
            build_query_packet(0x7100 + i, "cdn.example.com", TYPE_A, true)
        };
        let r = tcp_exchange(&mut tcp_cli, &q).await;
        assert_eq!(r[2] & 0x02, 0, "TCP answer must not be truncated");
        assert_eq!(r[3] & 0x0f, RCODE_NOERROR, "TCP query {i}");
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
        assert_eq!(&r[r.len() - 15..r.len() - 11], &[203, 0, 113, 88]);
    }
    // TCP #5 on the same connection is over the TCP budget -> REFUSED.
    let r_over = tcp_exchange(&mut tcp_cli, &q_over).await;
    assert_eq!(r_over[3] & 0x0f, RCODE_REFUSED);
    let _ = stop_tx.send(true);
}

/// Sends one UDP query and waits up to 700 ms for the reply with the same ID.
/// Calls the HTTP API as if through the loopback reverse proxy, which reports the client address
/// in X-Real-IP (`None`: no header, so the caller is the proxy itself at ::1).
async fn api(
    router: &axum::Router,
    method: Method,
    uri: &str,
    real_ip: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(ip) = real_ip {
        req = req.header("x-real-ip", ip);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn udp_exchange(sock: &UdpSocket, server: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    sock.send_to(query, server).await.unwrap();
    let mut buf = vec![0u8; 65_535];
    loop {
        let n = timeout(Duration::from_millis(700), sock.recv(&mut buf))
            .await
            .ok()?
            .unwrap();
        if n >= 2 && buf[..2] == query[..2] {
            return Some(buf[..n].to_vec());
        }
    }
}

/// Sends one length-prefixed DNS message on a TCP connection and reads the reply.
async fn tcp_exchange(stream: &mut TcpStream, query: &[u8]) -> Vec<u8> {
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(query).await.unwrap();
    let mut len_buf = [0u8; 2];
    timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
        .await
        .expect("TCP reply timed out")
        .unwrap();
    let mut resp = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    stream.read_exact(&mut resp).await.unwrap();
    resp
}
