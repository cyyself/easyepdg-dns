use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use ipnet::Ipv6Net;
use tokio::net::TcpListener;
use tokio::sync::watch;

use easyepdg_dns::config::{AppConfig, ExceedAction, RateLimitRule};
use easyepdg_dns::db::Database;
use easyepdg_dns::dns::server::{
    DnsEngine, EpdgAaaaCache, bind_configured_listeners, serve_tcp_loop, serve_udp_loop,
    shared_dns_budgets,
};
use easyepdg_dns::http::{ApiState, build_router};
use easyepdg_dns::ratelimit::DnsRateLimiter;

#[derive(Debug, Parser)]
#[command(
    name = "easyepdg-dns",
    version,
    about = "Routed /64 BCD-encoded 3GPP VoWiFi ePDG DNS server (modes 0/6/a, ECS CDN forwarding, MariaDB AAAA records, per-prefix DNS query rate limits)"
)]
struct Cli {
    /// Path to TOML configuration file
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,

    /// Optional override for `dns.routed_prefix` (can also be set via EASYEPDG_ROUTED_PREFIX)
    #[arg(long)]
    routed_prefix: Option<Ipv6Net>,

    /// Override `ratelimit.global_qps`: total DNS queries per second for all clients (0 = unlimited).
    /// Burst defaults to 2x QPS unless --global-burst is also given.
    #[arg(long, value_name = "QPS")]
    global_qps: Option<f64>,

    /// Override `ratelimit.global_burst` (token-bucket size of the global DNS query limit)
    #[arg(long, value_name = "BURST")]
    global_burst: Option<f64>,

    /// Add a per-prefix DNS query limit (repeatable); replaces a `[[ratelimit.rules]]` entry with the
    /// same CIDR. BURST defaults to 2x QPS; GROUP splits the CIDR into one bucket per /GROUP.
    /// Example: --limit 2001:db8::/32=50,100,48
    #[arg(long = "limit", value_name = "CIDR=QPS[,BURST[,GROUP]]")]
    limits: Vec<RateLimitRule>,

    /// Validate the configuration, print the effective DNS rate limits, and exit
    #[arg(long)]
    check: bool,

    /// Validate the configuration, print the effective routed /64 prefix (after --routed-prefix and
    /// EASYEPDG_ROUTED_PREFIX overrides), and exit. Used by easyepdg-setup-anyip.
    #[arg(long)]
    print_routed_prefix: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Logs go to stderr so stdout carries only command output (--check, --print-routed-prefix).
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    raise_nofile_soft_limit();

    let cli = Cli::parse();
    let mut cfg = AppConfig::from_file(&cli.config)?;

    // Allow overriding `dns.routed_prefix` via CLI `--routed-prefix` or `EASYEPDG_ROUTED_PREFIX` env var.
    if let Some(prefix_override) = cli.routed_prefix {
        cfg.dns.routed_prefix = prefix_override;
        cfg.normalize_and_validate()?;
    } else if let Ok(env_prefix) = std::env::var("EASYEPDG_ROUTED_PREFIX")
        && !env_prefix.trim().is_empty()
    {
        cfg.dns.routed_prefix = env_prefix
            .trim()
            .parse()
            .context("invalid EASYEPDG_ROUTED_PREFIX environment variable")?;
        cfg.normalize_and_validate()?;
    }

    // DNS query rate limits come only from config.toml plus these local command-line overrides.
    cfg.ratelimit
        .apply_overrides(cli.global_qps, cli.global_burst, &cli.limits);
    cfg.normalize_and_validate()
        .context("invalid DNS rate-limit settings")?;

    if cli.print_routed_prefix {
        println!("{}", cfg.dns.routed_prefix);
        return Ok(());
    }
    if cli.check {
        print_effective_limits(&cfg);
        return Ok(());
    }

    if !cfg.dns.freebind {
        tracing::warn!(
            "dns.freebind is false; replying from unassigned AnyIP /64 addresses requires IPV6_FREEBIND"
        );
    }

    tracing::info!(
        routed_prefix = %cfg.dns.routed_prefix,
        enable_epdg_aaaa = cfg.dns.enable_epdg_aaaa,
        enable_ecs = cfg.upstream.enable_ecs,
        upstreams = ?cfg.upstream.servers,
        "connecting to MariaDB and initializing schema"
    );

    let db = Database::connect(&cfg.database).await?;

    log_effective_limits(&cfg);
    let rate_limiter = DnsRateLimiter::new(&cfg.ratelimit);
    let aaaa_cache = Arc::new(EpdgAaaaCache::new(cfg.dns.aaaa_cache_ttl_ms));
    let dns_engine = DnsEngine::new(
        cfg.clone(),
        db.clone(),
        rate_limiter.clone(),
        aaaa_cache.clone(),
    );

    let (udp_socks, tcp_listeners) = bind_configured_listeners(&cfg)?;
    for s in &udp_socks {
        tracing::info!(addr = ?s.local_addr().ok(), "DNS UDP listener bound");
    }
    for l in &tcp_listeners {
        tracing::info!(addr = ?l.local_addr().ok(), "DNS TCP listener bound");
    }

    let api_state = ApiState::new(cfg.clone(), db.clone(), rate_limiter.clone(), aaaa_cache);
    let app = build_router(api_state.clone());
    let http_listener = TcpListener::bind(cfg.http.listen)
        .await
        .with_context(|| format!("failed binding HTTP API to {}", cfg.http.listen))?;
    tracing::info!(addr = %cfg.http.listen, "HTTP API listener bound");

    let (udp_sem, tcp_sem, subnet_tracker) = shared_dns_budgets(&cfg.dns);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut join_handles = Vec::new();

    for sock in udp_socks {
        let eng = dns_engine.clone();
        let sem = udp_sem.clone();
        let rx = shutdown_rx.clone();
        let err_tx = shutdown_tx.clone();
        join_handles.push(tokio::spawn(async move {
            if let Err(err) = serve_udp_loop(sock, eng, sem, rx).await {
                tracing::error!(error = %err, "UDP DNS loop exited unexpectedly; triggering shutdown");
                let _ = err_tx.send(true);
            }
        }));
    }

    for listener in tcp_listeners {
        let eng = dns_engine.clone();
        let sem = tcp_sem.clone();
        let tracker = subnet_tracker.clone();
        let rx = shutdown_rx.clone();
        let err_tx = shutdown_tx.clone();
        join_handles.push(tokio::spawn(async move {
            if let Err(err) = serve_tcp_loop(listener, eng, sem, tracker, rx).await {
                tracing::error!(error = %err, "TCP DNS loop exited unexpectedly; triggering shutdown");
                let _ = err_tx.send(true);
            }
        }));
    }

    // Periodic MariaDB expired ePDG AAAA reaper
    {
        let db_cleanup = db.clone();
        let every = Duration::from_secs(cfg.aaaa.cleanup_interval_secs);
        let mut rx = shutdown_rx.clone();
        join_handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    _ = ticker.tick() => {
                        match db_cleanup.purge_expired_aaaa(1000).await {
                            Ok(n) if n > 0 => tracing::info!(purged = n, "purged expired ePDG AAAA records"),
                            Ok(_) => {}
                            Err(err) => tracing::warn!(error = %err, "failed purging expired ePDG AAAA records"),
                        }
                    }
                }
            }
        }));
    }

    let mut http_shutdown = shutdown_rx.clone();
    let http_err_tx = shutdown_tx.clone();
    let http_task = tokio::spawn(async move {
        let srv = axum::serve(
            http_listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = http_shutdown.changed().await;
        });
        if let Err(err) = srv.await {
            tracing::error!(error = %err, "HTTP server exited with error");
            let _ = http_err_tx.send(true);
        }
    });

    let mut sig_watch = shutdown_rx.clone();
    tokio::select! {
        _ = shutdown_signal() => {
            tracing::info!("shutdown signal received; stopping services");
            let _ = shutdown_tx.send(true);
        }
        _ = sig_watch.changed() => {}
    }

    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = http_task.await;
        for h in join_handles {
            let _ = h.await;
        }
    })
    .await;

    Ok(())
}

fn log_effective_limits(cfg: &AppConfig) {
    let rl = &cfg.ratelimit;
    if rl.global_qps > 0.0 {
        tracing::info!(
            qps = rl.global_qps,
            burst = rl.global_burst,
            "global DNS query limit"
        );
    } else {
        tracing::info!("global DNS query limit disabled");
    }
    tracing::info!(
        ipv6 = ?rl.fallback_ipv6_qps.filter(|q| *q > 0.0).map(|q| (rl.fallback_ipv6_prefix_len, q, rl.fallback_ipv6_burst)),
        ipv4 = ?rl.fallback_ipv4_qps.filter(|q| *q > 0.0).map(|q| (rl.fallback_ipv4_prefix_len, q, rl.fallback_ipv4_burst)),
        "fallback per-subnet DNS query limits (prefix_len, qps, burst)"
    );
    for rule in rl.rules.iter().filter(|r| r.enabled) {
        tracing::info!(
            cidr = %rule.cidr,
            qps = rule.qps,
            burst = rule.effective_burst(),
            grouping_prefix_len = ?rule.grouping_prefix_len,
            description = %rule.description,
            "per-prefix DNS query limit"
        );
    }
}

fn print_effective_limits(cfg: &AppConfig) {
    let rl = &cfg.ratelimit;
    println!("configuration OK; effective DNS query rate limits:");
    if rl.global_qps > 0.0 {
        println!("  global: {} qps, burst {}", rl.global_qps, rl.global_burst);
    } else {
        println!("  global: unlimited");
    }
    match rl.fallback_ipv6_qps.filter(|q| *q > 0.0) {
        Some(q) => println!(
            "  fallback IPv6: per /{} -> {q} qps, burst {}",
            rl.fallback_ipv6_prefix_len, rl.fallback_ipv6_burst
        ),
        None => println!("  fallback IPv6: unlimited"),
    }
    match rl.fallback_ipv4_qps.filter(|q| *q > 0.0) {
        Some(q) => println!(
            "  fallback IPv4: per /{} -> {q} qps, burst {}",
            rl.fallback_ipv4_prefix_len, rl.fallback_ipv4_burst
        ),
        None => println!("  fallback IPv4: unlimited"),
    }
    for rule in &rl.rules {
        let grouping = rule
            .grouping_prefix_len
            .map(|g| format!("per /{g}"))
            .unwrap_or_else(|| "shared".to_string());
        println!(
            "  rule {}: {} qps, burst {} ({grouping}){}{}",
            rule.cidr,
            rule.qps,
            rule.effective_burst(),
            if rule.enabled { "" } else { " [disabled]" },
            if rule.description.is_empty() {
                String::new()
            } else {
                format!(" - {}", rule.description)
            }
        );
    }
    println!("  UDP and TCP are counted in separate buckets with the limits above");
    let budget = |v: f64| {
        if v > 0.0 {
            format!("{v} bytes/s")
        } else {
            "unlimited".to_string()
        }
    };
    println!(
        "  UDP amplification budget (reply bytes beyond the query): {} per client /48 or /24, {} in total",
        budget(rl.udp_amplification_bytes_per_sec),
        budget(rl.udp_global_amplification_bytes_per_sec)
    );
    match rl.udp_exceed_action {
        ExceedAction::Truncate => println!(
            "  over-limit UDP: 1 in {} gets TC=1 (retry over TCP), the rest are dropped",
            rl.udp_slip
        ),
        ExceedAction::Drop => println!("  over-limit UDP: dropped"),
        ExceedAction::Refused => println!("  over-limit UDP: REFUSED"),
    }
    println!(
        "  TCP: max {} connections, {} per client /48 or /24, idle timeout {} ms",
        cfg.dns.tcp_max_connections,
        cfg.dns.tcp_max_connections_per_subnet,
        cfg.dns.tcp_idle_timeout_ms
    );
    println!(
        "  UDP: queries > {} bytes and answers > {} bytes get TC=1 (retry over TCP); upstream queries > {} bytes use TCP",
        cfg.dns.max_udp_query_bytes,
        cfg.dns.max_udp_response_bytes,
        cfg.upstream.tcp_query_threshold_bytes
    );
}

fn raise_nofile_soft_limit() {
    #[cfg(unix)]
    unsafe {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rlim) == 0 {
            let target = rlim.rlim_max.min(65_536);
            if rlim.rlim_cur < target {
                rlim.rlim_cur = target;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &raw const rlim);
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
