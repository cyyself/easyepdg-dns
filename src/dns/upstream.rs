use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail, ensure};
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::config::UpstreamConfig;
use crate::dns::wire::{
    EcsOptionData, ParsedQuery, build_ecs_data, is_edns_intolerant_rcode, prepare_upstream_query,
    sanitize_upstream_reply_edns, validate_upstream_reply,
};

#[derive(Debug)]
pub enum UpstreamUdpOutcome {
    Payload(Vec<u8>),
    Truncated,
}

pub struct UpstreamForwarder {
    servers: Vec<SocketAddr>,
    per_try_timeout: Duration,
    overall_timeout: Duration,
    inflight: Arc<Semaphore>,
    /// Upstream queries (after ECS rewriting) larger than this go over TCP even when the client
    /// asked over UDP.
    tcp_query_threshold: usize,
    enable_ecs: bool,
    ecs_v4_prefix_len: u8,
    ecs_v6_prefix_len: u8,
}

impl UpstreamForwarder {
    pub fn new(cfg: &UpstreamConfig) -> Self {
        Self {
            servers: cfg.servers.clone(),
            per_try_timeout: Duration::from_millis(cfg.timeout_ms),
            overall_timeout: Duration::from_millis(cfg.overall_timeout_ms),
            inflight: Arc::new(Semaphore::new(cfg.max_inflight)),
            tcp_query_threshold: cfg.tcp_query_threshold_bytes,
            enable_ecs: cfg.enable_ecs,
            ecs_v4_prefix_len: cfg.ecs_ipv4_prefix_len,
            ecs_v6_prefix_len: cfg.ecs_ipv6_prefix_len,
        }
    }

    pub fn is_enabled(&self) -> bool {
        !self.servers.is_empty()
    }

    /// Forwards a query that arrived over UDP. The answer is relayed only if it fits in
    /// `max_udp_len`; otherwise `Truncated` tells the caller to send `TC=1` so the client retries
    /// over TCP (handled by `forward_tcp`).
    pub async fn forward_udp(
        &self,
        raw_query: &[u8],
        parsed_query: &ParsedQuery,
        client_ip: IpAddr,
        max_udp_len: usize,
    ) -> Result<UpstreamUdpOutcome> {
        ensure!(raw_query.len() >= 12, "DNS query shorter than 12 bytes");
        let _permit = self
            .inflight
            .try_acquire()
            .map_err(|_| anyhow::anyhow!("upstream concurrency limit reached"))?;

        let peer_ecs = if self.enable_ecs {
            build_ecs_data(client_ip, self.ecs_v4_prefix_len, self.ecs_v6_prefix_len)
        } else {
            None
        };

        let udp_cap = u16::try_from(max_udp_len).unwrap_or(u16::MAX);

        timeout(self.overall_timeout, async {
            let orig_id = [raw_query[0], raw_query[1]];
            let mut last_err = None;

            for &upstream in &self.servers {
                let txid: u16 = rand::rng().random();
                let rw = prepare_upstream_query(
                    raw_query,
                    parsed_query,
                    txid,
                    Some(udp_cap),
                    peer_ecs.as_ref(),
                );

                match timeout(
                    self.per_try_timeout,
                    self.query_single(
                        upstream,
                        &rw.packet,
                        txid,
                        parsed_query,
                        rw.sent_ecs.as_ref(),
                    ),
                )
                .await
                {
                    Ok(Ok(mut resp)) => {
                        // RFC 7871 §7.1.3: if we injected synthetic OPT/ECS and upstream rejected it
                        // with FORMERR/NOTIMP, retry once without injected ECS!
                        if (rw.added_synthetic_opt || rw.strip_echoed_ecs)
                            && is_edns_intolerant_rcode(&resp)
                        {
                            let txid2: u16 = rand::rng().random();
                            let rw_plain = prepare_upstream_query(
                                raw_query,
                                parsed_query,
                                txid2,
                                Some(udp_cap),
                                None,
                            );
                            if let Ok(Ok(plain_resp)) = timeout(
                                self.per_try_timeout,
                                self.query_single(
                                    upstream,
                                    &rw_plain.packet,
                                    txid2,
                                    parsed_query,
                                    None,
                                ),
                            )
                            .await
                            {
                                resp = plain_resp;
                            }
                        } else if !sanitize_upstream_reply_edns(
                            &mut resp,
                            rw.added_synthetic_opt,
                            rw.strip_echoed_ecs,
                        ) {
                            last_err = Some(anyhow::anyhow!(
                                "upstream returned non-final OPT to legacy client"
                            ));
                            continue;
                        }

                        if resp.len() > max_udp_len {
                            return Ok(UpstreamUdpOutcome::Truncated);
                        }
                        resp[0..2].copy_from_slice(&orig_id);
                        return Ok(UpstreamUdpOutcome::Payload(resp));
                    }
                    Ok(Err(e)) => last_err = Some(e),
                    Err(_) => last_err = Some(anyhow::anyhow!("upstream {upstream} timed out")),
                }
            }

            bail!(
                "all upstream DNS servers failed: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no upstream configured".to_string())
            )
        })
        .await
        .map_err(|_| anyhow::anyhow!("overall upstream DNS deadline exceeded"))?
    }

    pub async fn forward_tcp(
        &self,
        raw_query: &[u8],
        parsed_query: &ParsedQuery,
        client_ip: IpAddr,
    ) -> Result<Vec<u8>> {
        ensure!(
            raw_query.len() >= 12 && raw_query.len() <= u16::MAX as usize,
            "invalid TCP DNS query length"
        );
        let _permit = self
            .inflight
            .try_acquire()
            .map_err(|_| anyhow::anyhow!("upstream concurrency limit reached"))?;

        let peer_ecs = if self.enable_ecs {
            build_ecs_data(client_ip, self.ecs_v4_prefix_len, self.ecs_v6_prefix_len)
        } else {
            None
        };

        timeout(self.overall_timeout, async {
            let orig_id = [raw_query[0], raw_query[1]];
            let mut last_err = None;

            for &upstream in &self.servers {
                let txid: u16 = rand::rng().random();
                let mut rw =
                    prepare_upstream_query(raw_query, parsed_query, txid, None, peer_ecs.as_ref());
                if rw.packet.len() > u16::MAX as usize {
                    // Fall back to forwarding without injected ECS if growth exceeded 65,535 bytes.
                    rw = prepare_upstream_query(raw_query, parsed_query, txid, None, None);
                }

                match timeout(
                    self.per_try_timeout,
                    query_single_tcp(
                        upstream,
                        &rw.packet,
                        txid,
                        parsed_query,
                        rw.sent_ecs.as_ref(),
                    ),
                )
                .await
                {
                    Ok(Ok(mut resp)) => {
                        if !sanitize_upstream_reply_edns(
                            &mut resp,
                            rw.added_synthetic_opt,
                            rw.strip_echoed_ecs,
                        ) {
                            last_err = Some(anyhow::anyhow!(
                                "upstream TCP returned non-final OPT to legacy client"
                            ));
                            continue;
                        }
                        resp[0..2].copy_from_slice(&orig_id);
                        return Ok(resp);
                    }
                    Ok(Err(e)) => last_err = Some(e),
                    Err(_) => last_err = Some(anyhow::anyhow!("upstream TCP {upstream} timed out")),
                }
            }

            bail!(
                "all upstream TCP DNS servers failed: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no upstream configured".to_string())
            )
        })
        .await
        .map_err(|_| anyhow::anyhow!("overall upstream TCP DNS deadline exceeded"))?
    }
}

impl UpstreamForwarder {
    /// Sends one upstream query on behalf of a UDP client, switching to TCP when the outbound
    /// query is larger than `upstream.tcp_query_threshold_bytes`.
    async fn query_single(
        &self,
        upstream: SocketAddr,
        outbound: &[u8],
        expected_txid: u16,
        expected_query: &ParsedQuery,
        sent_ecs: Option<&EcsOptionData>,
    ) -> Result<Vec<u8>> {
        if outbound.len() > self.tcp_query_threshold {
            query_single_tcp(upstream, outbound, expected_txid, expected_query, sent_ecs).await
        } else {
            query_single_udp(upstream, outbound, expected_txid, expected_query, sent_ecs).await
        }
    }
}

async fn query_single_udp(
    upstream: SocketAddr,
    outbound: &[u8],
    expected_txid: u16,
    expected_query: &ParsedQuery,
    sent_ecs: Option<&EcsOptionData>,
) -> Result<Vec<u8>> {
    let bind_addr: SocketAddr = if upstream.is_ipv6() {
        "[::]:0".parse().expect("valid")
    } else {
        "0.0.0.0:0".parse().expect("valid")
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(upstream).await?;
    sock.send(outbound).await?;

    // Room for the largest possible datagram: a smaller buffer would silently clip an oversized
    // upstream answer, which could then be relayed to the client as a partial message.
    let mut buf: Vec<u8> = Vec::with_capacity(65_535);
    loop {
        buf.clear();
        sock.recv_buf(&mut buf).await?;
        if validate_upstream_reply(&buf, expected_txid, expected_query, sent_ecs) {
            return Ok(buf);
        }
    }
}

async fn query_single_tcp(
    upstream: SocketAddr,
    outbound: &[u8],
    expected_txid: u16,
    expected_query: &ParsedQuery,
    sent_ecs: Option<&EcsOptionData>,
) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(upstream).await?;
    let len_prefix = (outbound.len() as u16).to_be_bytes();
    stream.write_all(&len_prefix).await?;
    stream.write_all(outbound).await?;
    stream.flush().await?;

    let mut resp_len_buf = [0u8; 2];
    stream.read_exact(&mut resp_len_buf).await?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    ensure!(
        resp_len >= 12,
        "upstream TCP response shorter than 12 bytes"
    );

    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await?;
    ensure!(
        validate_upstream_reply(&resp, expected_txid, expected_query, sent_ecs),
        "upstream TCP response failed TXID/QR/Question/ECS validation"
    );
    Ok(resp)
}
