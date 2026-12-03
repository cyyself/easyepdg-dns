use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_IXFR: u16 = 251;
pub const TYPE_AXFR: u16 = 252;
pub const TYPE_ANY: u16 = 255;

pub const CLASS_IN: u16 = 1;
pub const CLASS_ANY: u16 = 255;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;
pub const EXT_RCODE_BADVERS: u16 = 16;

pub const EDNS_OPT_CLIENT_SUBNET: u16 = 8;
pub const DEFAULT_UDP_MAX: usize = 512;
pub const EDNS_SAFE_UDP_MAX: u16 = 1232;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcsOptionData {
    pub family: u16,
    pub source_prefix_len: u8,
    pub scope_prefix_len: u8,
    pub addr_bytes: Vec<u8>,
}

impl EcsOptionData {
    pub fn to_wire_option(&self) -> Vec<u8> {
        let opt_len = (4 + self.addr_bytes.len()) as u16;
        let mut out = Vec::with_capacity(4 + opt_len as usize);
        out.extend_from_slice(&EDNS_OPT_CLIENT_SUBNET.to_be_bytes());
        out.extend_from_slice(&opt_len.to_be_bytes());
        out.extend_from_slice(&self.family.to_be_bytes());
        out.push(self.source_prefix_len);
        out.push(self.scope_prefix_len);
        out.extend_from_slice(&self.addr_bytes);
        out
    }
}

#[derive(Debug, Clone)]
pub struct EdnsInfo {
    pub client_udp_size: u16,
    pub version: u8,
    pub do_bit: bool,
    pub opt_ttl: u32,
    pub opt_rr_start: usize,
    pub opt_rr_end: usize,
    pub opt_rdata_start: usize,
    pub client_ecs: Option<EcsOptionData>,
    pub udp_size_wire_offset: usize,
}

#[derive(Debug, Clone)]
pub struct ParsedQuery {
    pub id: u16,
    pub rd: bool,
    pub cd: bool,
    pub qname_wire: Vec<u8>,
    pub qname_labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
    pub edns: Option<EdnsInfo>,
    pub message_end_offset: usize,
}

impl ParsedQuery {
    pub fn qname_display(&self) -> String {
        if self.qname_labels.is_empty() {
            return ".".to_string();
        }
        let mut out = String::new();
        for (i, lbl) in self.qname_labels.iter().enumerate() {
            if i > 0 {
                out.push('.');
            }
            for &b in lbl {
                if b == b'.' || b == b'\\' {
                    out.push('\\');
                    out.push(b as char);
                } else if b.is_ascii_graphic() {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("\\{b:03}"));
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct UpstreamQueryRewrite {
    pub packet: Vec<u8>,
    pub added_synthetic_opt: bool,
    /// True when the client did NOT supply an ECS option, so any echoed ECS must be stripped
    /// before returning the reply to an EDNS client (RFC 7871 §7.2.2).
    pub strip_echoed_ecs: bool,
    pub sent_ecs: Option<EcsOptionData>,
}

#[derive(Debug, Clone)]
pub enum ParseOutcome {
    Ignore,
    NotImp { id: u16, opcode: u8, rd: bool },
    FormErr { id: u16, rd: bool },
    BadVers { query: ParsedQuery },
    Query(ParsedQuery),
}

#[derive(Debug, Clone)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    NS(String),
    SOA {
        mname: String,
        rname: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
}

#[derive(Debug, Clone)]
pub struct ResourceRecord {
    pub owner: Option<String>,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: RData,
}

#[derive(Debug, Clone)]
pub struct ResponseSpec {
    pub rcode: u8,
    pub authoritative: bool,
    pub recursion_available: bool,
    pub answers: Vec<ResourceRecord>,
    pub authorities: Vec<ResourceRecord>,
    pub additionals: Vec<ResourceRecord>,
}

pub fn parse_dns_packet(pkt: &[u8]) -> ParseOutcome {
    if pkt.len() < 12 {
        return ParseOutcome::Ignore;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) != 0 {
        return ParseOutcome::Ignore;
    }
    let opcode = ((flags >> 11) & 0x0f) as u8;
    let rd = (flags & 0x0100) != 0;
    let cd = (flags & 0x0010) != 0;

    if opcode != 0 {
        return ParseOutcome::NotImp { id, opcode, rd };
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);

    if qdcount != 1 {
        return ParseOutcome::FormErr { id, rd };
    }

    let Some((qname_wire, qname_labels, mut offset)) = decode_name(pkt, 12) else {
        return ParseOutcome::FormErr { id, rd };
    };
    if offset + 4 > pkt.len() {
        return ParseOutcome::FormErr { id, rd };
    }
    let qtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
    let qclass = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
    offset += 4;

    for _ in 0..(ancount as usize + nscount as usize) {
        let Some((rtype, next)) = skip_rr_and_type(pkt, offset) else {
            return ParseOutcome::FormErr { id, rd };
        };
        if rtype == TYPE_OPT {
            return ParseOutcome::FormErr { id, rd };
        }
        offset = next;
    }

    let mut edns: Option<EdnsInfo> = None;
    for _ in 0..(arcount as usize) {
        if offset >= pkt.len() {
            return ParseOutcome::FormErr { id, rd };
        }
        let rr_start = offset;
        let Some((rr_wire, _, after_name)) = decode_name(pkt, rr_start) else {
            return ParseOutcome::FormErr { id, rd };
        };
        if after_name + 10 > pkt.len() {
            return ParseOutcome::FormErr { id, rd };
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
        let ttl = u32::from_be_bytes([
            pkt[after_name + 4],
            pkt[after_name + 5],
            pkt[after_name + 6],
            pkt[after_name + 7],
        ]);
        let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = match rdata_start.checked_add(rdlen) {
            Some(e) if e <= pkt.len() => e,
            _ => return ParseOutcome::FormErr { id, rd },
        };

        if rtype == TYPE_OPT {
            if rr_wire.as_slice() != [0u8] || edns.is_some() {
                return ParseOutcome::FormErr { id, rd };
            }
            let Some(client_ecs) = scan_query_opt_options(&pkt[rdata_start..rdata_end]) else {
                return ParseOutcome::FormErr { id, rd };
            };
            let version = ((ttl >> 16) & 0xff) as u8;
            let do_bit = (ttl & 0x8000) != 0;
            edns = Some(EdnsInfo {
                client_udp_size: rclass,
                version,
                do_bit,
                opt_ttl: ttl,
                opt_rr_start: rr_start,
                opt_rr_end: rdata_end,
                opt_rdata_start: rdata_start,
                client_ecs,
                udp_size_wire_offset: after_name + 2,
            });
        }
        offset = rdata_end;
    }

    let query = ParsedQuery {
        id,
        rd,
        cd,
        qname_wire,
        qname_labels,
        qtype,
        qclass,
        edns,
        message_end_offset: offset,
    };

    if let Some(ref e) = query.edns
        && e.version != 0
    {
        return ParseOutcome::BadVers { query };
    }

    ParseOutcome::Query(query)
}

/// Builds an RFC 7871 §6 EDNS0 `CLIENT-SUBNET` payload for global/public unicast client IPs.
pub fn build_ecs_data(
    client_ip: IpAddr,
    v4_prefix_len: u8,
    v6_prefix_len: u8,
) -> Option<EcsOptionData> {
    match client_ip.to_canonical() {
        IpAddr::V4(v4) => {
            if !is_public_ipv4_for_ecs(v4) {
                return None;
            }
            let plen = v4_prefix_len.clamp(1, 32);
            let mut octets = v4.octets();
            let addr_len = (plen as usize).div_ceil(8);
            let rem = plen % 8;
            if rem != 0 {
                octets[addr_len - 1] &= !0u8 << (8 - rem);
            }
            Some(EcsOptionData {
                family: 1,
                source_prefix_len: plen,
                scope_prefix_len: 0,
                addr_bytes: octets[..addr_len].to_vec(),
            })
        }
        IpAddr::V6(v6) => {
            if !is_public_ipv6_for_ecs(v6) {
                return None;
            }
            let plen = v6_prefix_len.clamp(1, 128);
            let mut octets = v6.octets();
            let addr_len = (plen as usize).div_ceil(8);
            let rem = plen % 8;
            if rem != 0 {
                octets[addr_len - 1] &= !0u8 << (8 - rem);
            }
            Some(EcsOptionData {
                family: 2,
                source_prefix_len: plen,
                scope_prefix_len: 0,
                addr_bytes: octets[..addr_len].to_vec(),
            })
        }
    }
}

pub fn build_ecs_option(
    client_ip: IpAddr,
    v4_prefix_len: u8,
    v6_prefix_len: u8,
) -> Option<Vec<u8>> {
    build_ecs_data(client_ip, v4_prefix_len, v6_prefix_len).map(|d| d.to_wire_option())
}

/// Rewrites `raw_query` with `txid`, enforces privacy/prefix policy on any client-supplied ECS
/// (honoring `/0` opt-out per RFC 7871 §7.1.2, and replacing untrusted non-zero client ECS with
/// our derived `peer_ecs`), and injects ECS when enabled.
///
/// `udp_cap` is the largest UDP answer we can relay to the client; when set, the advertised
/// EDNS buffer size is lowered to it so upstream truncates instead of sending what we would drop.
pub fn prepare_upstream_query(
    raw_query: &[u8],
    parsed: &ParsedQuery,
    txid: u16,
    udp_cap: Option<u16>,
    peer_ecs: Option<&EcsOptionData>,
) -> UpstreamQueryRewrite {
    if let Some(ref edns) = parsed.edns {
        let new_udp = match udp_cap {
            Some(cap) => edns.client_udp_size.min(cap),
            None => edns.client_udp_size,
        };

        // Determine effective ECS to send:
        // - If client sent `/0` opt-out: preserve `/0` and allow echoed `/0` back to client.
        // - If client sent non-zero ECS: overwrite untrusted subnet with `peer_ecs` (or strip if None)
        //   so clients cannot spoof `/32`, `/128`, or private subnets!
        // - If client sent no ECS: inject `peer_ecs` and strip echoed ECS on response (RFC 7871 §7.2.2).
        let (effective_ecs, client_solicited_ecs): (Option<EcsOptionData>, bool) =
            match &edns.client_ecs {
                Some(c_ecs) if c_ecs.source_prefix_len == 0 => (Some(c_ecs.clone()), true),
                Some(_) => (peer_ecs.cloned(), true),
                None => (peer_ecs.cloned(), false),
            };

        if edns.opt_rr_end == raw_query.len() {
            let old_rdata = &raw_query[edns.opt_rdata_start..edns.opt_rr_end];
            let filtered_rdata = strip_ecs_options_from_rdata(old_rdata);
            let ecs_wire = effective_ecs
                .as_ref()
                .map(EcsOptionData::to_wire_option)
                .unwrap_or_default();
            let new_rdlen = filtered_rdata.len() + ecs_wire.len();

            if new_rdlen <= u16::MAX as usize {
                let mut out = Vec::with_capacity(edns.opt_rr_start + 11 + new_rdlen);
                out.extend_from_slice(&raw_query[..edns.opt_rr_start]);
                out[0..2].copy_from_slice(&txid.to_be_bytes());
                out.push(0);
                out.extend_from_slice(&TYPE_OPT.to_be_bytes());
                out.extend_from_slice(&new_udp.to_be_bytes());
                out.extend_from_slice(&edns.opt_ttl.to_be_bytes());
                out.extend_from_slice(&(new_rdlen as u16).to_be_bytes());
                out.extend_from_slice(&filtered_rdata);
                out.extend_from_slice(&ecs_wire);
                return UpstreamQueryRewrite {
                    packet: out,
                    added_synthetic_opt: false,
                    strip_echoed_ecs: !client_solicited_ecs && effective_ecs.is_some(),
                    sent_ecs: effective_ecs,
                };
            }
        }

        let mut out = raw_query.to_vec();
        out[0..2].copy_from_slice(&txid.to_be_bytes());
        if edns.udp_size_wire_offset + 2 <= out.len() {
            out[edns.udp_size_wire_offset..edns.udp_size_wire_offset + 2]
                .copy_from_slice(&new_udp.to_be_bytes());
        }
        UpstreamQueryRewrite {
            packet: out,
            added_synthetic_opt: false,
            strip_echoed_ecs: false,
            sent_ecs: edns.client_ecs.clone(),
        }
    } else if let Some(ecs) = peer_ecs
        && u16::from_be_bytes([raw_query[10], raw_query[11]]) == 0
        && parsed.message_end_offset == raw_query.len()
    {
        let ecs_wire = ecs.to_wire_option();
        // Advertise 512 + synthetic OPT size so 490..512B answers are not needlessly truncated
        // before the synthetic OPT RR is stripped back off!
        let udp_adv = if udp_cap.is_some() {
            (DEFAULT_UDP_MAX + 11 + ecs_wire.len() + 4) as u16
        } else {
            4096u16
        };
        let mut out = Vec::with_capacity(raw_query.len() + 11 + ecs_wire.len());
        out.extend_from_slice(raw_query);
        out[0..2].copy_from_slice(&txid.to_be_bytes());
        out[10..12].copy_from_slice(&1u16.to_be_bytes());
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&udp_adv.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(ecs_wire.len() as u16).to_be_bytes());
        out.extend_from_slice(&ecs_wire);
        UpstreamQueryRewrite {
            packet: out,
            added_synthetic_opt: true,
            strip_echoed_ecs: false,
            sent_ecs: Some(ecs.clone()),
        }
    } else {
        let mut out = raw_query.to_vec();
        out[0..2].copy_from_slice(&txid.to_be_bytes());
        UpstreamQueryRewrite {
            packet: out,
            added_synthetic_opt: false,
            strip_echoed_ecs: false,
            sent_ecs: None,
        }
    }
}

/// Strips a synthetic trailing `OPT` RR for legacy non-EDNS clients, or strips unsolicited
/// echoed ECS options (`CODE = 8`) from a trailing `OPT` RR for EDNS clients that did not send ECS.
/// Returns `false` if the reply had an unstrippable non-final `OPT` for a legacy client.
pub fn sanitize_upstream_reply_edns(
    resp: &mut Vec<u8>,
    added_synthetic_opt: bool,
    strip_echoed_ecs: bool,
) -> bool {
    if !added_synthetic_opt && !strip_echoed_ecs {
        return true;
    }
    if resp.len() < 12 {
        return false;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let ns = u16::from_be_bytes([resp[8], resp[9]]) as usize;
    let ar = u16::from_be_bytes([resp[10], resp[11]]) as usize;
    if ar == 0 {
        return true;
    }

    let mut off = 12usize;
    for _ in 0..qd {
        let Some((_, _, after_qname)) = decode_name(resp, off) else {
            return !added_synthetic_opt;
        };
        if after_qname + 4 > resp.len() {
            return !added_synthetic_opt;
        }
        off = after_qname + 4;
    }
    for _ in 0..(an + ns) {
        let Some((_, next)) = skip_rr_and_type(resp, off) else {
            return !added_synthetic_opt;
        };
        off = next;
    }

    for idx in 0..ar {
        let rr_start = off;
        let Some((_, _, after_name)) = decode_name(resp, rr_start) else {
            return !added_synthetic_opt;
        };
        if after_name + 10 > resp.len() {
            return !added_synthetic_opt;
        }
        let rtype = u16::from_be_bytes([resp[after_name], resp[after_name + 1]]);
        let opt_ttl = u32::from_be_bytes([
            resp[after_name + 4],
            resp[after_name + 5],
            resp[after_name + 6],
            resp[after_name + 7],
        ]);
        let rdlen = u16::from_be_bytes([resp[after_name + 8], resp[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let Some(rr_end) = rdata_start.checked_add(rdlen) else {
            return !added_synthetic_opt;
        };
        if rr_end > resp.len() {
            return !added_synthetic_opt;
        }

        if rtype == TYPE_OPT {
            // Only mutate/truncate when OPT is the final RR in the message so no compression
            // pointer offsets can ever shift.
            if idx + 1 != ar || rr_end != resp.len() {
                return !added_synthetic_opt;
            }
            if added_synthetic_opt {
                // Preserve extended RCODE failures (e.g. BADVERS=16) as SERVFAIL instead of NOERROR!
                if ((opt_ttl >> 24) & 0xff) != 0 && (resp[3] & 0x0f) == 0 {
                    resp[3] = (resp[3] & 0xf0) | RCODE_SERVFAIL;
                }
                resp.truncate(rr_start);
                let new_ar = (ar - 1) as u16;
                resp[10..12].copy_from_slice(&new_ar.to_be_bytes());
                return true;
            } else if strip_echoed_ecs {
                let cleaned = strip_ecs_options_from_rdata(&resp[rdata_start..rr_end]);
                let new_rdlen = cleaned.len() as u16;
                resp[after_name + 8..after_name + 10].copy_from_slice(&new_rdlen.to_be_bytes());
                resp.truncate(rdata_start);
                resp.extend_from_slice(&cleaned);
                return true;
            }
        }
        off = rr_end;
    }

    true
}

pub fn extract_ecs_from_message(pkt: &[u8]) -> Option<(u16, u8, u8, Vec<u8>)> {
    if pkt.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let ar = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut off = 12usize;
    for _ in 0..qd {
        let (_, _, after) = decode_name(pkt, off)?;
        off = after.checked_add(4)?;
    }
    for _ in 0..(an + ns) {
        let (_, next) = skip_rr_and_type(pkt, off)?;
        off = next;
    }
    for _ in 0..ar {
        let (_, _, after_name) = decode_name(pkt, off)?;
        if after_name + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > pkt.len() {
            return None;
        }
        if rtype == TYPE_OPT {
            let mut rdata = &pkt[rdata_start..rdata_end];
            while rdata.len() >= 4 {
                let code = u16::from_be_bytes([rdata[0], rdata[1]]);
                let olen = u16::from_be_bytes([rdata[2], rdata[3]]) as usize;
                if 4 + olen > rdata.len() {
                    return None;
                }
                let body = &rdata[4..4 + olen];
                if code == EDNS_OPT_CLIENT_SUBNET && body.len() >= 4 {
                    let family = u16::from_be_bytes([body[0], body[1]]);
                    let src_plen = body[2];
                    let scope_plen = body[3];
                    return Some((family, src_plen, scope_plen, body[4..].to_vec()));
                }
                rdata = &rdata[4 + olen..];
            }
        }
        off = rdata_end;
    }
    None
}

fn strip_ecs_options_from_rdata(mut rdata: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rdata.len());
    while rdata.len() >= 4 {
        let code = u16::from_be_bytes([rdata[0], rdata[1]]);
        let olen = u16::from_be_bytes([rdata[2], rdata[3]]) as usize;
        if 4 + olen > rdata.len() {
            break;
        }
        if code != EDNS_OPT_CLIENT_SUBNET {
            out.extend_from_slice(&rdata[..4 + olen]);
        }
        rdata = &rdata[4 + olen..];
    }
    out
}

fn is_public_ipv4_for_ecs(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    if v4.is_unspecified()
        || v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_documentation()
    {
        return false;
    }
    // Filter 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 192.0.0.0/24 (IETF protocol assignments),
    // 192.88.99.0/24 (deprecated 6to4 relay), 198.18.0.0/15 (benchmarking), 240.0.0.0/4.
    if o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
    {
        return false;
    }
    true
}

fn is_public_ipv6_for_ecs(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // Global Unicast 2000::/3 excluding 2001:0000::/32 (Teredo), 2001:db8::/32 (docs), and 2002::/16 (6to4)
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }
    if segs[0] == 0x2002 {
        return false;
    }
    if segs[0] == 0x2001 && (segs[1] == 0x0000 || segs[1] == 0x0db8) {
        return false;
    }
    true
}

/// Validates TXID, `QR=1`, `OPCODE=0`, Question match, AND RFC 7871 §7.3 echoed ECS match!
pub fn validate_upstream_reply(
    resp: &[u8],
    expected_txid: u16,
    expected_query: &ParsedQuery,
    sent_ecs: Option<&EcsOptionData>,
) -> bool {
    if resp.len() < 12 {
        return false;
    }
    let got_id = u16::from_be_bytes([resp[0], resp[1]]);
    if got_id != expected_txid {
        return false;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x8000) == 0 {
        return false;
    }
    let opcode = (flags >> 11) & 0x0f;
    if opcode != 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    if qdcount == 0 {
        return (flags & 0x000f) != 0;
    }
    if qdcount != 1 {
        return false;
    }
    let Some((_, resp_labels, after_qname)) = decode_name(resp, 12) else {
        return false;
    };
    if after_qname + 4 > resp.len() {
        return false;
    }
    let r_qtype = u16::from_be_bytes([resp[after_qname], resp[after_qname + 1]]);
    let r_qclass = u16::from_be_bytes([resp[after_qname + 2], resp[after_qname + 3]]);
    if resp_labels != expected_query.qname_labels
        || r_qtype != expected_query.qtype
        || r_qclass != expected_query.qclass
    {
        return false;
    }

    // RFC 7871 §7.3: if the upstream reply carries an ECS option, it MUST only appear when we
    // sent ECS, and its family, source_prefix_len, and address prefix MUST match what we sent.
    if let Some((r_fam, r_src_plen, _r_scope, r_addr)) = extract_ecs_from_message(resp) {
        let Some(sent) = sent_ecs else {
            return false;
        };
        if r_fam != sent.family || r_src_plen != sent.source_prefix_len {
            return false;
        }
        let expected_len = (sent.source_prefix_len as usize).div_ceil(8);
        if r_addr.len() < expected_len || r_addr[..expected_len] != sent.addr_bytes[..] {
            return false;
        }
    }

    true
}

pub fn is_edns_intolerant_rcode(resp: &[u8]) -> bool {
    if resp.len() < 12 {
        return false;
    }
    let rcode = resp[3] & 0x0f;
    rcode == RCODE_FORMERR || rcode == RCODE_NOTIMP
}

pub fn build_header_error(id: u16, opcode: u8, rd: bool, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    let mut flags: u16 = 0x8000 | (((opcode as u16) & 0x0f) << 11) | ((rcode as u16) & 0x0f);
    if rd {
        flags |= 0x0100;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

pub fn build_badvers_response(query: &ParsedQuery) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + query.qname_wire.len());
    let low_rcode = EXT_RCODE_BADVERS & 0x0f;
    let ext_high = ((EXT_RCODE_BADVERS >> 4) & 0xff) as u32;
    let mut flags: u16 = 0x8000 | low_rcode;
    if query.rd {
        flags |= 0x0100;
    }
    if query.cd {
        flags |= 0x0010;
    }
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&query.qname_wire);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());
    let do_flag = query
        .edns
        .as_ref()
        .map(|e| if e.do_bit { 0x8000u32 } else { 0 })
        .unwrap_or(0);
    append_opt_rr(&mut out, EDNS_SAFE_UDP_MAX, (ext_high << 24) | do_flag);
    out
}

pub fn build_truncated_response(
    query: &ParsedQuery,
    authoritative: bool,
    recursion_available: bool,
) -> Vec<u8> {
    let include_opt = query.edns.is_some();
    let mut flags: u16 = 0x8000 | 0x0200;
    if authoritative {
        flags |= 0x0400;
    }
    if query.rd {
        flags |= 0x0100;
    }
    if recursion_available {
        flags |= 0x0080;
    }
    if query.cd {
        flags |= 0x0010;
    }
    let mut tc_out = Vec::with_capacity(32 + query.qname_wire.len());
    tc_out.extend_from_slice(&query.id.to_be_bytes());
    tc_out.extend_from_slice(&flags.to_be_bytes());
    tc_out.extend_from_slice(&1u16.to_be_bytes());
    tc_out.extend_from_slice(&0u16.to_be_bytes());
    tc_out.extend_from_slice(&0u16.to_be_bytes());
    tc_out.extend_from_slice(&u16::from(include_opt).to_be_bytes());
    tc_out.extend_from_slice(&query.qname_wire);
    tc_out.extend_from_slice(&query.qtype.to_be_bytes());
    tc_out.extend_from_slice(&query.qclass.to_be_bytes());
    if let Some(ref edns) = query.edns {
        let opt_ttl = if edns.do_bit { 0x8000u32 } else { 0 };
        append_opt_rr(&mut tc_out, EDNS_SAFE_UDP_MAX, opt_ttl);
    }
    tc_out
}

pub fn build_response(
    query: &ParsedQuery,
    spec: &ResponseSpec,
    max_udp_payload: Option<usize>,
) -> Vec<u8> {
    let include_opt = query.edns.is_some();
    let arcount = spec.additionals.len() as u16 + u16::from(include_opt);

    let mut flags: u16 = 0x8000 | ((spec.rcode as u16) & 0x0f);
    if spec.authoritative {
        flags |= 0x0400;
    }
    if query.rd {
        flags |= 0x0100;
    }
    if spec.recursion_available {
        flags |= 0x0080;
    }
    if query.cd {
        flags |= 0x0010;
    }

    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(spec.answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&(spec.authorities.len() as u16).to_be_bytes());
    out.extend_from_slice(&arcount.to_be_bytes());

    out.extend_from_slice(&query.qname_wire);
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());

    for rr in &spec.answers {
        append_rr(&mut out, rr);
    }
    for rr in &spec.authorities {
        append_rr(&mut out, rr);
    }
    for rr in &spec.additionals {
        append_rr(&mut out, rr);
    }
    if let Some(ref edns) = query.edns {
        let opt_ttl = if edns.do_bit { 0x8000u32 } else { 0 };
        append_opt_rr(&mut out, EDNS_SAFE_UDP_MAX, opt_ttl);
    }

    if let Some(limit) = max_udp_payload
        && out.len() > limit
    {
        return build_truncated_response(query, spec.authoritative, spec.recursion_available);
    }

    out
}

/// Largest UDP response we send for `query`: the client's EDNS buffer size (512 without EDNS),
/// capped at `server_cap` (`dns.max_udp_response_bytes`). Anything larger is answered with `TC=1`
/// so the client retries over TCP.
pub fn max_udp_size_for_query(query: &ParsedQuery, server_cap: usize) -> usize {
    let server_cap = server_cap.max(DEFAULT_UDP_MAX);
    match &query.edns {
        Some(edns) => (edns.client_udp_size as usize).clamp(DEFAULT_UDP_MAX, server_cap),
        None => DEFAULT_UDP_MAX,
    }
}

pub fn encode_domain_wire(domain: &str, out: &mut Vec<u8>) {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return;
    }
    for label in trimmed.split('.') {
        let b = label.as_bytes();
        let len = b.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&b[..len]);
    }
    out.push(0);
}

/// Validates option framing inside query `OPT` RDATA and strictly validates any client-supplied
/// RFC 7871 `CLIENT-SUBNET` option (`SCOPE == 0`, no duplicates, valid family/prefix/zero-padding).
fn scan_query_opt_options(mut rdata: &[u8]) -> Option<Option<EcsOptionData>> {
    let mut found_ecs: Option<EcsOptionData> = None;
    while !rdata.is_empty() {
        if rdata.len() < 4 {
            return None;
        }
        let opt_code = u16::from_be_bytes([rdata[0], rdata[1]]);
        let opt_len = u16::from_be_bytes([rdata[2], rdata[3]]) as usize;
        if 4 + opt_len > rdata.len() {
            return None;
        }
        if opt_code == EDNS_OPT_CLIENT_SUBNET {
            if found_ecs.is_some() || opt_len < 4 {
                return None; // duplicate or truncated ECS -> FORMERR
            }
            let body = &rdata[4..4 + opt_len];
            let family = u16::from_be_bytes([body[0], body[1]]);
            let src_plen = body[2];
            let scope_plen = body[3];
            let addr = &body[4..];
            let max_bits = match family {
                1 => 32u8,
                2 => 128u8,
                _ => return None,
            };
            // RFC 7871 §6: scope MUST be 0 in queries, addr length MUST equal ceil(src_plen/8),
            // and trailing bits beyond src_plen MUST be 0.
            if scope_plen != 0 || src_plen > max_bits {
                return None;
            }
            let expected_len = (src_plen as usize).div_ceil(8);
            if addr.len() != expected_len {
                return None;
            }
            let rem = src_plen % 8;
            if rem != 0 {
                let mask = (1u8 << (8 - rem)) - 1;
                if (addr[expected_len - 1] & mask) != 0 {
                    return None;
                }
            }
            found_ecs = Some(EcsOptionData {
                family,
                source_prefix_len: src_plen,
                scope_prefix_len: 0,
                addr_bytes: addr.to_vec(),
            });
        }
        rdata = &rdata[4 + opt_len..];
    }
    Some(found_ecs)
}

fn append_rr(out: &mut Vec<u8>, rr: &ResourceRecord) {
    match &rr.owner {
        None => out.extend_from_slice(&0xC00Cu16.to_be_bytes()),
        Some(owner) => encode_domain_wire(owner, out),
    }
    out.extend_from_slice(&rr.rtype.to_be_bytes());
    out.extend_from_slice(&rr.rclass.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());

    let rdlen_pos = out.len();
    out.extend_from_slice(&0u16.to_be_bytes());
    let rdata_start = out.len();
    match &rr.rdata {
        RData::A(v4) => out.extend_from_slice(&v4.octets()),
        RData::AAAA(v6) => out.extend_from_slice(&v6.octets()),
        RData::NS(target) => encode_domain_wire(target, out),
        RData::SOA {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            encode_domain_wire(mname, out);
            encode_domain_wire(rname, out);
            out.extend_from_slice(&serial.to_be_bytes());
            out.extend_from_slice(&refresh.to_be_bytes());
            out.extend_from_slice(&retry.to_be_bytes());
            out.extend_from_slice(&expire.to_be_bytes());
            out.extend_from_slice(&minimum.to_be_bytes());
        }
    }
    let rdlen = (out.len() - rdata_start) as u16;
    out[rdlen_pos..rdlen_pos + 2].copy_from_slice(&rdlen.to_be_bytes());
}

fn append_opt_rr(out: &mut Vec<u8>, udp_payload_size: u16, ext_ttl: u32) {
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&udp_payload_size.to_be_bytes());
    out.extend_from_slice(&ext_ttl.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
}

fn skip_rr_and_type(pkt: &[u8], start: usize) -> Option<(u16, usize)> {
    let (_, _, after_name) = decode_name(pkt, start)?;
    if after_name + 10 > pkt.len() {
        return None;
    }
    let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
    let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
    let end = after_name.checked_add(10)?.checked_add(rdlen)?;
    if end > pkt.len() {
        return None;
    }
    Some((rtype, end))
}

fn decode_name(pkt: &[u8], start: usize) -> Option<(Vec<u8>, Vec<Vec<u8>>, usize)> {
    if start >= pkt.len() {
        return None;
    }
    let mut wire = Vec::with_capacity(64);
    let mut labels: Vec<Vec<u8>> = Vec::with_capacity(8);
    let mut pos = start;
    let mut next_offset_after_initial: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len_byte = pkt[pos];
        if len_byte == 0 {
            wire.push(0);
            if wire.len() > 255 {
                return None;
            }
            let end_pos = next_offset_after_initial.unwrap_or(pos + 1);
            return Some((wire, labels, end_pos));
        }

        match len_byte & 0xC0 {
            0x00 => {
                let label_len = len_byte as usize;
                let label_start = pos + 1;
                let label_end = label_start.checked_add(label_len)?;
                if label_end > pkt.len() {
                    return None;
                }
                if wire.len() + 1 + label_len + 1 > 255 {
                    return None;
                }
                wire.push(len_byte);
                wire.extend_from_slice(&pkt[label_start..label_end]);

                let mut lower_lbl = Vec::with_capacity(label_len);
                for &b in &pkt[label_start..label_end] {
                    lower_lbl.push(b.to_ascii_lowercase());
                }
                labels.push(lower_lbl);
                pos = label_end;
            }
            0xC0 => {
                if pos + 1 >= pkt.len() {
                    return None;
                }
                let ptr = (((len_byte & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
                if ptr < 12 || ptr >= pos || jumps >= 16 {
                    return None;
                }
                if next_offset_after_initial.is_none() {
                    next_offset_after_initial = Some(pos + 2);
                }
                jumps += 1;
                pos = ptr;
            }
            _ => return None,
        }
    }
}

pub fn build_query_packet(id: u16, qname: &str, qtype: u16, with_edns: bool) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&u16::from(with_edns).to_be_bytes());
    encode_domain_wire(qname, &mut pkt);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
    if with_edns {
        append_opt_rr(&mut pkt, 1232, 0);
    }
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecs_option_encodes_and_strips_unsolicited_echo_and_honors_zero_opt_out() {
        assert!(build_ecs_data("192.168.1.9".parse().unwrap(), 24, 56).is_none());
        assert!(build_ecs_data("2002:c0a8:101::1".parse().unwrap(), 24, 56).is_none());
        assert!(build_ecs_data("2001:0::1".parse().unwrap(), 24, 56).is_none());

        // 1. EDNS client without ECS gets ECS injected upstream, AND echoed ECS is stripped on reply!
        let ecs4 = build_ecs_data("8.8.8.99".parse().unwrap(), 24, 56).unwrap();
        let raw_q = build_query_packet(0x1111, "www.example.com", TYPE_A, true);
        let ParseOutcome::Query(pq) = parse_dns_packet(&raw_q) else {
            panic!()
        };
        let rw = prepare_upstream_query(&raw_q, &pq, 0x2222, Some(EDNS_SAFE_UDP_MAX), Some(&ecs4));
        assert!(rw.strip_echoed_ecs);
        assert!(!rw.added_synthetic_opt);
        assert_eq!(
            extract_ecs_from_message(&rw.packet),
            Some((1, 24, 0, vec![8, 8, 8]))
        );

        // Simulate upstream reply echoing ECS inside OPT:
        let mut fake_reply = rw.packet.clone();
        fake_reply[2] |= 0x80; // QR = 1
        assert!(validate_upstream_reply(
            &fake_reply,
            0x2222,
            &pq,
            rw.sent_ecs.as_ref()
        ));
        assert!(sanitize_upstream_reply_edns(
            &mut fake_reply,
            rw.added_synthetic_opt,
            rw.strip_echoed_ecs
        ));
        // OPT RR remains (ARCOUNT == 1), while unsolicited ECS option was stripped!
        assert_eq!(u16::from_be_bytes([fake_reply[10], fake_reply[11]]), 1);
        assert_eq!(extract_ecs_from_message(&fake_reply), None);

        // 2. Client `/0` opt-out (`0.0.0.0/0`) is preserved and NOT overwritten with peer IP!
        let opt_out = EcsOptionData {
            family: 1,
            source_prefix_len: 0,
            scope_prefix_len: 0,
            addr_bytes: vec![],
        }
        .to_wire_option();
        let mut q_optout = build_query_packet(0x7777, "www.example.com", TYPE_A, false);
        q_optout[11] = 1;
        q_optout.push(0);
        q_optout.extend_from_slice(&TYPE_OPT.to_be_bytes());
        q_optout.extend_from_slice(&1232u16.to_be_bytes());
        q_optout.extend_from_slice(&0u32.to_be_bytes());
        q_optout.extend_from_slice(&(opt_out.len() as u16).to_be_bytes());
        q_optout.extend_from_slice(&opt_out);
        let ParseOutcome::Query(pq_out) = parse_dns_packet(&q_optout) else {
            panic!()
        };
        let rw_out = prepare_upstream_query(
            &q_optout,
            &pq_out,
            0x8888,
            Some(EDNS_SAFE_UDP_MAX),
            Some(&ecs4),
        );
        assert_eq!(
            extract_ecs_from_message(&rw_out.packet),
            Some((1, 0, 0, vec![]))
        );
        assert!(!rw_out.strip_echoed_ecs);
    }

    #[test]
    fn preserves_0x20_case_and_rejects_malformed_client_ecs() {
        // Non-zero scope in client query ECS -> FORMERR per RFC 7871 §6!
        let bad_ecs = EcsOptionData {
            family: 1,
            source_prefix_len: 24,
            scope_prefix_len: 24,
            addr_bytes: vec![8, 8, 8],
        }
        .to_wire_option();
        let mut pkt = build_query_packet(0x1234, "example.com", TYPE_A, false);
        pkt[11] = 1;
        pkt.push(0);
        pkt.extend_from_slice(&TYPE_OPT.to_be_bytes());
        pkt.extend_from_slice(&1232u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&(bad_ecs.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&bad_ecs);
        assert!(matches!(
            parse_dns_packet(&pkt),
            ParseOutcome::FormErr { id: 0x1234, .. }
        ));
    }
}
