use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::Ipv6Net;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EncodingError {
    #[error("routed IPv6 prefix must be /64, got /{0}")]
    InvalidPrefixLen(u8),
    #[error("MCC must be 3 decimal digits in 001..=999 (got '{0}')")]
    InvalidMcc(String),
    #[error("MNC must be 2 or 3 decimal digits in 00..=999 (got '{0}')")]
    InvalidMnc(String),
    #[error("MCC BCD value 0x{0:03x} is invalid (expected 0x001..=0x999 with decimal nibbles)")]
    InvalidMccBcd(u16),
    #[error("MNC BCD hextet 0x{0:04x} is invalid (expected 0x0000..=0x0999 with decimal nibbles)")]
    InvalidMncBcd(u16),
    #[error("ePDG IPv4 / low-32-bit key cannot be 0.0.0.0")]
    UnspecifiedIpv4,
    #[error("invalid IPv6 address '{input}'{hint}")]
    InvalidIpv6 { input: String, hint: String },
}

/// Top hex nibble (`(hextet_4 >> 12) & 0xf`) of the `/64` host identifier:
/// - `0x0` (`:0001:...` / `:1:...`) -> IPv4 `A`-only (no `AAAA`)
/// - `0x6` (`:6001:...`)           -> IPv6 `AAAA`-only (registered in MariaDB; no `A`)
/// - `0xA` (`:a001:...`)           -> Mixed Dual-Stack (`A` from low 32 bits + `AAAA` from MariaDB)
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpdgAddressMode {
    #[default]
    Ipv4Only,
    Ipv6Only,
    DualStack,
}

impl EpdgAddressMode {
    #[inline]
    pub const fn to_nibble(self) -> u16 {
        match self {
            Self::Ipv4Only => 0x0,
            Self::Ipv6Only => 0x6,
            Self::DualStack => 0xA,
        }
    }

    #[inline]
    pub const fn from_nibble(nibble: u16) -> Option<Self> {
        match nibble {
            0x0 => Some(Self::Ipv4Only),
            0x6 => Some(Self::Ipv6Only),
            0xA => Some(Self::DualStack),
            _ => None,
        }
    }

    #[inline]
    pub const fn serves_ipv4(self) -> bool {
        matches!(self, Self::Ipv4Only | Self::DualStack)
    }

    #[inline]
    pub const fn serves_ipv6(self) -> bool {
        matches!(self, Self::Ipv6Only | Self::DualStack)
    }
}

/// Canonical mode-independent key `(mcc_bcd, mnc_bcd, key_v4)` identifying a registered ePDG slot.
/// Sharing the same slot key means registering once enables BOTH `:6<mcc>:...` (AAAA-only)
/// and `:a<mcc>:...` (mixed A+AAAA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EpdgSlotKey {
    pub mcc_bcd: u16,
    pub mnc_bcd: u16,
    pub key_v4: u32,
}

impl EpdgSlotKey {
    pub fn ipv4(self) -> Ipv4Addr {
        Ipv4Addr::from(self.key_v4)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedEpdgTarget {
    pub mode: EpdgAddressMode,
    pub mcc_bcd: u16,
    pub mnc_bcd: u16,
    pub ipv4: Ipv4Addr,
}

impl DecodedEpdgTarget {
    pub fn slot_key(&self) -> EpdgSlotKey {
        EpdgSlotKey {
            mcc_bcd: self.mcc_bcd,
            mnc_bcd: self.mnc_bcd,
            key_v4: u32::from(self.ipv4),
        }
    }

    pub fn mcc_string(&self) -> String {
        bcd_to_3digits(self.mcc_bcd)
    }

    pub fn mnc_3digit_string(&self) -> String {
        bcd_to_3digits(self.mnc_bcd)
    }

    pub fn mnc_2digit_string(&self) -> Option<String> {
        if (self.mnc_bcd >> 8) == 0 {
            let d1 = (self.mnc_bcd >> 4) & 0xf;
            let d0 = self.mnc_bcd & 0xf;
            Some(format!("{d1}{d0}"))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedListenerTrio {
    pub ipv4_only: String,
    pub ipv6_only: String,
    pub dual_stack: String,
}

/// Formats an encoded `/64` listener address in human-readable RFC 4291 mixed IPv6+IPv4 notation,
/// e.g. `2406:840:f990:e9d6:6001:1:192.168.1.1` (instead of `:c0a8:101`).
pub fn format_mixed_epdg_ipv6(addr: Ipv6Addr) -> String {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = addr.segments();
    let ipv4 = Ipv4Addr::from(((s6 as u32) << 16) | (s7 as u32));
    format!("{s0:x}:{s1:x}:{s2:x}:{s3:x}:{s4:x}:{s5:x}:{ipv4}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpdgQnamePlmn {
    pub mcc_bcd: u16,
    pub mnc_bcd: u16,
}

#[inline]
pub const fn is_valid_bcd_12bit(val: u16, allow_zero: bool) -> bool {
    if !allow_zero && val == 0 {
        return false;
    }
    let d3 = (val >> 12) & 0xf;
    let d2 = (val >> 8) & 0xf;
    let d1 = (val >> 4) & 0xf;
    let d0 = val & 0xf;
    d3 == 0 && d2 <= 9 && d1 <= 9 && d0 <= 9
}

pub fn bcd_to_3digits(val: u16) -> String {
    let d2 = (val >> 8) & 0xf;
    let d1 = (val >> 4) & 0xf;
    let d0 = val & 0xf;
    format!("{d2}{d1}{d0}")
}

pub fn parse_mcc_bcd_bytes(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let bcd = (((bytes[0] - b'0') as u16) << 8)
        | (((bytes[1] - b'0') as u16) << 4)
        | ((bytes[2] - b'0') as u16);
    if bcd == 0 {
        return None;
    }
    Some(bcd)
}

pub fn parse_mnc_bcd_bytes(bytes: &[u8]) -> Option<u16> {
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    match bytes.len() {
        2 => Some((((bytes[0] - b'0') as u16) << 4) | ((bytes[1] - b'0') as u16)),
        3 => Some(
            (((bytes[0] - b'0') as u16) << 8)
                | (((bytes[1] - b'0') as u16) << 4)
                | ((bytes[2] - b'0') as u16),
        ),
        _ => None,
    }
}

pub fn parse_mcc_bcd(s: &str) -> Result<u16, EncodingError> {
    parse_mcc_bcd_bytes(s.as_bytes()).ok_or_else(|| EncodingError::InvalidMcc(s.to_string()))
}

pub fn parse_mnc_bcd(s: &str) -> Result<u16, EncodingError> {
    parse_mnc_bcd_bytes(s.as_bytes()).ok_or_else(|| EncodingError::InvalidMnc(s.to_string()))
}

pub fn encode_epdg_ipv6_with_mode(
    prefix: Ipv6Net,
    mode: EpdgAddressMode,
    mcc_bcd: u16,
    mnc_bcd: u16,
    ipv4: Ipv4Addr,
) -> Result<Ipv6Addr, EncodingError> {
    if prefix.prefix_len() != 64 {
        return Err(EncodingError::InvalidPrefixLen(prefix.prefix_len()));
    }
    if !is_valid_bcd_12bit(mcc_bcd, false) {
        return Err(EncodingError::InvalidMccBcd(mcc_bcd));
    }
    if !is_valid_bcd_12bit(mnc_bcd, true) {
        return Err(EncodingError::InvalidMncBcd(mnc_bcd));
    }
    if ipv4.is_unspecified() {
        return Err(EncodingError::UnspecifiedIpv4);
    }
    let [p0, p1, p2, p3, _, _, _, _] = prefix.network().segments();
    let s4 = (mode.to_nibble() << 12) | mcc_bcd;
    let [b0, b1, b2, b3] = ipv4.octets();
    let v4_hi = u16::from_be_bytes([b0, b1]);
    let v4_lo = u16::from_be_bytes([b2, b3]);
    Ok(Ipv6Addr::new(p0, p1, p2, p3, s4, mnc_bcd, v4_hi, v4_lo))
}

pub fn encode_epdg_ipv6(
    prefix: Ipv6Net,
    mcc_bcd: u16,
    mnc_bcd: u16,
    ipv4: Ipv4Addr,
) -> Result<Ipv6Addr, EncodingError> {
    encode_epdg_ipv6_with_mode(prefix, EpdgAddressMode::Ipv4Only, mcc_bcd, mnc_bcd, ipv4)
}

pub fn encode_all_modes(
    prefix: Ipv6Net,
    mcc_bcd: u16,
    mnc_bcd: u16,
    ipv4: Ipv4Addr,
) -> Result<EncodedListenerTrio, EncodingError> {
    let v4_only =
        encode_epdg_ipv6_with_mode(prefix, EpdgAddressMode::Ipv4Only, mcc_bcd, mnc_bcd, ipv4)?;
    let v6_only =
        encode_epdg_ipv6_with_mode(prefix, EpdgAddressMode::Ipv6Only, mcc_bcd, mnc_bcd, ipv4)?;
    let dual =
        encode_epdg_ipv6_with_mode(prefix, EpdgAddressMode::DualStack, mcc_bcd, mnc_bcd, ipv4)?;
    Ok(EncodedListenerTrio {
        ipv4_only: format_mixed_epdg_ipv6(v4_only),
        ipv6_only: format_mixed_epdg_ipv6(v6_only),
        dual_stack: format_mixed_epdg_ipv6(dual),
    })
}

pub fn decode_epdg_ipv6(prefix: Ipv6Net, addr: Ipv6Addr) -> Option<DecodedEpdgTarget> {
    if prefix.prefix_len() != 64 {
        return None;
    }
    let [p0, p1, p2, p3, _, _, _, _] = prefix.network().segments();
    let [s0, s1, s2, s3, s4, s5, s6, s7] = addr.segments();
    if [s0, s1, s2, s3] != [p0, p1, p2, p3] {
        return None;
    }
    let mode = EpdgAddressMode::from_nibble((s4 >> 12) & 0xf)?;
    let mcc_bcd = s4 & 0x0fff;
    if !is_valid_bcd_12bit(mcc_bcd, false) || !is_valid_bcd_12bit(s5, true) {
        return None;
    }
    let ipv4 = Ipv4Addr::from(((s6 as u32) << 16) | (s7 as u32));
    if ipv4.is_unspecified() {
        return None;
    }
    Some(DecodedEpdgTarget {
        mode,
        mcc_bcd,
        mnc_bcd: s5,
        ipv4,
    })
}

pub fn parse_ipv6_with_hint(input: &str) -> Result<Ipv6Addr, EncodingError> {
    let trimmed = input.trim();
    if let Ok(addr) = trimmed.parse::<Ipv6Addr>() {
        return Ok(addr);
    }
    let mut hint = String::new();
    if trimmed.contains("::") {
        let candidate = trimmed.replacen("::", ":", 1);
        if let Ok(fixed) = candidate.parse::<Ipv6Addr>() {
            let readable = format_mixed_epdg_ipv6(fixed);
            hint = format!(
                " (note: all 8 groups are already present so '::' is invalid IPv6 syntax; did you mean '{readable}'?)"
            );
        }
    }
    Err(EncodingError::InvalidIpv6 {
        input: trimmed.to_string(),
        hint,
    })
}

pub fn parse_epdg_qname_labels(labels: &[Vec<u8>]) -> Option<EpdgQnamePlmn> {
    let tail = match labels.len() {
        7 => labels,
        8 if labels[0].eq_ignore_ascii_case(b"sos") => &labels[1..],
        _ => return None,
    };

    if !tail[0].eq_ignore_ascii_case(b"epdg")
        || !tail[1].eq_ignore_ascii_case(b"epc")
        || !tail[4].eq_ignore_ascii_case(b"pub")
        || !tail[5].eq_ignore_ascii_case(b"3gppnetwork")
        || !tail[6].eq_ignore_ascii_case(b"org")
    {
        return None;
    }

    let mnc_lbl = tail[2].as_slice();
    let mcc_lbl = tail[3].as_slice();
    if mnc_lbl.len() < 5 || !mnc_lbl.get(..3)?.eq_ignore_ascii_case(b"mnc") {
        return None;
    }
    if mcc_lbl.len() != 6 || !mcc_lbl.get(..3)?.eq_ignore_ascii_case(b"mcc") {
        return None;
    }

    let mnc_bcd = parse_mnc_bcd_bytes(&mnc_lbl[3..])?;
    let mcc_bcd = parse_mcc_bcd_bytes(&mcc_lbl[3..])?;
    Some(EpdgQnamePlmn { mcc_bcd, mnc_bcd })
}

pub fn is_3gpp_pub_domain(labels: &[Vec<u8>]) -> bool {
    let n = labels.len();
    n >= 4
        && labels[n - 3].eq_ignore_ascii_case(b"pub")
        && labels[n - 2].eq_ignore_ascii_case(b"3gppnetwork")
        && labels[n - 1].eq_ignore_ascii_case(b"org")
}

pub fn parse_epdg_qname(qname: &str) -> Option<EpdgQnamePlmn> {
    let trimmed = qname.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let labels: Vec<Vec<u8>> = trimmed
        .split('.')
        .map(|s| s.as_bytes().iter().map(u8::to_ascii_lowercase).collect())
        .collect();
    parse_epdg_qname_labels(&labels)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_prefix() -> Ipv6Net {
        "2406:840:f990:e9d6::/64".parse().unwrap()
    }

    #[test]
    fn encodes_and_decodes_all_three_modes_0_6_and_a() {
        let prefix = test_prefix();
        let mcc = parse_mcc_bcd("001").unwrap();
        let mnc = parse_mnc_bcd("01").unwrap();
        let trio = encode_all_modes(prefix, mcc, mnc, Ipv4Addr::new(192, 168, 1, 1)).unwrap();

        assert_eq!(trio.ipv4_only, "2406:840:f990:e9d6:1:1:192.168.1.1");
        assert_eq!(trio.ipv6_only, "2406:840:f990:e9d6:6001:1:192.168.1.1");
        assert_eq!(trio.dual_stack, "2406:840:f990:e9d6:a001:1:192.168.1.1");

        let d0 = decode_epdg_ipv6(prefix, trio.ipv4_only.parse().unwrap()).unwrap();
        let d6 = decode_epdg_ipv6(prefix, trio.ipv6_only.parse().unwrap()).unwrap();
        let da = decode_epdg_ipv6(prefix, trio.dual_stack.parse().unwrap()).unwrap();
        assert_eq!(d0.mode, EpdgAddressMode::Ipv4Only);
        assert_eq!(d6.mode, EpdgAddressMode::Ipv6Only);
        assert_eq!(da.mode, EpdgAddressMode::DualStack);
        assert_eq!(d0.slot_key(), d6.slot_key());
        assert_eq!(d6.slot_key(), da.slot_key());
    }

    #[test]
    fn encodes_bcd_460_00_with_modes() {
        let prefix = test_prefix();
        let trio = encode_all_modes(
            prefix,
            parse_mcc_bcd("460").unwrap(),
            parse_mnc_bcd("00").unwrap(),
            Ipv4Addr::new(192, 168, 1, 1),
        )
        .unwrap();
        assert_eq!(trio.ipv4_only, "2406:840:f990:e9d6:460:0:192.168.1.1");
        assert_eq!(trio.ipv6_only, "2406:840:f990:e9d6:6460:0:192.168.1.1");
        assert_eq!(trio.dual_stack, "2406:840:f990:e9d6:a460:0:192.168.1.1");
    }

    #[test]
    fn mcc_mnc_ranges_are_enforced_on_every_input_path() {
        // Text input (HTTP API, DNS qname labels): MCC is exactly 3 digits 001..=999,
        // MNC is 2 or 3 digits 00..=999.
        assert_eq!(parse_mcc_bcd("001").unwrap(), 0x001);
        assert_eq!(parse_mcc_bcd("999").unwrap(), 0x999);
        for bad in [
            "000",
            "01",
            "1",
            "0001",
            "46a",
            " 46",
            "-01",
            "\u{ff14}\u{ff16}\u{ff10}",
        ] {
            assert!(parse_mcc_bcd(bad).is_err(), "MCC {bad:?} must be rejected");
        }
        assert_eq!(parse_mnc_bcd("00").unwrap(), 0x000);
        assert_eq!(parse_mnc_bcd("01").unwrap(), parse_mnc_bcd("001").unwrap());
        assert_eq!(parse_mnc_bcd("999").unwrap(), 0x999);
        for bad in ["", "0", "0001", "1a", "+01", "9999"] {
            assert!(parse_mnc_bcd(bad).is_err(), "MNC {bad:?} must be rejected");
        }
        assert!(parse_epdg_qname("epdg.epc.mnc0001.mcc001.pub.3gppnetwork.org").is_none());
        assert!(parse_epdg_qname("epdg.epc.mnc01.mcc000.pub.3gppnetwork.org").is_none());
        assert!(parse_epdg_qname("epdg.epc.mnc999.mcc999.pub.3gppnetwork.org").is_some());

        // Listener addresses: every BCD nibble must be a decimal digit, MCC != 000,
        // MNC hextet <= 0x0999.
        let prefix = test_prefix();
        for bad in [
            "2406:840:f990:e9d6:0:1:192.168.1.1",       // MCC 000
            "2406:840:f990:e9d6:a0fa:1:192.168.1.1",    // MCC nibble 0xa
            "2406:840:f990:e9d6:a001:ab:192.168.1.1",   // MNC nibbles 0xa, 0xb
            "2406:840:f990:e9d6:a001:1000:192.168.1.1", // MNC wider than 3 digits
        ] {
            assert!(
                decode_epdg_ipv6(prefix, bad.parse().unwrap()).is_none(),
                "{bad} must not decode"
            );
        }
        assert!(
            decode_epdg_ipv6(
                prefix,
                "2406:840:f990:e9d6:a999:999:192.168.1.1".parse().unwrap()
            )
            .is_some()
        );
        assert!(encode_all_modes(prefix, 0x0fa, 0x01, Ipv4Addr::new(192, 0, 2, 1)).is_err());
        assert!(encode_all_modes(prefix, 0x001, 0x1000, Ipv4Addr::new(192, 0, 2, 1)).is_err());
    }

    #[test]
    fn non_ascii_high_bytes_and_unknown_mode_nibbles_rejected() {
        let prefix = test_prefix();
        assert!(
            decode_epdg_ipv6(
                prefix,
                "2406:840:f990:e9d6:1460:1:192.168.1.1".parse().unwrap()
            )
            .is_none()
        );
        assert!(
            decode_epdg_ipv6(
                prefix,
                "2406:840:f990:e9d6:7001:1:192.168.1.1".parse().unwrap()
            )
            .is_none()
        );
        assert!(decode_epdg_ipv6(prefix, "2406:840:f990:e9d6::1".parse().unwrap()).is_none());

        let err = parse_ipv6_with_hint("2406:840:f990:e9d6:6001:01::192.168.1.1").unwrap_err();
        assert!(
            err.to_string()
                .contains("2406:840:f990:e9d6:6001:1:192.168.1.1")
        );

        let crafted = vec![
            b"epdg".to_vec(),
            b"epc".to_vec(),
            vec![b'm', b'n', 0xff, b'0', b'1'],
            vec![b'm', b'c', 0xff, b'0', b'0', b'1'],
            b"pub".to_vec(),
            b"3gppnetwork".to_vec(),
            b"org".to_vec(),
        ];
        assert_eq!(parse_epdg_qname_labels(&crafted), None);
    }
}
