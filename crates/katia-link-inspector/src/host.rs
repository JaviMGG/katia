//! Host analysis helpers: IP literal forms (WHATWG rules), IP classification, registrable domain
//! (public suffix list), Unicode scripts, confusable skeletons and edit distance.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// How an IPv4 address was written in the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpForm {
    /// Four decimal parts, e.g. `127.0.0.1`.
    Canonical,
    /// Fewer than four parts, e.g. `127.1` or a single integer.
    Shortened,
    /// Parts written with a `0x` prefix.
    Hex,
    /// Parts with a leading zero, read as octal.
    Octal,
    /// An IPv6 literal in brackets.
    Ipv6,
}

impl IpForm {
    /// Human readable description (Spanish), used in indicator details.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Canonical => "notación decimal con punto",
            Self::Shortened => "notación abreviada con punto o entero",
            Self::Hex => "notación hexadecimal",
            Self::Octal => "notación octal",
            Self::Ipv6 => "literal IPv6",
        }
    }
}

/// Parses a host as written in the input when it is an IP address in any accepted notation.
pub fn parse_ip_literal(raw: &str) -> Option<(IpAddr, IpForm)> {
    if raw.contains(':') {
        return raw
            .parse::<Ipv6Addr>()
            .ok()
            .map(|ip| (IpAddr::V6(ip), IpForm::Ipv6));
    }
    parse_ipv4_loose(raw).map(|(ip, form)| (IpAddr::V4(ip), form))
}

/// IPv4 parser following the WHATWG URL host rules (decimal, octal and hex parts, 1 to 4 parts).
pub fn parse_ipv4_loose(raw: &str) -> Option<(Ipv4Addr, IpForm)> {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut numbers = Vec::with_capacity(parts.len());
    let mut any_hex = false;
    let mut any_octal = false;
    for part in &parts {
        let (value, hex, octal) = parse_ipv4_part(part)?;
        any_hex |= hex;
        any_octal |= octal;
        numbers.push(value);
    }
    let count = numbers.len();
    let (last, leading) = numbers.split_last()?;
    if leading.iter().any(|n| *n > 255) {
        return None;
    }
    let last_limit = 256u64.pow(u32::try_from(5 - count).ok()?);
    if *last >= last_limit {
        return None;
    }
    let mut value = *last;
    for (index, part) in leading.iter().enumerate() {
        value += part * 256u64.pow(u32::try_from(3 - index).ok()?);
    }
    let address = Ipv4Addr::from(u32::try_from(value).ok()?);
    let form = if any_hex {
        IpForm::Hex
    } else if any_octal {
        IpForm::Octal
    } else if count == 4 {
        IpForm::Canonical
    } else {
        IpForm::Shortened
    };
    Some((address, form))
}

/// Returns `(value, is_hex, is_octal)` for one IPv4 part, or `None` if it is not numeric.
fn parse_ipv4_part(part: &str) -> Option<(u64, bool, bool)> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() {
            return Some((0, true, false));
        }
        if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok().map(|v| (v, true, false));
    }
    if part.len() > 1 && part.starts_with('0') {
        if !part.chars().all(|c| ('0'..='7').contains(&c)) {
            return None;
        }
        return u64::from_str_radix(part, 8).ok().map(|v| (v, false, true));
    }
    if !part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok().map(|v| (v, false, false))
}

/// Network classification of an address. Anything other than `Public` is not reachable from
/// the remote probe and is described as such in the results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpClass {
    Public,
    Loopback,
    Private,
    LinkLocal,
    SharedAddressSpace,
    Unspecified,
    Multicast,
    Documentation,
    Reserved,
    CloudMetadata,
}

impl IpClass {
    pub fn describe(self) -> &'static str {
        match self {
            Self::Public => "pública",
            Self::Loopback => "loopback (la propia máquina)",
            Self::Private => "red privada",
            Self::LinkLocal => "link-local",
            Self::SharedAddressSpace => "espacio compartido (CGNAT)",
            Self::Unspecified => "no especificada",
            Self::Multicast => "multidifusión",
            Self::Documentation => "documentación (no enrutable)",
            Self::Reserved => "reservada",
            Self::CloudMetadata => "endpoint de metadatos de nube",
        }
    }

    /// Whether the remote probe must refuse to connect to this class.
    pub fn is_blocked(self) -> bool {
        self != Self::Public
    }
}

/// Addresses that expose cloud instance metadata or agent endpoints.
const METADATA_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(168, 63, 129, 16),
    Ipv4Addr::new(100, 100, 100, 200),
];

/// Classifies an IP address. IPv4-mapped, IPv4-compatible and NAT64 IPv6 addresses are classified
/// by their embedded IPv4 address so that they cannot be used to reach internal hosts.
pub fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClass {
    let [a, b, _, _] = ip.octets();
    if METADATA_V4.contains(&ip) {
        return IpClass::CloudMetadata;
    }
    if ip.is_unspecified() || a == 0 {
        return IpClass::Unspecified;
    }
    if a == 127 {
        return IpClass::Loopback;
    }
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        return IpClass::Private;
    }
    if a == 169 && b == 254 {
        return IpClass::LinkLocal;
    }
    if a == 100 && (64..=127).contains(&b) {
        return IpClass::SharedAddressSpace;
    }
    if a == 224 || (240..=254).contains(&a) {
        return if a == 224 {
            IpClass::Multicast
        } else {
            IpClass::Reserved
        };
    }
    if ip.is_broadcast() {
        return IpClass::Reserved;
    }
    if (a, b) == (192, 0) && ip.octets()[2] == 2
        || (a, b) == (198, 51) && ip.octets()[2] == 100
        || (a, b) == (203, 0) && ip.octets()[2] == 113
    {
        return IpClass::Documentation;
    }
    if a == 198 && (18..=19).contains(&b) {
        return IpClass::Reserved;
    }
    IpClass::Public
}

fn classify_v6(ip: Ipv6Addr) -> IpClass {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    let s = ip.segments();
    if s[0..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [a, b, c, d] = [s[6] >> 8, s[6] & 0xff, s[7] >> 8, s[7] & 0xff];
        return classify_v4(Ipv4Addr::new(a as u8, b as u8, c as u8, d as u8));
    }
    if ip.is_unspecified() {
        return IpClass::Unspecified;
    }
    if ip.is_loopback() {
        return IpClass::Loopback;
    }
    if s[0..6] == [0, 0, 0, 0, 0, 0] {
        // IPv4-compatible (deprecated) addresses.
        let [a, b, c, d] = [s[6] >> 8, s[6] & 0xff, s[7] >> 8, s[7] & 0xff];
        return classify_v4(Ipv4Addr::new(a as u8, b as u8, c as u8, d as u8));
    }
    if s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254] {
        return IpClass::CloudMetadata;
    }
    if (s[0] & 0xffc0) == 0xfe80 {
        return IpClass::LinkLocal;
    }
    if (s[0] & 0xfe00) == 0xfc00 {
        return IpClass::Private;
    }
    if (s[0] & 0xffc0) == 0xfec0 {
        return IpClass::Private;
    }
    if (s[0] & 0xff00) == 0xff00 {
        return IpClass::Multicast;
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return IpClass::Documentation;
    }
    IpClass::Public
}

/// Registrable domain (eTLD+1) according to the public suffix list. `None` for IP literals,
/// public suffixes themselves, and names without a known suffix.
pub fn registrable_domain(host: &str) -> Option<String> {
    if host.contains(':') || host.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    psl::domain_str(host).map(str::to_string)
}

/// Script family of a letter. `None` for digits, hyphens, combining marks and other characters
/// that do not identify a script on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Script {
    Latin,
    Greek,
    Cyrillic,
    Armenian,
    Hebrew,
    Arabic,
    Cjk,
    Other,
}

pub fn script_of(c: char) -> Option<Script> {
    let code = u32::from(c);
    Some(match code {
        0x41..=0x5A
        | 0x61..=0x7A
        | 0xAA
        | 0xBA
        | 0xC0..=0xD6
        | 0xD8..=0xF6
        | 0xF8..=0x24F
        | 0x1E00..=0x1EFF => Script::Latin,
        0x370..=0x3FF | 0x1F00..=0x1FFF => Script::Greek,
        0x400..=0x52F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => Script::Cyrillic,
        0x530..=0x58F => Script::Armenian,
        0x590..=0x5FF => Script::Hebrew,
        0x600..=0x6FF | 0x750..=0x77F => Script::Arabic,
        0x3040..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF => Script::Cjk,
        _ if c.is_alphabetic() => Script::Other,
        _ => return None,
    })
}

/// Distinct scripts used in a label.
pub fn scripts_in(label: &str) -> Vec<Script> {
    let mut found: Vec<Script> = Vec::new();
    for script in label.chars().filter_map(script_of) {
        if !found.contains(&script) {
            found.push(script);
        }
    }
    found
}

/// Non-Latin characters that look like Latin letters, plus a few digits. Used only to compare
/// labels with brand names; it is a deliberately small table, not a full UTS #39 dataset.
const CONFUSABLES: &[(char, char)] = &[
    ('а', 'a'),
    ('е', 'e'),
    ('о', 'o'),
    ('р', 'p'),
    ('с', 'c'),
    ('у', 'y'),
    ('х', 'x'),
    ('і', 'i'),
    ('ј', 'j'),
    ('ѕ', 's'),
    ('ԁ', 'd'),
    ('һ', 'h'),
    ('ԛ', 'q'),
    ('ԝ', 'w'),
    ('ӏ', 'l'),
    ('ɡ', 'g'),
    ('ο', 'o'),
    ('α', 'a'),
    ('ν', 'v'),
    ('ρ', 'p'),
    ('ι', 'i'),
    ('κ', 'k'),
    ('τ', 't'),
    ('υ', 'u'),
    ('ε', 'e'),
    ('χ', 'x'),
    ('ı', 'i'),
    ('ł', 'l'),
    ('ø', 'o'),
    ('đ', 'd'),
    ('ħ', 'h'),
    ('ɑ', 'a'),
    ('ŀ', 'l'),
    ('ǀ', 'l'),
];

/// Maps a label to a comparison skeleton: lowercase, fullwidth forms to ASCII, confusable letters
/// to Latin, and the classic digit and digraph lookalikes (`0`, `1`, `rn`, `vv`).
pub fn skeleton(label: &str) -> String {
    let mapped: String = label
        .to_lowercase()
        .chars()
        .map(|c| {
            let code = u32::from(c);
            if (0xFF01..=0xFF5E).contains(&code) {
                return char::from_u32(code - 0xFEE0).unwrap_or(c);
            }
            CONFUSABLES
                .iter()
                .find(|(from, _)| *from == c)
                .map_or(c, |(_, to)| *to)
        })
        .collect();
    mapped
        .replace("rn", "m")
        .replace("vv", "w")
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            other => other,
        })
        .collect()
}

/// Optimal string alignment distance (Damerau-Levenshtein with adjacent transpositions).
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[n][m]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_ipv4_notations_to_the_same_address() {
        let target = Ipv4Addr::new(127, 0, 0, 1);
        assert_eq!(
            parse_ipv4_loose("127.0.0.1"),
            Some((target, IpForm::Canonical))
        );
        assert_eq!(
            parse_ipv4_loose("2130706433"),
            Some((target, IpForm::Shortened))
        );
        assert_eq!(parse_ipv4_loose("0x7f000001"), Some((target, IpForm::Hex)));
        assert_eq!(parse_ipv4_loose("0x7f.0.0.1"), Some((target, IpForm::Hex)));
        assert_eq!(
            parse_ipv4_loose("0177.0.0.01"),
            Some((target, IpForm::Octal))
        );
        assert_eq!(parse_ipv4_loose("127.1"), Some((target, IpForm::Shortened)));
        assert_eq!(
            parse_ipv4_loose("127.0.0.1."),
            Some((target, IpForm::Canonical))
        );
    }

    #[test]
    fn rejects_names_and_out_of_range_parts() {
        assert_eq!(parse_ipv4_loose("example.com"), None);
        assert_eq!(parse_ipv4_loose("123.com"), None);
        assert_eq!(parse_ipv4_loose("256.1.1.1"), None);
        assert_eq!(parse_ipv4_loose("1.2.3.4.5"), None);
        assert_eq!(parse_ipv4_loose("09.1.1.1"), None);
        assert_eq!(parse_ipv4_loose(""), None);
    }

    #[test]
    fn classifies_private_loopback_link_local_and_metadata() {
        let class = |s: &str| classify_ip(s.parse().expect("ip"));
        assert_eq!(class("127.0.0.1"), IpClass::Loopback);
        assert_eq!(class("10.1.2.3"), IpClass::Private);
        assert_eq!(class("172.16.0.1"), IpClass::Private);
        assert_eq!(class("172.32.0.1"), IpClass::Public);
        assert_eq!(class("192.168.1.1"), IpClass::Private);
        assert_eq!(class("169.254.10.10"), IpClass::LinkLocal);
        assert_eq!(class("169.254.169.254"), IpClass::CloudMetadata);
        assert_eq!(class("100.100.100.200"), IpClass::CloudMetadata);
        assert_eq!(class("100.64.0.1"), IpClass::SharedAddressSpace);
        assert_eq!(class("0.0.0.0"), IpClass::Unspecified);
        assert_eq!(class("8.8.8.8"), IpClass::Public);
        assert_eq!(class("::1"), IpClass::Loopback);
        assert_eq!(class("fe80::1"), IpClass::LinkLocal);
        assert_eq!(class("fd00:ec2::254"), IpClass::CloudMetadata);
        assert_eq!(class("fd12:3456::1"), IpClass::Private);
        assert_eq!(class("::ffff:127.0.0.1"), IpClass::Loopback);
        assert_eq!(class("::ffff:169.254.169.254"), IpClass::CloudMetadata);
        assert_eq!(class("64:ff9b::a9fe:a9fe"), IpClass::CloudMetadata);
        assert_eq!(class("2606:4700::1111"), IpClass::Public);
    }

    #[test]
    fn registrable_domain_uses_public_suffix_list() {
        assert_eq!(
            registrable_domain("a.b.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(registrable_domain("127.0.0.1"), None);
        assert_eq!(registrable_domain("localhost"), None);
    }

    #[test]
    fn detects_mixed_scripts_and_skeleton_matches_lookalikes() {
        assert_eq!(scripts_in("paypal").as_slice(), &[Script::Latin]);
        let mixed = scripts_in("pаypal");
        assert!(mixed.contains(&Script::Latin) && mixed.contains(&Script::Cyrillic));
        assert_eq!(skeleton("pаypal"), "paypal");
        assert_eq!(skeleton("paypa1"), "paypal");
        assert_eq!(skeleton("rnicrosoft"), "microsoft");
        assert_eq!(skeleton("ｐａｙｐａｌ"), "paypal");
    }

    #[test]
    fn edit_distance_counts_transpositions_once() {
        assert_eq!(edit_distance("paypal", "paypal"), 0);
        assert_eq!(edit_distance("paypal", "paypla"), 1);
        assert_eq!(edit_distance("paypal", "paypall"), 1);
        assert_eq!(edit_distance("google", "gogle"), 1);
        assert_eq!(edit_distance("bank", "santander"), 7);
    }
}
