//! Indicator of compromise (IOC) classification and strict validation.
//!
//! Accepted kinds: IPv4, IPv6, domain (ASCII, validated labels), URL (http/https only),
//! SHA-256 (64 hex), SHA-1 (40 hex), MD5 (32 hex). Values are normalized (lowercase hashes,
//! canonical IP text, lowercase domains, WHATWG-normalized URLs) before they leave this module.

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use katia_core::{KatiaError, KatiaResult};

/// Maximum accepted length of a raw indicator.
pub const MAX_INDICATOR_LEN: usize = 2048;

/// Kind of indicator. Serialized as snake_case (`ipv4`, `sha256`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    Ipv4,
    Ipv6,
    Domain,
    Url,
    Sha256,
    Sha1,
    Md5,
}

impl IndicatorKind {
    /// Database and wire text, identical to the serde representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
        }
    }

    /// Parses the text produced by [`IndicatorKind::as_str`].
    pub fn from_text(text: &str) -> Option<Self> {
        Some(match text {
            "ipv4" => Self::Ipv4,
            "ipv6" => Self::Ipv6,
            "domain" => Self::Domain,
            "url" => Self::Url,
            "sha256" => Self::Sha256,
            "sha1" => Self::Sha1,
            "md5" => Self::Md5,
            _ => return None,
        })
    }
}

/// A validated, normalized indicator.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Indicator {
    pub kind: IndicatorKind,
    pub value: String,
}

impl Indicator {
    /// Classifies and validates raw user input. Never guesses: anything that does not
    /// validate as one kind is rejected with a user-facing message.
    pub fn parse(raw: &str) -> KatiaResult<Self> {
        let input = raw.trim();
        if input.is_empty() {
            return Err(invalid("el indicador está vacío"));
        }
        if input.len() > MAX_INDICATOR_LEN {
            return Err(invalid("el indicador es demasiado largo"));
        }
        if input.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(invalid(
                "el indicador contiene espacios o caracteres de control",
            ));
        }
        if input.contains("://") {
            return parse_url(input);
        }
        if let Some(kind) = parse_ip_kind(input)? {
            return Ok(kind);
        }
        if input.bytes().all(|b| b.is_ascii_hexdigit()) && !input.contains('.') {
            return match input.len() {
                64 => Ok(hash(IndicatorKind::Sha256, input)),
                40 => Ok(hash(IndicatorKind::Sha1, input)),
                32 => Ok(hash(IndicatorKind::Md5, input)),
                _ => Err(invalid(
                    "longitud de hash no válida: MD5 tiene 32, SHA-1 40 y SHA-256 64 caracteres hexadecimales",
                )),
            };
        }
        parse_domain(input)
    }

    /// Host contained in a URL indicator, as its own indicator (domain or IP).
    /// Returns `None` for non-URL indicators.
    pub fn url_host(&self) -> Option<Indicator> {
        if self.kind != IndicatorKind::Url {
            return None;
        }
        let url = Url::parse(&self.value).ok()?;
        match url.host()? {
            Host::Domain(domain) => Some(Indicator {
                kind: IndicatorKind::Domain,
                value: domain.to_string(),
            }),
            Host::Ipv4(ip) => Some(Indicator {
                kind: IndicatorKind::Ipv4,
                value: ip.to_string(),
            }),
            Host::Ipv6(ip) => Some(Indicator {
                kind: IndicatorKind::Ipv6,
                value: ip.to_string(),
            }),
        }
    }
}

fn invalid(message: &str) -> KatiaError {
    KatiaError::InvalidInput(message.to_string())
}

fn hash(kind: IndicatorKind, input: &str) -> Indicator {
    Indicator {
        kind,
        value: input.to_ascii_lowercase(),
    }
}

/// `Ok(None)` when the input is not an IP literal; `Err` for IP-shaped input that is invalid
/// (for example a dotted quad with leading zeros, which is ambiguous as octal).
fn parse_ip_kind(input: &str) -> KatiaResult<Option<Indicator>> {
    if input.contains(':') {
        return match input.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => Ok(Some(Indicator {
                kind: IndicatorKind::Ipv6,
                value: ip.to_string(),
            })),
            Err(_) => Err(invalid("dirección IPv6 no válida")),
        };
    }
    let looks_dotted =
        input.contains('.') && input.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if looks_dotted {
        let octets: Vec<&str> = input.split('.').collect();
        if octets.len() != 4 {
            return Ok(None);
        }
        if octets.iter().any(|o| o.len() > 1 && o.starts_with('0')) {
            return Err(invalid(
                "dirección IPv4 con ceros a la izquierda no admitida",
            ));
        }
        return match input.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => Ok(Some(Indicator {
                kind: IndicatorKind::Ipv4,
                value: ip.to_string(),
            })),
            Err(_) => Err(invalid("dirección IPv4 no válida")),
        };
    }
    Ok(None)
}

fn parse_url(input: &str) -> KatiaResult<Indicator> {
    let url = Url::parse(input).map_err(|_| invalid("URL no válida"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid("solo se admiten URL http o https"));
    }
    if url.host().is_none() {
        return Err(invalid("la URL no tiene servidor"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("la URL no puede contener credenciales"));
    }
    Ok(Indicator {
        kind: IndicatorKind::Url,
        value: url.to_string(),
    })
}

/// Validates an ASCII DNS name: 2+ labels, each 1..=63 chars of `[a-z0-9-]` without edge
/// hyphens, total <= 253, and an alphabetic TLD (so dotted numbers never pass as domains).
fn parse_domain(input: &str) -> KatiaResult<Indicator> {
    if !input.is_ascii() {
        return Err(invalid(
            "dominio no ASCII: introduzca la forma punycode (xn--)",
        ));
    }
    let lowered = input.trim_end_matches('.').to_ascii_lowercase();
    if lowered.len() > 253 {
        return Err(invalid("el dominio supera 253 caracteres"));
    }
    let labels: Vec<&str> = lowered.split('.').collect();
    if labels.len() < 2 {
        return Err(invalid("no es una IP, URL, hash ni dominio válido"));
    }
    let labels_ok = labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    let tld = labels.last().copied().unwrap_or_default();
    let tld_ok = tld.len() >= 2 && tld.bytes().any(|b| b.is_ascii_lowercase());
    if !labels_ok || !tld_ok {
        return Err(invalid("no es una IP, URL, hash ni dominio válido"));
    }
    Ok(Indicator {
        kind: IndicatorKind::Domain,
        value: lowered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind_of(raw: &str) -> IndicatorKind {
        Indicator::parse(raw).expect("valid indicator").kind
    }

    #[test]
    fn classifies_ip_addresses() {
        assert_eq!(kind_of("192.0.2.10"), IndicatorKind::Ipv4);
        assert_eq!(kind_of("2001:db8::1"), IndicatorKind::Ipv6);
        let v6 = Indicator::parse("2001:0DB8:0000:0000:0000:0000:0000:0001").expect("valid");
        assert_eq!(v6.value, "2001:db8::1");
    }

    #[test]
    fn rejects_ambiguous_or_invalid_ips() {
        assert!(Indicator::parse("192.168.01.1").is_err());
        assert!(Indicator::parse("256.1.1.1").is_err());
        assert!(Indicator::parse("1.2.3").is_err());
        assert!(Indicator::parse("2001:db8::zz").is_err());
    }

    #[test]
    fn classifies_hashes_by_exact_length() {
        let md5 = "D41D8CD98F00B204E9800998ECF8427E";
        let sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let parsed = Indicator::parse(md5).expect("md5");
        assert_eq!(parsed.kind, IndicatorKind::Md5);
        assert_eq!(parsed.value, md5.to_ascii_lowercase());
        assert_eq!(kind_of(sha1), IndicatorKind::Sha1);
        assert_eq!(kind_of(sha256), IndicatorKind::Sha256);
    }

    #[test]
    fn rejects_hashes_of_wrong_length_or_alphabet() {
        assert!(Indicator::parse("abcdef0123456789abcdef0123456789abc").is_err());
        assert!(Indicator::parse(&"g".repeat(32)).is_err());
        assert!(Indicator::parse(&"a".repeat(33)).is_err());
    }

    #[test]
    fn classifies_domains_and_urls() {
        let domain = Indicator::parse("Sub.Example.COM.").expect("domain");
        assert_eq!(domain.kind, IndicatorKind::Domain);
        assert_eq!(domain.value, "sub.example.com");
        assert!(Indicator::parse("-bad.example.com").is_err());
        assert!(Indicator::parse("example.123").is_err());
        assert!(Indicator::parse("ejemplo.es").is_ok());
        assert!(Indicator::parse("bücher.de").is_err());

        let url = Indicator::parse("HTTPS://Example.com:443/a/b?q=1").expect("url");
        assert_eq!(url.kind, IndicatorKind::Url);
        assert_eq!(url.value, "https://example.com/a/b?q=1");
        assert_eq!(url.url_host().expect("host").value, "example.com");
        assert!(Indicator::parse("ftp://example.com/file").is_err());
        assert!(Indicator::parse("https://user:pass@example.com/").is_err());
    }

    #[test]
    fn rejects_whitespace_and_empty_input() {
        assert!(Indicator::parse("   ").is_err());
        assert!(Indicator::parse("example .com").is_err());
        assert!(Indicator::parse(&"a".repeat(MAX_INDICATOR_LEN + 1)).is_err());
    }
}
