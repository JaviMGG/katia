//! Input validation and normalization. Every write goes through these functions.
//! Error messages never echo the submitted value.

use std::net::IpAddr;

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use katia_core::{KatiaError, KatiaResult};

use crate::model::HashAlgorithm;

pub const MAX_NAME: usize = 160;
pub const MAX_SHORT: usize = 200;
pub const MAX_ORIGIN: usize = 300;
pub const MAX_LONG: usize = 20_000;
pub const MAX_REASON: usize = 1_000;
pub const MAX_URL: usize = 2_048;
pub const MAX_DOMAIN: usize = 253;
/// Largest analysis result accepted as evidence (serialized JSON bytes).
pub const MAX_RESULT_JSON_BYTES: usize = 2_000_000;

fn invalid(message: impl Into<String>) -> KatiaError {
    KatiaError::InvalidInput(message.into())
}

/// Non-empty trimmed text with a character limit.
pub fn required_text(value: &str, field: &str, max_chars: usize) -> KatiaResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(invalid(format!("el campo {field} es obligatorio")));
    }
    if trimmed.chars().count() > max_chars {
        return Err(invalid(format!(
            "el campo {field} supera los {max_chars} caracteres"
        )));
    }
    Ok(trimmed.to_string())
}

/// Optional text: trimmed ends, may be empty, with a character limit.
pub fn optional_text(value: Option<&str>, field: &str, max_chars: usize) -> KatiaResult<String> {
    let trimmed = value.map(str::trim).unwrap_or_default();
    if trimmed.chars().count() > max_chars {
        return Err(invalid(format!(
            "el campo {field} supera los {max_chars} caracteres"
        )));
    }
    Ok(trimmed.to_string())
}

/// Parses `YYYY-MM-DD`.
pub fn parse_date(value: &str) -> KatiaResult<NaiveDate> {
    NaiveDate::parse_from_str(value.trim(), "%Y-%m-%d")
        .map_err(|_| invalid("la fecha debe tener el formato AAAA-MM-DD"))
}

/// Parses an event time. RFC 3339 with offset is converted to UTC; a naive time is taken as UTC.
pub fn parse_event_time(value: &str) -> KatiaResult<DateTime<Utc>> {
    let trimmed = value.trim();
    if let Ok(parsed) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(parsed.with_timezone(&Utc));
    }
    for format in [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, format) {
            return Ok(naive.and_utc());
        }
    }
    Err(invalid(
        "la fecha del evento debe tener el formato AAAA-MM-DDTHH:MM (UTC) o RFC 3339",
    ))
}

/// Normalizes a domain name: ASCII, lowercase, LDH labels, at least one dot.
/// Internationalized names must be given in their punycode form.
pub fn normalize_domain(value: &str) -> KatiaResult<String> {
    let normalized = value.trim().trim_end_matches('.').to_ascii_lowercase();
    let valid_length = !normalized.is_empty() && normalized.len() <= MAX_DOMAIN;
    let valid_labels = normalized.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    if !valid_length || !valid_labels || !normalized.contains('.') {
        return Err(invalid("el dominio no es válido"));
    }
    Ok(normalized)
}

/// Normalizes an IPv4 or IPv6 address to its canonical text.
pub fn normalize_ip(value: &str) -> KatiaResult<String> {
    value
        .trim()
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| invalid("la dirección IP no es válida"))
}

/// Normalizes an http(s) URL with the WHATWG parser. URLs with embedded credentials are rejected.
pub fn normalize_url(value: &str) -> KatiaResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL || trimmed.chars().any(char::is_whitespace) {
        return Err(invalid("la URL no es válida"));
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| invalid("la URL no es válida"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(invalid("solo se admiten URLs http o https"));
    }
    if parsed.host_str().is_none() {
        return Err(invalid("la URL no tiene servidor"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid("la URL no puede contener credenciales"));
    }
    Ok(parsed.to_string())
}

/// Detects the algorithm from the length of a hexadecimal digest and normalizes it to lowercase.
pub fn normalize_hash(value: &str) -> KatiaResult<(HashAlgorithm, String)> {
    let normalized = value.trim().to_ascii_lowercase();
    if !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("el hash debe ser hexadecimal"));
    }
    let algorithm = match normalized.len() {
        64 => HashAlgorithm::Sha256,
        40 => HashAlgorithm::Sha1,
        32 => HashAlgorithm::Md5,
        _ => {
            return Err(invalid(
                "el hash debe tener 32 (MD5), 40 (SHA-1) o 64 (SHA-256) caracteres",
            ));
        }
    };
    Ok((algorithm, normalized))
}

/// Checks the generated evidence reference format `EV-` followed by 12 uppercase hex digits.
pub fn is_evidence_reference(value: &str) -> bool {
    value.len() == 15
        && value.starts_with("EV-")
        && value[3..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// Checks the generated case identifier format `INC-YYYYMMDD-XXXXXX`.
pub fn is_case_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 19
        && value.starts_with("INC-")
        && bytes[12] == b'-'
        && bytes[4..12].iter().all(u8::is_ascii_digit)
        && bytes[13..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_normalized_and_checked() {
        assert_eq!(
            normalize_domain(" Example.COM. ").expect("valid"),
            "example.com"
        );
        assert!(normalize_domain("localhost").is_err());
        assert!(normalize_domain("bad..domain.com").is_err());
        assert!(normalize_domain("-bad.com").is_err());
        assert!(normalize_domain("exa mple.com").is_err());
    }

    #[test]
    fn ips_urls_and_hashes_are_normalized() {
        assert_eq!(normalize_ip("2001:DB8::1").expect("ipv6"), "2001:db8::1");
        assert!(normalize_ip("999.1.1.1").is_err());
        assert_eq!(
            normalize_url("HTTPS://Example.com:443/a").expect("url"),
            "https://example.com/a"
        );
        assert!(normalize_url("javascript:alert(1)").is_err());
        assert!(normalize_url("https://user:pass@example.com/").is_err());
        let (algorithm, digest) = normalize_hash(&"AB".repeat(32)).expect("sha256");
        assert_eq!(algorithm, HashAlgorithm::Sha256);
        assert_eq!(digest, "ab".repeat(32));
        assert!(normalize_hash("xyz").is_err());
    }

    #[test]
    fn times_are_parsed_as_utc_when_naive() {
        let naive = parse_event_time("2026-12-01T10:30").expect("naive");
        assert_eq!(naive.to_rfc3339(), "2026-12-01T10:30:00+00:00");
        let offset = parse_event_time("2026-12-01T12:30:00+02:00").expect("offset");
        assert_eq!(offset, naive);
        assert!(parse_event_time("ayer").is_err());
    }

    #[test]
    fn identifier_formats_are_recognized() {
        assert!(is_case_identifier("INC-20261213-A1B2C3"));
        assert!(!is_case_identifier("INC-20261213-a1b2c3"));
        assert!(is_evidence_reference("EV-0123456789AB"));
        assert!(!is_evidence_reference("EV-0123456789ab"));
    }
}
