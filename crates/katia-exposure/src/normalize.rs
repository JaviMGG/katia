//! Validation, normalization, masking and hashing of the targets of exposure checks.

use std::net::IpAddr;

use katia_core::{KatiaError, KatiaResult};
use sha2::{Digest, Sha256};

const MAX_EMAIL_LEN: usize = 254;
const MAX_LOCAL_LEN: usize = 64;
const MAX_DOMAIN_LEN: usize = 253;

/// Validates an email address and returns its normalized form (trimmed, lowercase).
/// Syntax check only; it does not prove the mailbox exists.
pub fn email(input: &str) -> KatiaResult<String> {
    let normalized = input.trim().to_ascii_lowercase();
    let invalid = || KatiaError::InvalidInput("dirección de correo no válida".into());
    if normalized.is_empty() || normalized.len() > MAX_EMAIL_LEN {
        return Err(invalid());
    }
    let (local, domain) = normalized.rsplit_once('@').ok_or_else(invalid)?;
    if local.is_empty() || local.len() > MAX_LOCAL_LEN || local.contains("..") {
        return Err(invalid());
    }
    if local.starts_with('.') || local.ends_with('.') {
        return Err(invalid());
    }
    let local_ok = local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b));
    if !local_ok || normalize_domain(domain).is_err() {
        return Err(invalid());
    }
    Ok(normalized)
}

/// Validates a DNS domain name and returns it lowercase without the trailing dot.
/// IP literals are rejected: the checks operate on DNS names.
pub fn domain(input: &str) -> KatiaResult<String> {
    normalize_domain(input)
}

fn normalize_domain(input: &str) -> KatiaResult<String> {
    let name = input.trim().trim_end_matches('.').to_ascii_lowercase();
    let invalid = || KatiaError::InvalidInput("dominio no válido".into());
    if name.is_empty() || name.len() > MAX_DOMAIN_LEN || name.parse::<IpAddr>().is_ok() {
        return Err(invalid());
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return Err(invalid());
    }
    for label in &labels {
        let well_formed = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !well_formed {
            return Err(invalid());
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(invalid());
    }
    Ok(name)
}

/// Masks an email for display, e.g. `j***@example.com`. The full address is never displayed in
/// previews, history or alerts.
pub fn mask_email(normalized: &str) -> String {
    match normalized.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().map(String::from).unwrap_or_default();
            format!("{first}***@{domain}")
        }
        None => "***".to_string(),
    }
}

/// Stable identifier of a normalized target: SHA-256 in hex. Used in the database and audit log.
pub fn target_ref(normalized: &str) -> String {
    let digest = Sha256::digest(normalized.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Percent-encodes every byte outside the RFC 3986 unreserved set (path segments).
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plausible_emails_and_normalizes() {
        assert_eq!(
            email("  Juan.Perez+test@Example.COM ").expect("valid"),
            "juan.perez+test@example.com"
        );
    }

    #[test]
    fn rejects_malformed_emails() {
        for bad in [
            "",
            "no-at-sign",
            "a@b",
            "a..b@example.com",
            "@example.com",
            "a b@example.com",
            "a@-x.com",
            "a@1.2.3.4",
        ] {
            assert!(email(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn domains_are_validated() {
        assert_eq!(domain("Example.COM.").expect("valid"), "example.com");
        assert!(domain("localhost").is_err());
        assert!(domain("10.0.0.1").is_err());
        assert!(domain("exa mple.com").is_err());
        assert!(domain("example.c0m").is_err());
    }

    #[test]
    fn masking_hides_most_of_the_local_part() {
        assert_eq!(mask_email("juan@example.com"), "j***@example.com");
    }

    #[test]
    fn target_ref_is_stable_and_not_the_input() {
        let a = target_ref("juan@example.com");
        assert_eq!(a, target_ref("juan@example.com"));
        assert_eq!(a.len(), 64);
        assert!(!a.contains("juan"));
    }

    #[test]
    fn percent_encoding_escapes_at_sign() {
        assert_eq!(percent_encode("a@b.c"), "a%40b.c");
    }
}
