//! Syntactic validation of the audit target. Only public DNS names are accepted.

use katia_core::{KatiaError, KatiaResult};

/// Suffixes that name local or reserved networks and are never audited.
const LOCAL_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "localdomain",
    "internal",
    "lan",
    "home.arpa",
    "arpa",
];

/// Normalizes a user-supplied domain: trims, lowercases and removes a trailing dot.
///
/// Rejects URLs, paths, ports, IP literals, single-label names and local suffixes.
pub fn normalize_domain(input: &str) -> KatiaResult<String> {
    let domain = input.trim().trim_end_matches('.').to_ascii_lowercase();
    let invalid = || {
        KatiaError::InvalidInput(
            "indica solo el nombre de dominio público (sin protocolo, ruta ni puerto)".into(),
        )
    };
    if domain.is_empty() || domain.len() > 253 {
        return Err(invalid());
    }
    if domain
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
    {
        return Err(invalid());
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(invalid());
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(invalid());
        }
    }
    // The top-level label must be alphabetic: this rejects IPv4 literals such as 10.0.0.1.
    let tld = labels.last().copied().unwrap_or_default();
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(invalid());
    }
    if LOCAL_SUFFIXES
        .iter()
        .any(|suffix| domain == *suffix || domain.ends_with(&format!(".{suffix}")))
    {
        return Err(KatiaError::InvalidInput(
            "los dominios locales o reservados no se pueden auditar".into(),
        ));
    }
    Ok(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_public_names_and_normalizes() {
        assert_eq!(
            normalize_domain("  Example.COM. ").ok().as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_domain("a-b.example.org").ok().as_deref(),
            Some("a-b.example.org")
        );
    }

    #[test]
    fn rejects_urls_ips_ports_and_local_names() {
        for bad in [
            "https://example.com",
            "example.com/path",
            "example.com:8443",
            "user@example.com",
            "127.0.0.1",
            "10.0.0.1",
            "localhost",
            "router.local",
            "metadata.internal",
            "-bad.example.com",
            "exa mple.com",
            "",
            "example",
            &"a".repeat(300),
        ] {
            assert!(normalize_domain(bad).is_err(), "debe rechazar {bad:?}");
        }
    }
}
