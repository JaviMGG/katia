//! URL normalization.
//!
//! Parsing is delegated to the `url` crate (WHATWG rules). The raw authority is kept separately
//! because the parser hides how an IP host was written (hex, octal, decimal) and whether it
//! carried user information, both of which matter for the deterministic checks.

use katia_core::{KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

/// Maximum accepted input length, in characters.
pub const MAX_INPUT_CHARS: usize = 4096;

/// Schemes that are not hierarchical or that KATIA must recognise even without `://`.
const EXPLICIT_SCHEMES: &[&str] = &[
    "http",
    "https",
    "ftp",
    "ws",
    "wss",
    "javascript",
    "vbscript",
    "data",
    "file",
    "mailto",
    "tel",
    "sms",
    "blob",
    "intent",
    "market",
];

/// A URL after normalization. `parsed` is the authoritative parse; the other fields are views.
#[derive(Debug, Clone)]
pub struct NormalizedUrl {
    /// Trimmed user input, before normalization. Used for character-level checks.
    pub input: String,
    /// Normalized serialization produced by the parser.
    pub url: String,
    pub parsed: Url,
    pub scheme: String,
    /// True when the user wrote no scheme and `http://` was assumed for the analysis only.
    pub scheme_assumed: bool,
    /// Host in ASCII (punycode for internationalized names), as the parser normalized it.
    pub host_ascii: Option<String>,
    /// Host in Unicode for display. Equal to `host_ascii` when there is nothing to decode.
    pub host_unicode: Option<String>,
    /// Host exactly as written in the input (no userinfo, no port, brackets removed for IPv6).
    pub raw_host: Option<String>,
    /// True when the authority contains `@` (user information before the host).
    pub has_userinfo: bool,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
}

/// Normalizes user input into a URL the checks can reason about.
///
/// Leading and trailing whitespace and wrapping quotes or angle brackets are removed. A missing
/// scheme is replaced by `http://` for parsing only; the result records that it was assumed.
pub fn normalize(input: &str) -> KatiaResult<NormalizedUrl> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(KatiaError::InvalidInput("introduce una URL".into()));
    }
    if trimmed.chars().count() > MAX_INPUT_CHARS {
        return Err(KatiaError::InvalidInput(format!(
            "la URL supera los {MAX_INPUT_CHARS} caracteres"
        )));
    }
    let cleaned = trimmed
        .trim_matches(|c: char| matches!(c, '<' | '>' | '"' | '\''))
        .trim();
    if cleaned.is_empty() {
        return Err(KatiaError::InvalidInput("introduce una URL".into()));
    }

    let (candidate, scheme_assumed) = candidate_for(cleaned);
    let parsed = Url::parse(&candidate)
        .map_err(|_| KatiaError::InvalidInput("el texto no es una URL válida".into()))?;

    let authority = raw_authority(&candidate);
    let has_userinfo = authority.is_some_and(|a| a.contains('@'));
    let raw_host = authority.and_then(raw_host_of);

    let (host_ascii, host_unicode) = match parsed.host() {
        Some(Host::Domain(domain)) => {
            let (unicode, _) = idna::domain_to_unicode(domain);
            (Some(domain.to_string()), Some(unicode))
        }
        Some(Host::Ipv4(ip)) => (Some(ip.to_string()), Some(ip.to_string())),
        Some(Host::Ipv6(ip)) => (Some(format!("[{ip}]")), Some(format!("[{ip}]"))),
        None => (None, None),
    };

    Ok(NormalizedUrl {
        input: trimmed.to_string(),
        url: parsed.to_string(),
        scheme: parsed.scheme().to_string(),
        scheme_assumed,
        host_ascii,
        host_unicode,
        raw_host,
        has_userinfo,
        port: parsed.port(),
        path: parsed.path().to_string(),
        query: parsed.query().map(str::to_string),
        parsed,
    })
}

/// Chooses the text handed to the parser and whether the scheme was assumed.
fn candidate_for(text: &str) -> (String, bool) {
    if has_explicit_scheme(text) {
        (text.to_string(), false)
    } else if text.starts_with("//") {
        (format!("http:{text}"), true)
    } else {
        (format!("http://{text}"), true)
    }
}

pub fn has_explicit_scheme(text: &str) -> bool {
    if let Some(index) = text.find("://") {
        return is_scheme(&text[..index]);
    }
    let lower = text.to_ascii_lowercase();
    EXPLICIT_SCHEMES
        .iter()
        .any(|scheme| lower.starts_with(&format!("{scheme}:")))
}

fn is_scheme(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// The authority as written: between `://` and the first `/`, `?`, `#` or `\`.
pub fn raw_authority(candidate: &str) -> Option<&str> {
    let start = candidate.find("://")? + 3;
    let rest = &candidate[start..];
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The host as written, without userinfo and port.
pub fn raw_host_of(authority: &str) -> Option<String> {
    let without_userinfo = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if let Some(stripped) = without_userinfo.strip_prefix('[') {
        let end = stripped.find(']')?;
        return Some(stripped[..end].to_string());
    }
    let host = match without_userinfo.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => without_userinfo,
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Serializable view of a normalized URL, used in stored details and in the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UrlView {
    pub url: String,
    pub scheme: String,
    pub scheme_assumed: bool,
    pub host_ascii: Option<String>,
    pub host_unicode: Option<String>,
    pub registrable_domain: Option<String>,
    pub subdomains: Vec<String>,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
}

impl UrlView {
    pub fn from_normalized(normalized: &NormalizedUrl) -> Self {
        let registrable = normalized
            .host_ascii
            .as_deref()
            .and_then(crate::host::registrable_domain);
        let subdomains = match (&normalized.host_ascii, &registrable) {
            (Some(host), Some(reg)) => host
                .strip_suffix(reg.as_str())
                .map(|prefix| prefix.trim_end_matches('.'))
                .filter(|prefix| !prefix.is_empty())
                .map(|prefix| prefix.split('.').map(str::to_string).collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        Self {
            url: normalized.url.clone(),
            scheme: normalized.scheme.clone(),
            scheme_assumed: normalized.scheme_assumed,
            host_ascii: normalized.host_ascii.clone(),
            host_unicode: normalized.host_unicode.clone(),
            registrable_domain: registrable,
            subdomains,
            port: normalized.port,
            path: normalized.path.clone(),
            query: normalized.query.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_http_when_scheme_is_missing_and_lowercases_host() {
        let n = normalize("  EXAMPLE.com/Login  ").expect("parses");
        assert!(n.scheme_assumed);
        assert_eq!(n.scheme, "http");
        assert_eq!(n.host_ascii.as_deref(), Some("example.com"));
        assert_eq!(n.path, "/Login");
    }

    #[test]
    fn keeps_explicit_scheme_and_strips_wrapping_brackets() {
        let n = normalize("<https://Example.org/a?b=1>").expect("parses");
        assert!(!n.scheme_assumed);
        assert_eq!(n.scheme, "https");
        assert_eq!(n.query.as_deref(), Some("b=1"));
    }

    #[test]
    fn converts_idn_to_punycode_and_back_for_display() {
        let n = normalize("https://bücher.example/").expect("parses");
        assert_eq!(n.host_ascii.as_deref(), Some("xn--bcher-kva.example"));
        assert_eq!(n.host_unicode.as_deref(), Some("bücher.example"));
    }

    #[test]
    fn detects_userinfo_and_keeps_raw_host() {
        let n = normalize("https://www.paypal.com@evil.example/login").expect("parses");
        assert!(n.has_userinfo);
        assert_eq!(n.host_ascii.as_deref(), Some("evil.example"));
        assert_eq!(n.raw_host.as_deref(), Some("evil.example"));
    }

    #[test]
    fn raw_host_handles_port_and_ipv6_brackets() {
        assert_eq!(
            raw_host_of("user:pw@host.example:8443").as_deref(),
            Some("host.example")
        );
        assert_eq!(raw_host_of("[::1]:8080").as_deref(), Some("::1"));
        assert_eq!(raw_host_of(""), None);
    }

    #[test]
    fn rejects_empty_and_oversized_input() {
        assert!(matches!(normalize("   "), Err(KatiaError::InvalidInput(_))));
        let long = "a".repeat(MAX_INPUT_CHARS + 1);
        assert!(matches!(normalize(&long), Err(KatiaError::InvalidInput(_))));
    }

    #[test]
    fn non_hierarchical_schemes_have_no_host() {
        let n = normalize("javascript:alert(1)").expect("parses");
        assert_eq!(n.scheme, "javascript");
        assert!(n.host_ascii.is_none());
        assert!(!n.scheme_assumed);
    }

    #[test]
    fn host_with_port_without_scheme_is_not_mistaken_for_scheme() {
        let n = normalize("example.com:8080/x").expect("parses");
        assert_eq!(n.scheme, "http");
        assert_eq!(n.port, Some(8080));
    }

    #[test]
    fn subdomains_are_split_from_registrable_domain() {
        let n = normalize("https://a.b.shop.example.co.uk/").expect("parses");
        let view = UrlView::from_normalized(&n);
        assert_eq!(view.registrable_domain.as_deref(), Some("example.co.uk"));
        assert_eq!(view.subdomains, vec!["a", "b", "shop"]);
    }
}
