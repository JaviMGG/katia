//! Configurable redaction of sensitive values before text leaves the machine.
//!
//! Token-based: text is split on whitespace and common delimiters; each token is classified.
//! Delimiters are copied unchanged, so JSON and prose keep their shape. This is a best-effort
//! filter, not a guarantee: the transmission preview shows the exact result before sending.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Which categories to redact. API-key-looking tokens (`sk-...`) are always redacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RedactionOptions {
    pub emails: bool,
    pub ip_addresses: bool,
    pub file_paths: bool,
    pub hashes: bool,
}

impl Default for RedactionOptions {
    fn default() -> Self {
        Self {
            emails: true,
            ip_addresses: true,
            file_paths: true,
            hashes: false,
        }
    }
}

/// Counts of replacements made. Never contains the replaced values.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RedactionReport {
    pub emails: u32,
    pub ip_addresses: u32,
    pub file_paths: u32,
    pub hashes: u32,
    pub api_keys: u32,
}

impl RedactionReport {
    pub fn total(&self) -> u32 {
        self.emails + self.ip_addresses + self.file_paths + self.hashes + self.api_keys
    }

    fn add(&mut self, other: &RedactionReport) {
        self.emails += other.emails;
        self.ip_addresses += other.ip_addresses;
        self.file_paths += other.file_paths;
        self.hashes += other.hashes;
        self.api_keys += other.api_keys;
    }
}

/// Redacts `text`, returning the new text and the counts.
pub fn redact(text: &str, options: &RedactionOptions) -> (String, RedactionReport) {
    let mut report = RedactionReport::default();
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    for ch in text.chars() {
        if is_delimiter(ch) {
            flush(&mut token, &mut out, options, &mut report);
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    flush(&mut token, &mut out, options, &mut report);
    (out, report)
}

/// Redacts several texts and merges the counts.
pub fn redact_all<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    options: &RedactionOptions,
) -> (Vec<String>, RedactionReport) {
    let mut total = RedactionReport::default();
    let mut out = Vec::new();
    for text in texts {
        let (redacted, report) = redact(text, options);
        total.add(&report);
        out.push(redacted);
    }
    (out, total)
}

fn is_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '='
        )
}

fn flush(
    token: &mut String,
    out: &mut String,
    options: &RedactionOptions,
    report: &mut RedactionReport,
) {
    if token.is_empty() {
        return;
    }
    match classify(token, options) {
        Some((replacement, category)) => {
            let edge = |c: char| matches!(c, '.' | ':' | '!' | '?' | '*');
            let start = token.len() - token.trim_start_matches(edge).len();
            let core_end = token.trim_end_matches(edge).len();
            out.push_str(&token[..start]);
            out.push_str(&replacement);
            out.push_str(&token[core_end.max(start)..]);
            match category {
                Category::Email => report.emails += 1,
                Category::Ip => report.ip_addresses += 1,
                Category::Path => report.file_paths += 1,
                Category::Hash => report.hashes += 1,
                Category::ApiKey => report.api_keys += 1,
            }
        }
        None => out.push_str(token),
    }
    token.clear();
}

#[derive(Clone, Copy)]
enum Category {
    Email,
    Ip,
    Path,
    Hash,
    ApiKey,
}

/// Returns the replacement text and category for a token, or `None` to keep it.
fn classify(token: &str, options: &RedactionOptions) -> Option<(String, Category)> {
    let edge = |c: char| matches!(c, '.' | ':' | '!' | '?' | '*');
    let core = token.trim_start_matches(edge).trim_end_matches(edge);
    if core.is_empty() || core.contains("://") {
        return None;
    }
    if core.starts_with("sk-") && core.len() >= 20 {
        return Some(("[CLAVE]".into(), Category::ApiKey));
    }
    if options.emails && is_email(core) {
        return Some(("[CORREO]".into(), Category::Email));
    }
    if options.ip_addresses {
        if core.parse::<Ipv4Addr>().is_ok() || core.parse::<Ipv6Addr>().is_ok() {
            return Some(("[IP]".into(), Category::Ip));
        }
        // IPv4 with a port, e.g. 10.0.0.1:443
        if let Some((host, port)) = core.rsplit_once(':')
            && host.parse::<Ipv4Addr>().is_ok()
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            return Some((format!("[IP]:{port}"), Category::Ip));
        }
    }
    if options.file_paths && is_path(core) {
        return Some(("[RUTA]".into(), Category::Path));
    }
    if options.hashes && is_hash(core) {
        return Some(("[HASH]".into(), Category::Hash));
    }
    None
}

fn is_email(core: &str) -> bool {
    match core.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !domain.contains('@')
                && !domain.contains('/')
        }
        None => false,
    }
}

fn is_path(core: &str) -> bool {
    let bytes = core.as_bytes();
    if core.starts_with("~/") {
        return true;
    }
    if core.starts_with('/') {
        return core.len() > 1;
    }
    if core.starts_with("\\\\") {
        return true;
    }
    bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

fn is_hash(core: &str) -> bool {
    matches!(core.len(), 32 | 40 | 64) && core.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_default_categories_and_keeps_prose() {
        let text =
            "Contacto juan.perez@example.com desde 192.168.1.20:443 en /home/javier/docs/a.txt";
        let (out, report) = redact(text, &RedactionOptions::default());
        assert_eq!(out, "Contacto [CORREO] desde [IP]:443 en [RUTA]");
        assert_eq!(report.emails, 1);
        assert_eq!(report.ip_addresses, 1);
        assert_eq!(report.file_paths, 1);
    }

    #[test]
    fn hashes_are_optional() {
        let hash = "d41d8cd98f00b204e9800998ecf8427e";
        let (kept, _) = redact(hash, &RedactionOptions::default());
        assert_eq!(kept, hash);
        let options = RedactionOptions {
            hashes: true,
            ..RedactionOptions::default()
        };
        let (out, report) = redact(hash, &options);
        assert_eq!(out, "[HASH]");
        assert_eq!(report.hashes, 1);
    }

    #[test]
    fn json_shape_is_preserved() {
        let text = r#"{"path":"/home/x/a.exe","ip":"8.8.8.8"}"#;
        let (out, _) = redact(text, &RedactionOptions::default());
        assert_eq!(out, r#"{"path":"[RUTA]","ip":"[IP]"}"#);
    }

    #[test]
    fn api_key_like_tokens_are_always_redacted() {
        let text = "clave sk-abcdefghijklmnopqrstuvwx";
        let (out, report) = redact(
            text,
            &RedactionOptions {
                emails: false,
                ip_addresses: false,
                file_paths: false,
                hashes: false,
            },
        );
        assert_eq!(out, "clave [CLAVE]");
        assert_eq!(report.api_keys, 1);
    }

    #[test]
    fn urls_and_times_are_not_touched() {
        let text = "visita https://example.com/a 12:30 y 1.2.3";
        let (out, report) = redact(text, &RedactionOptions::default());
        assert_eq!(out, text);
        assert_eq!(report.total(), 0);
    }
}
