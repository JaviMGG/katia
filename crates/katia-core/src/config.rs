//! Application settings. Persisted as one JSON document in the `settings` table.

use serde::{Deserialize, Serialize};

use crate::error::{KatiaError, KatiaResult};

/// Upper bound for retention, in days (10 years).
pub const MAX_RETENTION_DAYS: u32 = 3650;
/// Upper bound for the per-file size limit, in MiB.
pub const MAX_FILE_SIZE_MB: u32 = 2048;

/// User-configurable settings. Unknown fields are ignored and missing fields take defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    /// Days to keep analysis history and cached data before purge.
    pub retention_days: u32,
    /// When true, no network request is made by any tool.
    pub offline_mode: bool,
    /// Master switch for AI features. When false, KATIA works fully without AI.
    pub ai_enabled: bool,
    /// Identifier of the default AI provider configuration, if any.
    pub default_ai_provider: Option<String>,
    /// Redact sensitive values before sending content to an external provider.
    pub redaction_enabled: bool,
    /// Require explicit confirmation before any data leaves the machine.
    pub confirm_external_transmission: bool,
    /// Domains the user has confirmed control of or authorization for (Web Security Auditor).
    pub authorized_domains: Vec<String>,
    /// Maximum size of a file accepted for local inspection, in MiB.
    pub max_file_size_mb: u32,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            retention_days: 90,
            offline_mode: false,
            ai_enabled: false,
            default_ai_provider: None,
            redaction_enabled: true,
            confirm_external_transmission: true,
            authorized_domains: Vec::new(),
            max_file_size_mb: 100,
        }
    }
}

impl AppSettings {
    /// Validates ranges and normalizes authorized domains (trimmed, lowercase, de-duplicated).
    /// Returns the normalized settings.
    pub fn validated(mut self) -> KatiaResult<Self> {
        if self.retention_days == 0 || self.retention_days > MAX_RETENTION_DAYS {
            return Err(KatiaError::Config(format!(
                "retention_days debe estar entre 1 y {MAX_RETENTION_DAYS}"
            )));
        }
        if self.max_file_size_mb == 0 || self.max_file_size_mb > MAX_FILE_SIZE_MB {
            return Err(KatiaError::Config(format!(
                "max_file_size_mb debe estar entre 1 y {MAX_FILE_SIZE_MB}"
            )));
        }
        let mut domains: Vec<String> = self
            .authorized_domains
            .iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        domains.sort();
        domains.dedup();
        for domain in &domains {
            if !is_plausible_domain(domain) {
                return Err(KatiaError::Config(
                    "authorized_domains contiene un dominio no válido".to_string(),
                ));
            }
        }
        self.authorized_domains = domains;
        if self
            .default_ai_provider
            .as_deref()
            .is_some_and(|p| p.trim().is_empty())
        {
            self.default_ai_provider = None;
        }
        Ok(self)
    }

    /// Maximum accepted file size in bytes.
    pub fn max_file_bytes(&self) -> u64 {
        u64::from(self.max_file_size_mb) * 1024 * 1024
    }
}

/// Syntactic check for a DNS name (letters, digits and hyphens; rejects IP literals).
fn is_plausible_domain(domain: &str) -> bool {
    if domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    // A dotted-decimal IP literal has an all-numeric last label; a real TLD never does.
    let tld_has_letter = domain
        .rsplit('.')
        .next()
        .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()));
    tld_has_letter
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        assert!(AppSettings::default().validated().is_ok());
    }

    #[test]
    fn domains_are_normalized() {
        let settings = AppSettings {
            authorized_domains: vec![" Example.COM. ".into(), "example.com".into(), "".into()],
            ..AppSettings::default()
        }
        .validated()
        .expect("settings are valid");
        assert_eq!(settings.authorized_domains, vec!["example.com".to_string()]);
    }

    #[test]
    fn ip_literal_is_rejected_as_domain() {
        let result = AppSettings {
            authorized_domains: vec!["127.0.0.1".into()],
            ..AppSettings::default()
        }
        .validated();
        assert!(result.is_err());
    }

    #[test]
    fn out_of_range_retention_is_rejected() {
        let result = AppSettings {
            retention_days: 0,
            ..AppSettings::default()
        }
        .validated();
        assert!(result.is_err());
    }
}
