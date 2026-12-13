//! Persisted configuration of a source (`intelligence_sources` row) and its typed settings.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Source-specific settings stored in `settings_json`. Unknown fields are ignored.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceSettings {
    /// generic_http: header name that carries the API key (the key itself is in the keyring).
    pub auth_header: Option<String>,
    /// generic_http: RFC 6901 JSON pointer whose boolean value says whether the indicator is listed.
    pub listed_pointer: Option<String>,
}

/// One configured source as stored. Built-in sources without a row are treated as defaults.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceRow {
    pub id: String,
    pub enabled: bool,
    /// generic_http only: URL template with a `{value}` placeholder. Never holds credentials.
    pub base_url: Option<String>,
    /// Keyring entry name (`integration/<id>`), never the key.
    pub secret_ref: Option<String>,
    pub settings: SourceSettings,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_error_code: Option<String>,
    pub updated_at: DateTime<Utc>,
}

impl SourceRow {
    /// Default row for a source that was never configured: disabled, nothing stored.
    pub fn default_for(id: &str) -> Self {
        Self {
            id: id.to_string(),
            enabled: false,
            base_url: None,
            secret_ref: None,
            settings: SourceSettings::default(),
            last_sync_at: None,
            last_error_code: None,
            updated_at: Utc::now(),
        }
    }
}
