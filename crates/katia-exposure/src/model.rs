//! Data types of the exposure module, serialized to the frontend (camelCase is NOT used: snake_case
//! like the rest of KATIA). Raw emails never appear here; only masked values.

use chrono::{DateTime, Utc};
use katia_core::{AnalysisResult, KatiaError, KatiaResult, RiskLevel, Verdict};
use serde::{Deserialize, Serialize};

pub const TOOL_EMAIL: &str = "exposure_email_check";
pub const TOOL_DOMAIN_DNS: &str = "exposure_domain_dns_check";
pub const TOOL_DOMAIN_OWNERSHIP: &str = "exposure_domain_ownership_check";
pub const TOOL_DOMAIN_BREACH: &str = "exposure_domain_breach_check";

/// Kind of exposure check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    /// Breach listings for an email address through an authorized provider.
    Email,
    /// Public DNS configuration of a domain (SPF, DMARC). No ownership needed.
    DomainDns,
    /// DNS TXT proof of domain ownership.
    DomainOwnership,
    /// Breach listings for a domain through an authorized provider. Requires verified ownership.
    DomainBreach,
}

impl CheckKind {
    pub fn as_db(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::DomainDns => "domain_dns",
            Self::DomainOwnership => "domain_ownership",
            Self::DomainBreach => "domain_breach",
        }
    }

    pub fn from_db(text: &str) -> KatiaResult<Self> {
        match text {
            "email" => Ok(Self::Email),
            "domain_dns" => Ok(Self::DomainDns),
            "domain_ownership" => Ok(Self::DomainOwnership),
            "domain_breach" => Ok(Self::DomainBreach),
            _ => Err(KatiaError::Storage("tipo de comprobación no válido".into())),
        }
    }

    pub fn tool_name(self) -> &'static str {
        match self {
            Self::Email => TOOL_EMAIL,
            Self::DomainDns => TOOL_DOMAIN_DNS,
            Self::DomainOwnership => TOOL_DOMAIN_OWNERSHIP,
            Self::DomainBreach => TOOL_DOMAIN_BREACH,
        }
    }

    /// Whether the check sends the target to a provider or a DNS resolver.
    pub fn is_domain(self) -> bool {
        !matches!(self, Self::Email)
    }
}

/// Input of a check, as sent by the frontend. The value is validated and normalized in the backend.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct CheckInput {
    pub kind: CheckKind,
    pub value: String,
    /// Provider used by `email` and `domain_breach` checks. Ignored by DNS checks.
    pub provider_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PreviewField {
    pub name: String,
    /// Exactly what is sent. Emails are masked here; the full value is only sent on confirmation.
    pub value: String,
    pub purpose: String,
}

/// Preview shown BEFORE any transmission. The user confirms with `run_check` or cancels.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CheckPreview {
    pub preview_id: String,
    pub kind: CheckKind,
    pub target_display: String,
    pub provider_label: Option<String>,
    /// Where the data goes: provider host or the system DNS resolvers.
    pub destination: String,
    pub fields: Vec<PreviewField>,
    pub offline: bool,
    pub notes: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

/// Row of the history.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CheckSummary {
    pub id: String,
    pub kind: CheckKind,
    pub target_display: String,
    pub provider_label: Option<String>,
    pub verdict: Verdict,
    pub risk: RiskLevel,
    pub from_cache: bool,
    /// When the provider data was fetched. Set for cached data; always show its age.
    pub data_fetched_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertItem {
    pub id: String,
    pub title: String,
}

/// Raised when a check shows results absent from the previous comparable check.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExposureAlert {
    pub id: String,
    pub check_id: String,
    pub previous_check_id: String,
    pub target_display: String,
    pub new_items: Vec<AlertItem>,
    pub created_at: DateTime<Utc>,
    pub acknowledged: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExposureReport {
    pub check: CheckSummary,
    pub result: AnalysisResult,
    pub new_alerts: Vec<ExposureAlert>,
}

/// DNS TXT challenge the user must publish to prove control of a domain.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OwnershipChallenge {
    pub domain: String,
    pub record_name: String,
    pub record_value: String,
    pub expires_at: DateTime<Utc>,
    pub instructions: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// Have I Been Pwned API v3 (fixed endpoint, API key required).
    Hibp,
    /// User-configured HTTPS JSON endpoint. The user asserts authorization to use it.
    GenericHttp,
}

impl ProviderKind {
    pub fn as_db(self) -> &'static str {
        match self {
            Self::Hibp => "hibp",
            Self::GenericHttp => "generic_http",
        }
    }

    pub fn from_db(text: &str) -> KatiaResult<Self> {
        match text {
            "hibp" => Ok(Self::Hibp),
            "generic_http" => Ok(Self::GenericHttp),
            _ => Err(KatiaError::Storage("tipo de proveedor no válido".into())),
        }
    }
}

/// Provider as shown to the frontend. Never contains the API key.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProviderView {
    pub id: String,
    pub kind: ProviderKind,
    pub label: String,
    pub base_url: Option<String>,
    pub enabled: bool,
    pub has_api_key: bool,
    pub authorization_confirmed: bool,
    pub created_at: DateTime<Utc>,
}

/// Provider configuration sent by the frontend. `api_key` is write-only: it goes straight to the
/// OS keyring and is never returned or stored in the database.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ProviderInput {
    pub id: Option<String>,
    pub kind: ProviderKind,
    pub label: String,
    pub base_url: Option<String>,
    pub enabled: bool,
    pub authorization_confirmed: bool,
    pub api_key: Option<String>,
    #[serde(default)]
    pub clear_api_key: bool,
    pub generic: Option<crate::generic::GenericHttpConfig>,
}
