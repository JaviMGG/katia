//! Data model of the Web Security Auditor. Serialized to the frontend as snake_case JSON.

use chrono::{DateTime, Utc};
use katia_core::result::Verdict;
use katia_core::result::{AnalysisResult, Confidence, Evidence, RiskLevel};
use serde::{Deserialize, Serialize};

/// Outcome of a single check. `Error` means the check could not be evaluated (never "safe").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Matches the expected configuration.
    Pass,
    /// Weak or incomplete configuration (heuristic).
    Warning,
    /// Clear problem observed (e.g. certificate expired, TLS verification failed).
    Fail,
    /// Observation without a judgement (e.g. optional resource not published).
    Info,
    /// The check could not be run or evaluated.
    Error,
}

/// One row of the audit: what was checked, what was observed, and what to do about it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {
    /// Stable identifier, e.g. `hsts`.
    pub id: String,
    /// Group label, e.g. `tls`, `http`, `cookies`, `dns`.
    pub category: String,
    pub title: String,
    pub status: CheckStatus,
    /// Severity of the finding. `None` when the check passed or produced no finding.
    pub severity: Option<RiskLevel>,
    /// `Confirmed` for directly observed facts (handshake, records); `Heuristic` for policy judgements.
    pub confidence: Confidence,
    pub detail: String,
    pub evidence: Vec<Evidence>,
    pub recommendation: Option<String>,
    /// Plain-text technical references. Never opened automatically.
    pub references: Vec<String>,
}

/// Full audit output: the common result plus the per-check breakdown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebAuditReport {
    pub audit_id: String,
    pub domain: String,
    pub checked_at: DateTime<Utc>,
    pub checks: Vec<CheckResult>,
    pub result: AnalysisResult,
}

/// A domain the user has confirmed they control or are authorized to audit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthorizedDomain {
    pub domain: String,
    pub confirmed_at: DateTime<Utc>,
    /// Version of the authorization statement the user accepted.
    pub confirmation_version: String,
}

/// Row of the audit history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditSummary {
    pub audit_id: String,
    pub domain: String,
    pub checked_at: DateTime<Utc>,
    pub verdict: Verdict,
    pub risk: RiskLevel,
}

/// Ranks risk levels so the highest one can be selected.
pub fn risk_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Unknown => 0,
        RiskLevel::Low => 1,
        RiskLevel::Medium => 2,
        RiskLevel::High => 3,
        RiskLevel::Critical => 4,
    }
}
