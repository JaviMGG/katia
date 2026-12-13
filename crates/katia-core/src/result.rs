//! Shared result model. EVERY analysis tool returns an [`AnalysisResult`].
//!
//! Mirrored manually in `frontend/src/types/result.ts`. When you change a field
//! here, update that file in the same change.
//!
//! Semantics that tools must respect:
//! - [`Verdict::NoKnownDetections`] means "no source/heuristic flagged it". It never means "safe".
//! - [`Verdict::NotAnalyzed`] means the check did not run (missing input, unavailable engine).
//! - [`Verdict::Unknown`] means the outcome cannot be determined (e.g. source error).
//! - [`Confidence::AiInterpretation`] marks AI output; it must never be presented as a detection.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Verdict of an analysis. Five distinct states, never collapsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Confirmed as malicious by a source or engine.
    MaliciousConfirmed,
    /// Suspicious according to deterministic heuristics; not confirmed.
    SuspiciousHeuristic,
    /// No known detections. This does NOT mean the item is safe.
    NoKnownDetections,
    /// The analysis was not performed.
    NotAnalyzed,
    /// The outcome could not be determined.
    Unknown,
}

/// Orientative risk level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

/// How an indicator or verdict was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Confirmed by a source or a verifiable engine result.
    Confirmed,
    /// Deterministic heuristic signal.
    Heuristic,
    /// Interpretation produced by an AI model. Not a verified detection.
    AiInterpretation,
}

/// A single finding worth showing to the user.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Indicator {
    pub id: String,
    /// Free-form, stable kind identifier (e.g. `ip_as_hostname`).
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub severity: RiskLevel,
    pub confidence: Confidence,
    pub evidence: Vec<Evidence>,
}

/// A labelled piece of evidence supporting a finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub label: String,
    pub value: String,
    /// Where the value came from (e.g. `local:url_parser`, `source:urlhaus`).
    pub source: String,
}

/// State of an external or local source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Connected,
    Disconnected,
    Error,
    NotConfigured,
    Offline,
}

/// Status of a source used by an analysis. Distinguishes "no data" from "source failed".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceStatus {
    pub source: String,
    pub state: SourceState,
    pub last_sync: Option<DateTime<Utc>>,
    /// Known limits (rate, quota, data age), human readable.
    pub limits: Option<String>,
    /// Applicable usage terms, human readable.
    pub terms: Option<String>,
}

/// Full output of an analysis tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub tool: String,
    pub summary: String,
    pub risk: RiskLevel,
    pub verdict: Verdict,
    pub indicators: Vec<Indicator>,
    pub evidence: Vec<Evidence>,
    pub sources: Vec<SourceStatus>,
    pub analyzed_at: DateTime<Utc>,
    pub limitations: Vec<String>,
    pub recommendations: Vec<String>,
}

impl AnalysisResult {
    /// Creates an empty result stamped with the current time.
    /// Defaults: verdict `NotAnalyzed`, risk `Unknown`. Tools must set them explicitly.
    pub fn new(tool: impl Into<String>, summary: impl Into<String>) -> Self {
        Self {
            tool: tool.into(),
            summary: summary.into(),
            risk: RiskLevel::Unknown,
            verdict: Verdict::NotAnalyzed,
            indicators: Vec::new(),
            evidence: Vec::new(),
            sources: Vec::new(),
            analyzed_at: Utc::now(),
            limitations: Vec::new(),
            recommendations: Vec::new(),
        }
    }
}
