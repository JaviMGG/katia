//! Domain model. Serialized to the frontend and to exports with snake_case names.
//!
//! Mirrored by hand in `frontend/src/types/incidents.ts`. Change both in the same change.

use chrono::{DateTime, Utc};
use katia_core::result::{AnalysisResult, Confidence, RiskLevel, Verdict};
use katia_core::{KatiaError, KatiaResult};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Lifecycle state of a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    Open,
    Investigating,
    Contained,
    Resolved,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Phishing,
    Malware,
    AccountCompromise,
    DataLeak,
    Fraud,
    Intrusion,
    VulnerabilityExploitation,
    Other,
}

/// Kind of evidence. `File` and `Screenshot` are created by import; the rest are manual.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    File,
    Screenshot,
    Hash,
    Domain,
    Url,
    Ip,
    AnalysisResult,
    Note,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgorithm {
    Sha256,
    Sha1,
    Md5,
}

/// Entity kinds that can take part in a relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Domain,
    Ip,
    File,
    Hash,
    Url,
    /// Value is the id of a timeline entry of the same case.
    Event,
    /// Value is the identifier of a case (`INC-...`).
    Case,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationKind {
    RelatedTo,
    ResolvesTo,
    CommunicatesWith,
    DownloadedFrom,
    Contains,
    DerivedFrom,
    SameActor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Json,
    IndicatorsCsv,
    TimelineCsv,
    InventoryCsv,
    HtmlReport,
}

/// A soft removal. Removed items stay visible in the case with their reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Removal {
    pub at: DateTime<Utc>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentCase {
    pub id: Uuid,
    /// Generated unique identifier, e.g. `INC-20261213-A1B2C3`.
    pub identifier: String,
    pub name: String,
    pub description: String,
    /// Opening date, `YYYY-MM-DD`.
    pub opened_on: String,
    pub status: CaseStatus,
    pub priority: Priority,
    pub category: Category,
    pub observations: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseSummary {
    pub id: Uuid,
    pub identifier: String,
    pub name: String,
    pub status: CaseStatus,
    pub priority: Priority,
    pub category: Category,
    pub opened_on: String,
    pub updated_at: DateTime<Utc>,
    pub evidence_count: u32,
    pub timeline_count: u32,
}

/// One evidence item. Integrity fields are immutable once imported.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub id: Uuid,
    pub case_id: Uuid,
    /// Human-readable unique reference, e.g. `EV-0123456789AB`.
    pub reference: String,
    pub kind: EvidenceKind,
    pub label: String,
    /// Indicator value (domain, IP, URL, hash) or the original file name. Never a path.
    pub value: Option<String>,
    pub hash_algorithm: Option<HashAlgorithm>,
    /// SHA-256 of the file content, computed at import (files and screenshots).
    pub sha256: Option<String>,
    pub file_size: Option<u64>,
    pub media_type: Option<String>,
    /// Whether a verified copy exists in the case vault.
    pub stored_copy: bool,
    pub origin: String,
    pub source_module: Option<String>,
    pub verdict: Option<Verdict>,
    pub risk: Option<RiskLevel>,
    pub result: Option<AnalysisResult>,
    pub notes: String,
    pub imported_at: DateTime<Utc>,
    pub removed: Option<Removal>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub id: Uuid,
    pub case_id: Uuid,
    /// Event time, stored and exported in UTC.
    pub occurred_at: DateTime<Utc>,
    pub event: String,
    pub evidence_id: Option<Uuid>,
    pub author: String,
    pub source: String,
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub removed: Option<Removal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EntityRef {
    pub kind: EntityKind,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Relation {
    pub id: Uuid,
    pub case_id: Uuid,
    pub from: EntityRef,
    pub to: EntityRef,
    pub relation: RelationKind,
    pub note: String,
    pub created_at: DateTime<Utc>,
    pub removed: Option<Removal>,
}

/// An indicator associated with the case, derived from evidence.
/// Manual indicators have no `confidence`; indicators from analysis results carry the
/// confidence and verdict reported by the module (never upgraded here).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndicatorRecord {
    pub evidence_reference: String,
    /// `domain`, `ip`, `url`, `hash`, `file`, or the indicator kind of an analysis result.
    pub indicator_type: String,
    pub value: String,
    pub description: String,
    pub source: String,
    pub severity: Option<RiskLevel>,
    pub confidence: Option<Confidence>,
    pub verdict: Option<Verdict>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeRecord {
    pub id: Uuid,
    /// `case`, `evidence`, `timeline` or `relation`.
    pub entity_kind: String,
    pub entity_id: Uuid,
    /// `created`, `updated` or `removed`.
    pub action: String,
    pub field: Option<String>,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub actor: String,
    pub changed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseDetail {
    pub case: IncidentCase,
    pub evidence: Vec<EvidenceItem>,
    pub timeline: Vec<TimelineEntry>,
    pub relations: Vec<Relation>,
    pub indicators: Vec<IndicatorRecord>,
    pub history: Vec<ChangeRecord>,
}

// ---- Inputs --------------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct NewCase {
    pub name: String,
    pub description: Option<String>,
    pub opened_on: Option<String>,
    pub status: Option<CaseStatus>,
    pub priority: Priority,
    pub category: Category,
    pub observations: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CasePatch {
    pub name: Option<String>,
    pub description: Option<String>,
    pub status: Option<CaseStatus>,
    pub priority: Option<Priority>,
    pub category: Option<Category>,
    pub observations: Option<String>,
}

/// Manual evidence: hash, domain, URL, IP or technical note.
#[derive(Debug, Clone, Deserialize)]
pub struct NewEvidence {
    pub kind: EvidenceKind,
    pub label: String,
    /// Required for hash, domain, url and ip. Not used for notes.
    pub value: Option<String>,
    pub origin: Option<String>,
    /// Note body for `note`; optional free text otherwise.
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct EvidencePatch {
    pub label: Option<String>,
    pub origin: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NewTimelineEntry {
    /// `YYYY-MM-DDTHH:MM[:SS]`, optionally with offset (RFC 3339). Without offset it is UTC.
    pub occurred_at: String,
    pub event: String,
    pub evidence_id: Option<Uuid>,
    pub author: String,
    pub source: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TimelinePatch {
    pub occurred_at: Option<String>,
    pub event: Option<String>,
    pub evidence_id: Option<Uuid>,
    /// Set to true to unlink the evidence. Takes precedence over `evidence_id`.
    pub clear_evidence: Option<bool>,
    pub author: Option<String>,
    pub source: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NewRelation {
    pub from: EntityRef,
    pub to: EntityRef,
    pub relation: RelationKind,
    pub note: Option<String>,
}

/// Result of an export: the content is written by the caller to a location the user chose.
#[derive(Debug, Clone, PartialEq)]
pub struct ExportArtifact {
    pub file_name: String,
    pub media_type: &'static str,
    pub content: String,
}

// ---- Text helpers for SQL columns -----------------------------------------------------------

/// Serializes a snake_case enum to the text stored in SQLite.
pub(crate) fn to_text<T: Serialize>(value: &T) -> KatiaResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(KatiaError::Internal("serialización de enumeración".into())),
    }
}

/// Parses a snake_case enum from SQLite text.
pub(crate) fn from_text<T: DeserializeOwned>(text: &str) -> KatiaResult<T> {
    serde_json::from_value(serde_json::Value::String(text.to_string()))
        .map_err(|_| KatiaError::Storage("valor almacenado no válido".into()))
}
