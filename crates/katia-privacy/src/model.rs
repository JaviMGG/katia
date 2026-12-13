//! Data model shared by the inspector, the cleaner and the Tauri command layer.
//!
//! Values in [`PrivacyFinding::value`] are the raw metadata values. They are only sent to the
//! frontend for local reveal. [`PrivacyFinding::masked_value`] is what the UI shows by default
//! and what is persisted in the history.

use katia_core::result::{Confidence, RiskLevel};
use serde::{Deserialize, Serialize};

/// Format recognised by magic bytes (never by extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileFormat {
    Jpeg,
    Png,
    Tiff,
    Heif,
    Pdf,
    Ooxml,
    Unsupported,
}

impl FileFormat {
    /// Human-readable name (Spanish UI).
    pub fn label(self) -> &'static str {
        match self {
            Self::Jpeg => "JPEG",
            Self::Png => "PNG",
            Self::Tiff => "TIFF",
            Self::Heif => "HEIF/HEIC/AVIF",
            Self::Pdf => "PDF",
            Self::Ooxml => "Office Open XML (docx, xlsx, pptx)",
            Self::Unsupported => "Formato no compatible",
        }
    }

    /// Whether KATIA can produce a clean copy for this format.
    pub fn cleanable(self) -> bool {
        matches!(self, Self::Jpeg | Self::Png)
    }

    /// Extension used for the suggested name of a clean copy. `None` when cleaning is not offered.
    pub fn clean_extension(self) -> Option<&'static str> {
        match self {
            Self::Jpeg => Some("jpg"),
            Self::Png => Some("png"),
            _ => None,
        }
    }
}

/// Family of a finding. Drives the grouping in the UI and in the result indicators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingGroup {
    /// Geolocation (EXIF GPS tags, XMP GPS properties).
    Gps,
    /// Camera, device, software and capture data (EXIF IFDs).
    Exif,
    /// XMP packet properties.
    Xmp,
    /// PNG text chunks (tEXt, zTXt, iTXt) and eXIf chunks.
    TextChunk,
    /// Photoshop/IPTC data in JPEG APP13.
    Iptc,
    /// JPEG comment segments.
    Comment,
    /// Document properties (PDF Info, OOXML docProps).
    Document,
    /// Local usernames and paths found in metadata text.
    Path,
    /// Email addresses found in metadata text.
    Email,
    /// Telephone numbers found in metadata text.
    Phone,
    /// Country-format identifiers found in metadata text (heuristic).
    PersonalId,
}

/// One item shown in the findings table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrivacyFinding {
    pub id: String,
    pub group: FindingGroup,
    /// Name of the field (EXIF tag, XMP property, PDF key, pattern name).
    pub field: String,
    /// Raw value. Local reveal only; never persisted and never sent to providers.
    pub value: String,
    pub masked_value: String,
    /// Where the value was found, e.g. `JPEG APP1 (EXIF) / IFD0`.
    pub location: String,
    pub confidence: Confidence,
    pub severity: RiskLevel,
    /// Pattern name for heuristic matches (e.g. `email`, `es_dni`). `None` for presence findings.
    pub pattern: Option<String>,
}

/// One segment or chunk that a clean copy will omit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalItem {
    /// Stable kind: `jpeg_app1_exif`, `jpeg_app1_xmp`, `jpeg_app13`, `jpeg_comment`,
    /// `jpeg_trailing_data`, `png_text`, `png_exif`, `png_trailing_data`.
    pub kind: String,
    pub label: String,
    pub location: String,
    pub bytes: u64,
}

/// Plan of what a clean copy removes. Built before any write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanPlan {
    pub supported: bool,
    /// Why cleaning is not available (format, incomplete structure, ...).
    pub reason: Option<String>,
    pub removals: Vec<RemovalItem>,
    pub removed_bytes: u64,
}

impl CleanPlan {
    pub fn unsupported(reason: impl Into<String>) -> Self {
        Self {
            supported: false,
            reason: Some(reason.into()),
            removals: Vec::new(),
            removed_bytes: 0,
        }
    }

    pub fn from_removals(removals: Vec<RemovalItem>) -> Self {
        let removed_bytes = removals.iter().map(|item| item.bytes).sum();
        Self {
            supported: true,
            reason: None,
            removals,
            removed_bytes,
        }
    }
}

/// Output of [`crate::inspect`]: everything the crate knows about one input.
#[derive(Debug, Clone, PartialEq)]
pub struct PrivacyReport {
    pub format: FileFormat,
    pub size_bytes: u64,
    pub sha256: String,
    pub findings: Vec<PrivacyFinding>,
    pub plan: CleanPlan,
    /// What could not be parsed or verified, and what the analysis does not cover.
    pub limitations: Vec<String>,
    /// The container could not be parsed at all (distinct from "no metadata found").
    pub parse_failed: bool,
}

impl PrivacyReport {
    /// Whether any GPS finding exists.
    pub fn has_gps(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.group == FindingGroup::Gps)
    }
}
