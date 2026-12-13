//! Intermediate representation produced by the format readers, before pattern scanning.

use katia_core::result::RiskLevel;

use crate::model::{FindingGroup, RemovalItem};

/// One metadata value as read from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawField {
    pub group: FindingGroup,
    pub field: String,
    pub value: String,
    pub location: String,
    /// True when the field belongs to a standard, unambiguous tag or chunk. Presence of a
    /// standard field is CONFIRMED. Non-standard fields are HEURISTIC.
    pub standard: bool,
    pub severity: RiskLevel,
}

/// What a format reader produced.
#[derive(Debug, Default)]
pub struct Extracted {
    pub fields: Vec<RawField>,
    /// Segments or chunks a clean copy would omit.
    pub removals: Vec<RemovalItem>,
    /// Set when the structure cannot be cleaned safely (for example, an incomplete JPEG).
    pub clean_block: Option<String>,
    /// Set when the container could not be parsed at all.
    pub parse_failed: bool,
    pub limitations: Vec<String>,
}

/// Severity for a standard metadata field, by name. Orientative: a fixed rule, not a score.
pub fn severity_for_field(name: &str) -> RiskLevel {
    let lower = name.to_ascii_lowercase();
    const GPS: &[&str] = &["gps"];
    const PERSONAL: &[&str] = &[
        "artist",
        "author",
        "creator",
        "owner",
        "copyright",
        "rights",
        "serial",
        "lastmodifiedby",
        "usercomment",
        "company",
        "manager",
        "byline",
        "credit",
        "contact",
    ];
    if GPS.iter().any(|k| lower.contains(k)) {
        RiskLevel::High
    } else if PERSONAL.iter().any(|k| lower.contains(k)) {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    }
}

/// Group and standardness of an XMP property name such as `dc:creator` or `exif:GPSLatitude`.
pub fn classify_xmp(name: &str) -> (FindingGroup, bool) {
    if name.starts_with("exif:GPS") {
        return (FindingGroup::Gps, true);
    }
    const STANDARD_PREFIXES: &[&str] = &[
        "dc",
        "xmp",
        "xmpRights",
        "xmpMM",
        "photoshop",
        "exif",
        "tiff",
        "Iptc4xmpCore",
        "Iptc4xmpExt",
        "pdf",
        "cc",
        "aux",
        "crs",
        "stEvt",
        "stRef",
        "plus",
    ];
    let prefix = name.split(':').next().unwrap_or_default();
    let standard = STANDARD_PREFIXES.contains(&prefix);
    (FindingGroup::Xmp, standard)
}

/// Convenience constructor used by the readers.
pub fn raw(
    group: FindingGroup,
    field: impl Into<String>,
    value: impl Into<String>,
    location: impl Into<String>,
    standard: bool,
    severity: RiskLevel,
) -> RawField {
    RawField {
        group,
        field: field.into(),
        value: value.into(),
        location: location.into(),
        standard,
        severity,
    }
}
