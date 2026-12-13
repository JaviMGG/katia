//! Clean copies (JPEG and PNG only) and the comparison between original and copy.
//!
//! The original is only ever read. The copy is returned as bytes; writing it to a NEW file
//! chosen by the user is done by [`crate::output::write_new_copy`].

use chrono::{DateTime, Utc};
use katia_core::{KatiaError, KatiaResult};
use serde::Serialize;

use crate::format;
use crate::inspector::inspect;
use crate::jpeg;
use crate::model::{FileFormat, PrivacyReport, RemovalItem};
use crate::png;

/// Bytes of a clean copy and the items that were removed to produce them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanCopy {
    pub bytes: Vec<u8>,
    pub removals: Vec<RemovalItem>,
}

/// Builds the clean copy of `data`. Fails for formats without a cleaner and for structures
/// that cannot be cleaned without risk.
pub fn build_clean_copy(data: &[u8]) -> KatiaResult<CleanCopy> {
    let outcome = match format::detect(data) {
        FileFormat::Jpeg => jpeg::clean(data),
        FileFormat::Png => png::clean(data),
        _ => {
            return Err(KatiaError::InvalidInput(
                "la limpieza solo está disponible para JPEG y PNG".to_string(),
            ));
        }
    };
    let (bytes, removals) = outcome.map_err(KatiaError::InvalidInput)?;
    Ok(CleanCopy { bytes, removals })
}

/// Comparison between the original and its clean copy. Hashes cover both files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CleanExportReport {
    pub copy_file_name: String,
    pub original_sha256: String,
    pub copy_sha256: String,
    pub original_size: u64,
    pub copy_size: u64,
    /// Copy size minus original size, in bytes (usually negative).
    pub size_delta: i64,
    pub removed_items: usize,
    pub removed_bytes: u64,
    /// Findings in the original.
    pub original_findings: usize,
    /// Findings re-read from the written copy. Zero means no metadata that KATIA recognises remains.
    pub copy_findings: usize,
    pub removals: Vec<RemovalItem>,
    pub created_at: DateTime<Utc>,
}

/// Re-inspects the written copy and compares it with the original report.
pub fn compare(
    original: &PrivacyReport,
    copy_file_name: &str,
    copy_bytes: &[u8],
    removals: Vec<RemovalItem>,
) -> CleanExportReport {
    let copy = inspect(copy_bytes);
    let original_size = original.size_bytes;
    let copy_size = u64::try_from(copy_bytes.len()).unwrap_or(u64::MAX);
    let size_delta = i64::try_from(copy_size).unwrap_or(i64::MAX)
        - i64::try_from(original_size).unwrap_or(i64::MAX);
    CleanExportReport {
        copy_file_name: copy_file_name.to_string(),
        original_sha256: original.sha256.clone(),
        copy_sha256: copy.sha256,
        original_size,
        copy_size,
        size_delta,
        removed_items: removals.len(),
        removed_bytes: removals.iter().map(|r| r.bytes).sum(),
        original_findings: original.findings.len(),
        copy_findings: copy.findings.len(),
        removals,
        created_at: Utc::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{sample_jpeg, sample_png};
    use crate::inspector::inspect;

    #[test]
    fn jpeg_copy_keeps_image_data_and_drops_metadata() {
        let original = sample_jpeg();
        let before = inspect(&original);
        assert!(before.findings.len() > 5);
        let copy = build_clean_copy(&original).expect("cleanable");
        let kinds: Vec<&str> = copy.removals.iter().map(|r| r.kind.as_str()).collect();
        assert!(kinds.contains(&"jpeg_app1_exif"));
        assert!(kinds.contains(&"jpeg_app1_xmp"));
        assert!(kinds.contains(&"jpeg_app13"));
        assert!(kinds.contains(&"jpeg_comment"));
        assert!(kinds.contains(&"jpeg_trailing_data"));
        // Entropy-coded data (with stuffing and RST0) is copied byte for byte.
        let entropy = [0x12u8, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0x78];
        assert!(copy.bytes.windows(entropy.len()).any(|w| w == entropy));
        assert!(copy.bytes.starts_with(&[0xFF, 0xD8]));
        assert!(copy.bytes.ends_with(&[0xFF, 0xD9]));
        let after = inspect(&copy.bytes);
        assert_eq!(after.format, FileFormat::Jpeg);
        assert!(after.findings.is_empty(), "{:?}", after.findings);
        let removed: u64 = copy.removals.iter().map(|r| r.bytes).sum();
        assert_eq!(copy.bytes.len() as u64 + removed, original.len() as u64);
    }

    #[test]
    fn png_copy_drops_text_and_exif() {
        let original = sample_png();
        let copy = build_clean_copy(&original).expect("cleanable");
        assert_eq!(copy.removals.len(), 4);
        let after = inspect(&copy.bytes);
        assert_eq!(after.format, FileFormat::Png);
        assert!(after.findings.is_empty(), "{:?}", after.findings);
        assert!(after.limitations.iter().all(|l| !l.contains("CRC")));
    }

    #[test]
    fn comparison_reports_counts_sizes_and_hashes() {
        let original = sample_jpeg();
        let report = inspect(&original);
        let copy = build_clean_copy(&original).expect("cleanable");
        let comparison = compare(&report, "copia.jpg", &copy.bytes, copy.removals.clone());
        assert_eq!(comparison.original_sha256, report.sha256);
        assert_ne!(comparison.copy_sha256, comparison.original_sha256);
        assert_eq!(comparison.removed_items, copy.removals.len());
        assert!(comparison.size_delta < 0);
        assert_eq!(comparison.copy_findings, 0);
        assert!(comparison.original_findings > 0);
    }

    #[test]
    fn unsupported_formats_are_refused() {
        assert!(build_clean_copy(b"texto plano").is_err());
    }
}
