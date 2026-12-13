//! Orchestration: format detection, reader dispatch, pattern scanning and the findings list.

use katia_core::result::{Confidence, RiskLevel};

use crate::exif;
use crate::extract::{Extracted, RawField};
use crate::format;
use crate::jpeg;
use crate::mask::{mask_coordinates, mask_text};
use crate::model::{CleanPlan, FileFormat, FindingGroup, PrivacyFinding, PrivacyReport};
use crate::ooxml;
use crate::patterns;
use crate::pdf;
use crate::png;
use crate::util::sha256_hex;

/// Upper bound on findings returned for one file. Extra items are reported as a limitation.
const MAX_FINDINGS: usize = 2_000;

const GENERAL_LIMITATIONS: &[&str] = &[
    "Solo se inspeccionan metadatos y cadenas de metadatos. El contenido visible (imagen, texto del documento) no se analiza.",
    "Los patrones (rutas, correos, teléfonos, identificadores) son heurísticos: no identifican a ninguna persona.",
];

/// Inspects `data` and returns every finding plus the cleaning plan. Never writes anything.
pub fn inspect(data: &[u8]) -> PrivacyReport {
    let format = format::detect(data);
    let mut extracted = Extracted::default();

    match format {
        FileFormat::Jpeg => jpeg::inspect(data, &mut extracted),
        FileFormat::Png => png::inspect(data, &mut extracted),
        FileFormat::Tiff | FileFormat::Heif => match exif::parse_container(data) {
            Some(parsed) => {
                exif::collect(&parsed, &format!("{} EXIF", format.label()), &mut extracted)
            }
            None => {
                extracted.parse_failed = true;
                extracted
                    .limitations
                    .push("EXIF no legible en el contenedor".to_string());
            }
        },
        FileFormat::Pdf => pdf::inspect(data, &mut extracted),
        FileFormat::Ooxml => ooxml::inspect(data, &mut extracted),
        FileFormat::Unsupported => extracted
            .limitations
            .push("formato no compatible con el inspector de privacidad".to_string()),
    }

    let plan = if format == FileFormat::Unsupported {
        CleanPlan::unsupported("formato no compatible")
    } else if !format.cleanable() {
        CleanPlan::unsupported(format!(
            "la copia limpia solo está disponible para JPEG y PNG (formato detectado: {})",
            format.label()
        ))
    } else if let Some(reason) = extracted.clean_block.clone() {
        CleanPlan::unsupported(reason)
    } else {
        CleanPlan::from_removals(extracted.removals.clone())
    };

    let mut limitations = extracted.limitations.clone();
    limitations.extend(GENERAL_LIMITATIONS.iter().map(|s| (*s).to_string()));

    let mut findings = build_findings(&extracted.fields);
    if findings.len() > MAX_FINDINGS {
        findings.truncate(MAX_FINDINGS);
        limitations.push(format!(
            "se muestran solo los primeros {MAX_FINDINGS} hallazgos"
        ));
    }

    PrivacyReport {
        format,
        size_bytes: u64::try_from(data.len()).unwrap_or(u64::MAX),
        sha256: sha256_hex(data),
        findings,
        plan,
        limitations,
        parse_failed: extracted.parse_failed,
    }
}

/// Turns raw fields into findings: one presence finding per field plus one heuristic finding per
/// pattern match inside the field value.
fn build_findings(fields: &[RawField]) -> Vec<PrivacyFinding> {
    let mut findings = Vec::new();
    for field in fields {
        let confidence = if field.standard {
            Confidence::Confirmed
        } else {
            Confidence::Heuristic
        };
        let masked = if field.group == FindingGroup::Gps {
            mask_coordinates()
        } else {
            mask_text(&field.value)
        };
        push(
            &mut findings,
            field,
            field.group,
            field.value.clone(),
            masked,
            confidence,
            field.severity,
            None,
        );
        for hit in patterns::scan(&field.value) {
            push(
                &mut findings,
                field,
                hit.pattern.group(),
                hit.value,
                hit.masked,
                Confidence::Heuristic,
                hit.pattern.severity(),
                Some(hit.pattern.name().to_string()),
            );
        }
    }
    findings
}

#[allow(clippy::too_many_arguments)]
fn push(
    findings: &mut Vec<PrivacyFinding>,
    field: &RawField,
    group: FindingGroup,
    value: String,
    masked_value: String,
    confidence: Confidence,
    severity: RiskLevel,
    pattern: Option<String>,
) {
    findings.push(PrivacyFinding {
        id: format!("f{}", findings.len() + 1),
        group,
        field: field.field.clone(),
        value,
        masked_value,
        location: field.location.clone(),
        confidence,
        severity,
        pattern,
    });
}

/// Limitations that apply to every report, exposed for the UI and tests.
pub fn general_limitations() -> Vec<String> {
    GENERAL_LIMITATIONS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::analyze;
    use crate::fixtures::{png_chunk, sample_jpeg};

    fn png_with_text(keyword: &str, text: &str) -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        out.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        let mut body = keyword.as_bytes().to_vec();
        body.push(0);
        body.extend_from_slice(text.as_bytes());
        out.extend(png_chunk(b"tEXt", &body));
        out.extend(png_chunk(b"IEND", &[]));
        out
    }

    #[test]
    fn jpeg_findings_cover_gps_exif_xmp_iptc_comment_and_trailing_data() {
        let report = inspect(&sample_jpeg());
        assert_eq!(report.format, FileFormat::Jpeg);
        assert!(!report.parse_failed);
        assert!(report.plan.supported);
        let gps = report
            .findings
            .iter()
            .find(|f| f.group == FindingGroup::Gps && f.field.contains("decimal"))
            .expect("gps coordinates");
        assert_eq!(gps.confidence, Confidence::Confirmed);
        assert_eq!(gps.severity, RiskLevel::High);
        assert_eq!(gps.masked_value, "** (oculto)");
        for group in [
            FindingGroup::Exif,
            FindingGroup::Xmp,
            FindingGroup::Iptc,
            FindingGroup::Comment,
            FindingGroup::Document,
        ] {
            assert!(
                report.findings.iter().any(|f| f.group == group),
                "missing {group:?}"
            );
        }
        // Path-like pattern matches in XMP/IPTC text are not expected in this fixture.
        assert!(report.findings.iter().all(|f| f.pattern.is_none()));
    }

    #[test]
    fn heuristic_patterns_are_labelled_heuristic_and_masked() {
        let png = png_with_text(
            "Comment",
            "C:\\Users\\mariagomez\\Pictures contacto juan.perez@ejemplo.com tel +34 612 345 678",
        );
        let report = inspect(&png);
        let patterns: Vec<&str> = report
            .findings
            .iter()
            .filter_map(|f| f.pattern.as_deref())
            .collect();
        assert!(patterns.contains(&"local_path"));
        assert!(patterns.contains(&"email"));
        assert!(patterns.contains(&"phone"));
        for finding in report.findings.iter().filter(|f| f.pattern.is_some()) {
            assert_eq!(finding.confidence, Confidence::Heuristic);
        }
        let email = report
            .findings
            .iter()
            .find(|f| f.pattern.as_deref() == Some("email"))
            .expect("email");
        assert_eq!(email.masked_value, "j***@e***.com");
    }

    #[test]
    fn analysis_result_never_contains_raw_values() {
        let analysis = analyze("foto.jpg", &sample_jpeg());
        let json = serde_json::to_string(&analysis.result).unwrap_or_default();
        assert!(!json.contains("Ana Lopez"));
        assert!(!json.contains("41.4"));
        assert_eq!(
            analysis.result.verdict,
            katia_core::result::Verdict::SuspiciousHeuristic
        );
        assert!(analysis.result.indicators.iter().any(|i| i.kind == "gps"));
        assert!(analysis.cleanable);
    }

    #[test]
    fn clean_png_without_metadata_is_no_known_detections_not_safe() {
        let png = {
            let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
            out.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
            out.extend(png_chunk(b"IEND", &[]));
            out
        };
        let analysis = analyze("limpia.png", &png);
        assert_eq!(
            analysis.result.verdict,
            katia_core::result::Verdict::NoKnownDetections
        );
        assert_eq!(analysis.result.risk, RiskLevel::Unknown);
        assert!(
            analysis
                .result
                .limitations
                .iter()
                .any(|l| l.contains("contenido visible"))
        );
    }

    #[test]
    fn unsupported_files_are_not_analyzed() {
        let analysis = analyze("notas.txt", b"hola mundo");
        assert_eq!(
            analysis.result.verdict,
            katia_core::result::Verdict::NotAnalyzed
        );
        assert!(!analysis.cleanable);
    }
}
