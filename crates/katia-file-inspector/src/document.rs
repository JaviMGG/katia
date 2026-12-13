//! Document heuristics (no rendering, no script execution):
//! - PDF: counts of active-content name markers (`/JavaScript`, `/OpenAction`, `/Launch`, ...).
//!   Objects inside compressed object streams are NOT decompressed, so markers can be missed.
//! - OLE/CFB (legacy Word/Excel/PowerPoint, MSI): presence of VBA macro storages, read with `cfb` 0.17.
//!
//! All findings are heuristic. A marker is a signal, not proof of malicious behaviour.

use std::io::Cursor;

use katia_core::result::{Indicator, RiskLevel};
use serde::{Deserialize, Serialize};

use crate::util::{evidence, heuristic};

/// Upper bound for directory entries visited in an OLE container.
const MAX_OLE_ENTRIES: usize = 10_000;

/// PDF names that indicate active content, with their severity when present.
const PDF_MARKERS: &[(&str, RiskLevel, &str)] = &[
    ("JavaScript", RiskLevel::High, "Código JavaScript embebido"),
    ("JS", RiskLevel::High, "Acción o código JavaScript (/JS)"),
    (
        "Launch",
        RiskLevel::High,
        "Acción de lanzamiento de aplicaciones externas",
    ),
    (
        "OpenAction",
        RiskLevel::Medium,
        "Acción automática al abrir el documento",
    ),
    (
        "AA",
        RiskLevel::Medium,
        "Acciones adicionales disparadas por eventos",
    ),
    ("EmbeddedFile", RiskLevel::Medium, "Archivo embebido"),
    (
        "RichMedia",
        RiskLevel::Medium,
        "Contenido multimedia (Flash o RichMedia) embebido",
    ),
    ("XFA", RiskLevel::Low, "Formularios XFA dinámicos"),
    (
        "SubmitForm",
        RiskLevel::Low,
        "Envío de formularios a una URL",
    ),
];

/// Count of one marker in a PDF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfMarker {
    pub name: String,
    pub count: u64,
}

/// PDF heuristic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfReport {
    pub has_header: bool,
    pub markers: Vec<PdfMarker>,
    /// Always true: streams are not decompressed, so hidden markers are not covered.
    pub compressed_streams_not_inspected: bool,
}

/// Counts PDF name markers in `bytes`. A name matches only when the next byte is not a regular
/// character, so `/JS` does not match `/JSON`.
pub fn analyze_pdf(bytes: &[u8]) -> PdfReport {
    let markers = PDF_MARKERS
        .iter()
        .map(|(name, _, _)| PdfMarker {
            name: (*name).to_string(),
            count: count_pdf_name(bytes, name),
        })
        .filter(|marker| marker.count > 0)
        .collect();
    PdfReport {
        has_header: bytes.starts_with(b"%PDF-"),
        markers,
        compressed_streams_not_inspected: true,
    }
}

fn count_pdf_name(bytes: &[u8], name: &str) -> u64 {
    let needle = format!("/{name}");
    let needle = needle.as_bytes();
    let mut count = 0u64;
    for (index, &byte) in bytes.iter().enumerate() {
        if byte != b'/' {
            continue;
        }
        let Some(candidate) = bytes.get(index..index + needle.len()) else {
            break;
        };
        if candidate != needle {
            continue;
        }
        let next = bytes.get(index + needle.len()).copied();
        let boundary = next.is_none_or(|b| !b.is_ascii_alphanumeric());
        if boundary {
            count += 1;
        }
    }
    count
}

/// Indicators for a PDF report.
pub fn pdf_indicators(report: &PdfReport) -> Vec<Indicator> {
    let mut out = Vec::new();
    for marker in &report.markers {
        let Some((_, severity, description)) =
            PDF_MARKERS.iter().find(|(name, _, _)| *name == marker.name)
        else {
            continue;
        };
        out.push(heuristic(
            &format!("pdf_{}", marker.name.to_ascii_lowercase()),
            &format!("PDF: marcador /{} presente", marker.name),
            format!(
                "{description}. Aparece {} vez/veces. Indicador heurístico: puede ser legítimo.",
                marker.count
            ),
            *severity,
            vec![evidence(
                "Marcador",
                format!("/{}", marker.name),
                "local:pdf",
            )],
        ));
    }
    out
}

/// Legacy Office or MSI container flavor, from stream and storage names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OleFlavor {
    Word,
    Excel,
    PowerPoint,
    Installer,
    Other,
}

/// OLE/CFB heuristic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OleReport {
    pub readable: bool,
    pub flavor: OleFlavor,
    pub entries_visited: u64,
    /// Names of VBA-related storages or streams found (for example `VBA`, `_VBA_PROJECT`).
    pub macro_entries: Vec<String>,
    pub macros_present: bool,
}

/// Inspects the OLE/CFB directory tree. Reads only the directory; stream contents are not decoded.
pub fn analyze_ole(bytes: &[u8]) -> OleReport {
    let mut report = OleReport {
        readable: false,
        flavor: OleFlavor::Other,
        entries_visited: 0,
        macro_entries: Vec::new(),
        macros_present: false,
    };
    let Ok(file) = cfb::CompoundFile::open(Cursor::new(bytes)) else {
        return report;
    };
    report.readable = true;
    let mut installer_tables = false;
    for entry in file.walk().take(MAX_OLE_ENTRIES) {
        report.entries_visited += 1;
        let name = entry.name().to_string();
        match name.as_str() {
            "WordDocument" => report.flavor = OleFlavor::Word,
            "Workbook" | "Book" => report.flavor = OleFlavor::Excel,
            "PowerPoint Document" => report.flavor = OleFlavor::PowerPoint,
            "_StringPool" | "_StringData" | "_Tables" => installer_tables = true,
            _ => {}
        }
        if matches!(
            name.as_str(),
            "VBA" | "_VBA_PROJECT" | "Macros" | "dir" | "PROJECT"
        ) && !report.macro_entries.contains(&name)
        {
            report.macro_entries.push(name);
        }
    }
    if report.flavor == OleFlavor::Other && installer_tables {
        report.flavor = OleFlavor::Installer;
    }
    report.macros_present = !report.macro_entries.is_empty();
    report
}

/// Indicators for an OLE report.
pub fn ole_indicators(report: &OleReport) -> Vec<Indicator> {
    if !report.readable {
        return Vec::new();
    }
    if !report.macros_present {
        return Vec::new();
    }
    vec![heuristic(
        "ole_macros",
        "Macros VBA presentes en documento Office antiguo",
        "El contenedor OLE incluye almacenamientos de VBA. Las macros pueden ejecutar código al abrir el documento. Indicador heurístico.",
        RiskLevel::High,
        report
            .macro_entries
            .iter()
            .take(10)
            .map(|name| evidence("Almacenamiento", name.clone(), "local:ole"))
            .collect(),
    )]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_markers_respect_name_boundaries() {
        let data = b"%PDF-1.4\n1 0 obj << /OpenAction 2 0 R /JS (x) /JSON 1 >> endobj /JavaScript";
        let report = analyze_pdf(data);
        assert!(report.has_header);
        let find = |n: &str| report.markers.iter().find(|m| m.name == n).map(|m| m.count);
        assert_eq!(find("OpenAction"), Some(1));
        assert_eq!(find("JS"), Some(1));
        assert_eq!(find("JavaScript"), Some(1));
        assert_eq!(find("Launch"), None);
        let ids: Vec<String> = pdf_indicators(&report).into_iter().map(|i| i.id).collect();
        assert!(ids.contains(&"pdf_javascript".to_string()));
    }

    #[test]
    fn non_pdf_and_garbage_do_not_panic() {
        let report = analyze_pdf(b"");
        assert!(!report.has_header);
        assert!(report.markers.is_empty());
        let ole = analyze_ole(b"not an ole file at all");
        assert!(!ole.readable);
        assert!(ole_indicators(&ole).is_empty());
    }
}
