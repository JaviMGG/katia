//! Builds the shared `AnalysisResult` from a report, with masked values only, and the
//! `PrivacyAnalysis` returned to the frontend.

use chrono::{DateTime, Utc};
use katia_core::result::{AnalysisResult, Confidence, Evidence, Indicator, RiskLevel, Verdict};
use serde::Serialize;
use uuid::Uuid;

use crate::INSPECT_TOOL;
use crate::inspector::inspect;
use crate::model::{CleanPlan, FileFormat, FindingGroup, PrivacyFinding, PrivacyReport};

/// Evidence lines shown per indicator before summarising the rest.
const MAX_EVIDENCE_PER_INDICATOR: usize = 25;

/// Full inspection output for one file, as returned to the frontend.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrivacyAnalysis {
    pub analysis_id: String,
    pub file_name: String,
    pub file_sha256: String,
    pub size_bytes: u64,
    pub format: FileFormat,
    pub format_label: String,
    pub cleanable: bool,
    /// Shared result model. Values inside are MASKED.
    pub result: AnalysisResult,
    /// Findings with raw values, for local reveal only. Never persisted.
    pub findings: Vec<PrivacyFinding>,
    pub plan: CleanPlan,
    pub created_at: DateTime<Utc>,
}

/// Inspects `data` and assembles the analysis. `file_name` is a display name, never a path.
pub fn analyze(file_name: &str, data: &[u8]) -> PrivacyAnalysis {
    let report = inspect(data);
    let result = build_result(&report);
    PrivacyAnalysis {
        analysis_id: Uuid::new_v4().to_string(),
        file_name: file_name.to_string(),
        file_sha256: report.sha256.clone(),
        size_bytes: report.size_bytes,
        format: report.format,
        format_label: report.format.label().to_string(),
        cleanable: report.plan.supported,
        result,
        findings: report.findings.clone(),
        plan: report.plan.clone(),
        created_at: Utc::now(),
    }
}

/// Human-readable title of a group (Spanish UI).
pub fn group_title(group: FindingGroup) -> &'static str {
    match group {
        FindingGroup::Gps => "Geolocalización (GPS)",
        FindingGroup::Exif => "Metadatos EXIF",
        FindingGroup::Xmp => "Metadatos XMP",
        FindingGroup::TextChunk => "Texto de PNG",
        FindingGroup::Iptc => "IPTC / Photoshop",
        FindingGroup::Comment => "Comentarios",
        FindingGroup::Document => "Propiedades del documento",
        FindingGroup::Path => "Usuarios y rutas locales",
        FindingGroup::Email => "Correos electrónicos",
        FindingGroup::Phone => "Teléfonos",
        FindingGroup::PersonalId => "Posibles identificadores personales",
    }
}

fn group_explanation(group: FindingGroup) -> &'static str {
    match group {
        FindingGroup::Gps => {
            "Ubicación GPS en metadatos estándar. Revela dónde se tomó o creó el archivo."
        }
        FindingGroup::Exif => {
            "Campos EXIF estándar (cámara, fechas, autoría). Pueden identificar el dispositivo."
        }
        FindingGroup::Xmp => "Propiedades XMP. Pueden contener autoría, herramientas y ubicación.",
        FindingGroup::TextChunk => "Texto en chunks PNG. Puede contener autoría o notas.",
        FindingGroup::Iptc => "Datos IPTC/Photoshop (autor, copyright, ciudad).",
        FindingGroup::Comment => "Comentario libre del JPEG.",
        FindingGroup::Document => "Propiedades del documento (autor, aplicación, fechas).",
        FindingGroup::Path => {
            "Nombre de usuario o ruta local dentro de un metadato. Coincidencia heurística."
        }
        FindingGroup::Email => {
            "Dirección de correo dentro de un metadato. Coincidencia heurística."
        }
        FindingGroup::Phone => {
            "Cadena con formato de teléfono. Heurístico: puede no ser un teléfono."
        }
        FindingGroup::PersonalId => {
            "Cadena con formato de DNI, NIE o SSN validada solo en formato. Heurístico, no confirmado."
        }
    }
}

fn group_kind(group: FindingGroup) -> &'static str {
    match group {
        FindingGroup::Gps => "gps",
        FindingGroup::Exif => "exif",
        FindingGroup::Xmp => "xmp",
        FindingGroup::TextChunk => "png_text",
        FindingGroup::Iptc => "iptc",
        FindingGroup::Comment => "comment",
        FindingGroup::Document => "document",
        FindingGroup::Path => "local_path",
        FindingGroup::Email => "email",
        FindingGroup::Phone => "phone",
        FindingGroup::PersonalId => "personal_id",
    }
}

/// Builds the shared result. Verdict rules:
/// - unsupported format: `NotAnalyzed`;
/// - nothing found and the container could not be parsed: `Unknown`;
/// - nothing found: `NoKnownDetections` (never "safe");
/// - anything found: `SuspiciousHeuristic`, with each indicator labelled confirmed or heuristic.
pub fn build_result(report: &PrivacyReport) -> AnalysisResult {
    let verdict = if report.format == FileFormat::Unsupported {
        Verdict::NotAnalyzed
    } else if report.findings.is_empty() {
        if report.parse_failed {
            Verdict::Unknown
        } else {
            Verdict::NoKnownDetections
        }
    } else {
        Verdict::SuspiciousHeuristic
    };
    let risk = report
        .findings
        .iter()
        .map(|f| f.severity)
        .max_by_key(|s| risk_rank(*s))
        .unwrap_or(RiskLevel::Unknown);

    let summary = summary_text(report);
    let mut result = AnalysisResult::new(INSPECT_TOOL, summary);
    result.verdict = verdict;
    result.risk = risk;
    result.evidence = vec![
        Evidence {
            label: "Formato".to_string(),
            value: report.format.label().to_string(),
            source: "local:magic_bytes".to_string(),
        },
        Evidence {
            label: "Tamaño".to_string(),
            value: format!("{} bytes", report.size_bytes),
            source: "local:file".to_string(),
        },
        Evidence {
            label: "SHA-256 del original".to_string(),
            value: report.sha256.clone(),
            source: "local:sha256".to_string(),
        },
    ];
    result.indicators = indicators(&report.findings);
    result.limitations = report.limitations.clone();
    result.recommendations = recommendations(report);
    result
}

fn risk_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Unknown => 0,
        RiskLevel::Low => 1,
        RiskLevel::Medium => 2,
        RiskLevel::High => 3,
        RiskLevel::Critical => 4,
    }
}

fn summary_text(report: &PrivacyReport) -> String {
    if report.format == FileFormat::Unsupported {
        return "Formato no compatible: no se han podido inspeccionar metadatos.".to_string();
    }
    let format = report.format.label();
    if report.findings.is_empty() {
        return if report.parse_failed {
            format!("No se ha podido leer la estructura de metadatos del archivo ({format}).")
        } else {
            format!(
                "No se han encontrado metadatos ni cadenas personales reconocibles en el {format}. Esto no garantiza que el contenido visible esté libre de información personal."
            )
        };
    }
    let confirmed = report
        .findings
        .iter()
        .filter(|f| f.confidence == Confidence::Confirmed)
        .count();
    let heuristic = report.findings.len() - confirmed;
    let gps = if report.has_gps() {
        " Incluye coordenadas GPS."
    } else {
        ""
    };
    format!(
        "{} hallazgos en el {format}: {confirmed} de presencia confirmada en metadatos estándar y {heuristic} heurísticos.{gps}",
        report.findings.len()
    )
}

fn indicators(findings: &[PrivacyFinding]) -> Vec<Indicator> {
    let mut order: Vec<FindingGroup> = Vec::new();
    for finding in findings {
        if !order.contains(&finding.group) {
            order.push(finding.group);
        }
    }
    order
        .into_iter()
        .map(|group| {
            let items: Vec<&PrivacyFinding> =
                findings.iter().filter(|f| f.group == group).collect();
            let severity = items
                .iter()
                .map(|f| f.severity)
                .max_by_key(|s| risk_rank(*s))
                .unwrap_or(RiskLevel::Unknown);
            let confidence = if items.iter().all(|f| f.confidence == Confidence::Confirmed) {
                Confidence::Confirmed
            } else {
                Confidence::Heuristic
            };
            let mut evidence: Vec<Evidence> = items
                .iter()
                .take(MAX_EVIDENCE_PER_INDICATOR)
                .map(|f| Evidence {
                    label: f.field.clone(),
                    value: f.masked_value.clone(),
                    source: f.location.clone(),
                })
                .collect();
            if items.len() > MAX_EVIDENCE_PER_INDICATOR {
                evidence.push(Evidence {
                    label: "…".to_string(),
                    value: format!("{} elementos más", items.len() - MAX_EVIDENCE_PER_INDICATOR),
                    source: "local".to_string(),
                });
            }
            Indicator {
                id: format!("group-{}", group_kind(group)),
                kind: group_kind(group).to_string(),
                title: group_title(group).to_string(),
                detail: format!("{} elemento(s). {}", items.len(), group_explanation(group)),
                severity,
                confidence,
                evidence,
            }
        })
        .collect()
}

fn recommendations(report: &PrivacyReport) -> Vec<String> {
    let mut out = Vec::new();
    if report.has_gps() {
        out.push(
            "Elimina las coordenadas GPS antes de compartir el archivo: genera una copia limpia."
                .to_string(),
        );
    }
    if report.plan.supported && !report.findings.is_empty() {
        out.push("Genera una copia limpia, revisa la previsualización y compara original y copia antes de compartirla.".to_string());
    } else if !report.plan.supported
        && report.format != FileFormat::Unsupported
        && !report.findings.is_empty()
    {
        out.push("En este formato KATIA no puede limpiar la copia: revisa las propiedades desde la aplicación que creó el archivo o exporta a JPEG o PNG.".to_string());
    }
    if report.findings.iter().any(|f| f.pattern.is_some()) {
        out.push("Los datos heurísticos no son identificaciones confirmadas. Verifícalos manualmente antes de actuar.".to_string());
    }
    out.push("La copia limpia no elimina el contenido visible: texto dentro de la imagen o del documento debe revisarse aparte.".to_string());
    out
}
