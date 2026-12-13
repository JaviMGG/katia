//! Export renderers: structured JSON, CSV (indicators, timeline, evidence inventory) and a
//! printable HTML report.
//!
//! Rules:
//! - Every user-controlled string is escaped. HTML output escapes `& < > " '`; CSV cells are
//!   always quoted and cells starting with `= + - @ TAB CR` get a leading apostrophe so that
//!   spreadsheets do not evaluate them as formulas.
//! - The HTML report loads no remote resources: no scripts, no images, no fonts, and a CSP
//!   that forbids everything except inline styles.
//! - Heuristic and AI results are labelled as such; "no known detections" is never shown as safe.

use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use katia_core::KatiaResult;
use katia_core::result::{Confidence, Verdict};
use serde::Serialize;

use crate::model::{
    CaseDetail, ChangeRecord, EvidenceItem, IncidentCase, IndicatorRecord, Relation, TimelineEntry,
    to_text,
};

/// Format identifier written into every JSON export.
pub const JSON_FORMAT: &str = "katia.incidents/1";

const LIMITATIONS: [&str; 3] = [
    "Ausencia de detecciones conocidas no equivale a que el elemento sea seguro.",
    "Los resultados heurísticos son indicios deterministas, no confirmaciones.",
    "Las interpretaciones de IA no son detecciones verificadas.",
];

#[derive(Serialize)]
struct JsonBundle<'a> {
    format: &'static str,
    generated_at: DateTime<Utc>,
    limitations: &'static [&'static str],
    case: &'a IncidentCase,
    evidence: &'a [EvidenceItem],
    timeline: &'a [TimelineEntry],
    relations: &'a [Relation],
    indicators: &'a [IndicatorRecord],
    history: &'a [ChangeRecord],
}

/// Structured JSON with the whole case, including removed items (marked with `removed`).
pub fn case_json(detail: &CaseDetail, generated_at: DateTime<Utc>) -> KatiaResult<String> {
    let bundle = JsonBundle {
        format: JSON_FORMAT,
        generated_at,
        limitations: &LIMITATIONS,
        case: &detail.case,
        evidence: &detail.evidence,
        timeline: &detail.timeline,
        relations: &detail.relations,
        indicators: &detail.indicators,
        history: &detail.history,
    };
    serde_json::to_string_pretty(&bundle)
        .map_err(|_| katia_core::KatiaError::Internal("serialización del caso".into()))
}

/// Escapes one CSV cell: formula guard, then always quoted (RFC 4180).
fn csv_cell(value: &str) -> String {
    let guarded = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

fn csv_document(header: &[&str], rows: Vec<Vec<String>>) -> String {
    // UTF-8 BOM so spreadsheet programs read accented Spanish text correctly.
    let mut out = String::from("\u{feff}");
    let head: Vec<String> = header.iter().map(|h| csv_cell(h)).collect();
    out.push_str(&head.join(","));
    out.push_str("\r\n");
    for row in rows {
        let cells: Vec<String> = row.iter().map(|cell| csv_cell(cell)).collect();
        out.push_str(&cells.join(","));
        out.push_str("\r\n");
    }
    out
}

fn text<T: Serialize>(value: &T) -> String {
    to_text(value).unwrap_or_default()
}

fn confidence_label(confidence: Option<Confidence>) -> &'static str {
    match confidence {
        Some(Confidence::Confirmed) => "confirmado por fuente",
        Some(Confidence::Heuristic) => "heurístico",
        Some(Confidence::AiInterpretation) => "interpretación de IA (no verificada)",
        None => "manual (registrado por el analista)",
    }
}

fn verdict_label(verdict: Option<Verdict>) -> &'static str {
    match verdict {
        Some(Verdict::MaliciousConfirmed) => "malicioso confirmado",
        Some(Verdict::SuspiciousHeuristic) => "sospechoso (heurística)",
        Some(Verdict::NoKnownDetections) => "sin detecciones conocidas (no implica seguro)",
        Some(Verdict::NotAnalyzed) => "no analizado",
        Some(Verdict::Unknown) => "desconocido",
        None => "",
    }
}

/// CSV of the indicators associated with the case.
pub fn indicators_csv(indicators: &[IndicatorRecord]) -> String {
    let rows = indicators
        .iter()
        .map(|item| {
            vec![
                item.evidence_reference.clone(),
                item.indicator_type.clone(),
                item.value.clone(),
                item.description.clone(),
                item.severity.as_ref().map(text).unwrap_or_default(),
                confidence_label(item.confidence).to_string(),
                verdict_label(item.verdict).to_string(),
                item.source.clone(),
            ]
        })
        .collect();
    csv_document(
        &[
            "evidencia",
            "tipo",
            "valor",
            "descripcion",
            "severidad",
            "confianza",
            "veredicto",
            "fuente",
        ],
        rows,
    )
}

fn status_text(removed: bool) -> &'static str {
    if removed { "retirado" } else { "activo" }
}

/// CSV of the timeline, ordered by event time (UTC).
pub fn timeline_csv(timeline: &[TimelineEntry], evidence: &[EvidenceItem]) -> String {
    let rows = timeline
        .iter()
        .map(|entry| {
            let reference = entry
                .evidence_id
                .and_then(|id| evidence.iter().find(|item| item.id == id))
                .map(|item| item.reference.clone())
                .unwrap_or_default();
            vec![
                entry.occurred_at.to_rfc3339(),
                entry.event.clone(),
                reference,
                entry.author.clone(),
                entry.source.clone(),
                entry.description.clone(),
                status_text(entry.removed.is_some()).to_string(),
                entry
                    .removed
                    .as_ref()
                    .map(|r| r.reason.clone())
                    .unwrap_or_default(),
            ]
        })
        .collect();
    csv_document(
        &[
            "fecha_utc",
            "evento",
            "evidencia",
            "autor",
            "fuente",
            "descripcion",
            "estado",
            "motivo_retirada",
        ],
        rows,
    )
}

/// CSV inventory of the evidence, including removed items with their reason.
pub fn inventory_csv(evidence: &[EvidenceItem]) -> String {
    let rows = evidence
        .iter()
        .map(|item| {
            vec![
                item.reference.clone(),
                text(&item.kind),
                item.label.clone(),
                item.value.clone().unwrap_or_default(),
                item.sha256.clone().unwrap_or_default(),
                item.file_size
                    .map(|size| size.to_string())
                    .unwrap_or_default(),
                item.media_type.clone().unwrap_or_default(),
                item.origin.clone(),
                item.imported_at.to_rfc3339(),
                if item.stored_copy { "sí" } else { "no" }.to_string(),
                item.notes.clone(),
                status_text(item.removed.is_some()).to_string(),
                item.removed
                    .as_ref()
                    .map(|r| r.reason.clone())
                    .unwrap_or_default(),
            ]
        })
        .collect();
    csv_document(
        &[
            "referencia",
            "tipo",
            "etiqueta",
            "valor",
            "sha256",
            "tamano_bytes",
            "tipo_medio",
            "origen",
            "importada_utc",
            "copia_en_boveda",
            "notas",
            "estado",
            "motivo_retirada",
        ],
        rows,
    )
}

/// Escapes text for HTML element content and attribute values.
pub fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

const REPORT_STYLE: &str = "\
body{font-family:Georgia,'Times New Roman',serif;color:#111;margin:2rem auto;max-width:60rem;line-height:1.4}\
h1{font-size:1.6rem;margin-bottom:0}h2{font-size:1.1rem;border-bottom:1px solid #999;margin-top:2rem;padding-bottom:.2rem}\
.id{font-family:monospace;color:#444}.pre{white-space:pre-wrap}\
table{border-collapse:collapse;width:100%;font-size:.8rem;margin-top:.5rem}\
th,td{border:1px solid #bbb;padding:.3rem .4rem;text-align:left;vertical-align:top;word-break:break-word}\
th{background:#eee}.mono{font-family:monospace;font-size:.75rem}\
.note{font-size:.85rem;color:#333}footer{margin-top:2rem;font-size:.75rem;color:#555}\
@media print{body{margin:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}}";

fn push_row(out: &mut String, cells: &[String]) {
    out.push_str("<tr>");
    for cell in cells {
        let _ = write!(out, "<td>{cell}</td>");
    }
    out.push_str("</tr>\n");
}

fn esc_opt(value: Option<&str>) -> String {
    value.map(html_escape).unwrap_or_default()
}

/// Printable HTML report. All user content is escaped; no remote resources are referenced.
pub fn html_report(detail: &CaseDetail, generated_at: DateTime<Utc>) -> String {
    let case = &detail.case;
    let mut out = String::with_capacity(16_384);
    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"es\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n\
         <title>Informe {id}</title>\n<style>{style}</style>\n</head>\n<body>\n",
        id = html_escape(&case.identifier),
        style = REPORT_STYLE,
    );
    let _ = writeln!(
        out,
        "<header><h1>Informe de investigación de incidente</h1><p class=\"id\">{}</p></header>",
        html_escape(&case.identifier)
    );

    out.push_str("<h2>Datos del caso</h2>\n<table>\n");
    let summary_rows = [
        ("Nombre", html_escape(&case.name)),
        ("Estado", html_escape(&text(&case.status))),
        ("Prioridad", html_escape(&text(&case.priority))),
        ("Categoría", html_escape(&text(&case.category))),
        ("Fecha de apertura", html_escape(&case.opened_on)),
        (
            "Última modificación (UTC)",
            html_escape(&case.updated_at.to_rfc3339()),
        ),
    ];
    for (label, value) in summary_rows {
        let _ = writeln!(out, "<tr><th>{label}</th><td>{value}</td></tr>");
    }
    out.push_str("</table>\n");
    let _ = write!(
        out,
        "<h2>Descripción</h2><p class=\"pre\">{}</p>\n<h2>Observaciones</h2><p class=\"pre\">{}</p>\n",
        html_escape(&case.description),
        html_escape(&case.observations)
    );

    out.push_str("<h2>Evidencias</h2>\n<table>\n<tr><th>Referencia</th><th>Tipo</th><th>Etiqueta</th><th>Valor</th><th>SHA-256</th><th>Origen</th><th>Importada (UTC)</th><th>Copia</th><th>Estado</th></tr>\n");
    for item in &detail.evidence {
        push_row(
            &mut out,
            &[
                format!(
                    "<span class=\"mono\">{}</span>",
                    html_escape(&item.reference)
                ),
                html_escape(&text(&item.kind)),
                html_escape(&item.label),
                html_escape(item.value.as_deref().unwrap_or("")),
                format!(
                    "<span class=\"mono\">{}</span>",
                    esc_opt(item.sha256.as_deref())
                ),
                html_escape(&item.origin),
                html_escape(&item.imported_at.to_rfc3339()),
                if item.stored_copy { "sí" } else { "no" }.to_string(),
                html_escape(status_text(item.removed.is_some())),
            ],
        );
        if !item.notes.is_empty() {
            let _ = writeln!(
                out,
                "<tr><td></td><td colspan=\"8\" class=\"pre note\">{}</td></tr>",
                html_escape(&item.notes)
            );
        }
    }
    out.push_str("</table>\n");

    out.push_str("<h2>Indicadores asociados</h2>\n<table>\n<tr><th>Evidencia</th><th>Tipo</th><th>Valor</th><th>Descripción</th><th>Severidad</th><th>Confianza</th><th>Veredicto</th><th>Fuente</th></tr>\n");
    for indicator in &detail.indicators {
        push_row(
            &mut out,
            &[
                html_escape(&indicator.evidence_reference),
                html_escape(&indicator.indicator_type),
                format!(
                    "<span class=\"mono\">{}</span>",
                    html_escape(&indicator.value)
                ),
                html_escape(&indicator.description),
                html_escape(&indicator.severity.as_ref().map(text).unwrap_or_default()),
                html_escape(confidence_label(indicator.confidence)),
                html_escape(verdict_label(indicator.verdict)),
                html_escape(&indicator.source),
            ],
        );
    }
    out.push_str("</table>\n");

    out.push_str("<h2>Cronología (UTC)</h2>\n<table>\n<tr><th>Fecha</th><th>Evento</th><th>Evidencia</th><th>Autor</th><th>Fuente</th><th>Descripción</th><th>Estado</th></tr>\n");
    for entry in &detail.timeline {
        let reference = entry
            .evidence_id
            .and_then(|id| detail.evidence.iter().find(|item| item.id == id))
            .map(|item| item.reference.clone())
            .unwrap_or_default();
        push_row(
            &mut out,
            &[
                html_escape(&entry.occurred_at.to_rfc3339()),
                html_escape(&entry.event),
                html_escape(&reference),
                html_escape(&entry.author),
                html_escape(&entry.source),
                format!(
                    "<span class=\"pre\">{}</span>",
                    html_escape(&entry.description)
                ),
                html_escape(status_text(entry.removed.is_some())),
            ],
        );
    }
    out.push_str("</table>\n");

    out.push_str("<h2>Relaciones</h2>\n<table>\n<tr><th>Origen</th><th>Relación</th><th>Destino</th><th>Nota</th><th>Estado</th></tr>\n");
    for relation in &detail.relations {
        push_row(
            &mut out,
            &[
                format!(
                    "{}: <span class=\"mono\">{}</span>",
                    html_escape(&text(&relation.from.kind)),
                    html_escape(&relation.from.value)
                ),
                html_escape(&text(&relation.relation)),
                format!(
                    "{}: <span class=\"mono\">{}</span>",
                    html_escape(&text(&relation.to.kind)),
                    html_escape(&relation.to.value)
                ),
                html_escape(&relation.note),
                html_escape(status_text(relation.removed.is_some())),
            ],
        );
    }
    out.push_str("</table>\n");

    out.push_str("<h2>Historial de modificaciones</h2>\n<table>\n<tr><th>Fecha (UTC)</th><th>Entidad</th><th>Acción</th><th>Campo</th><th>Anterior</th><th>Nuevo</th><th>Actor</th></tr>\n");
    for change in &detail.history {
        push_row(
            &mut out,
            &[
                html_escape(&change.changed_at.to_rfc3339()),
                html_escape(&change.entity_kind),
                html_escape(&change.action),
                html_escape(change.field.as_deref().unwrap_or("")),
                format!(
                    "<span class=\"pre\">{}</span>",
                    esc_opt(change.old_value.as_deref())
                ),
                format!(
                    "<span class=\"pre\">{}</span>",
                    esc_opt(change.new_value.as_deref())
                ),
                html_escape(&change.actor),
            ],
        );
    }
    out.push_str("</table>\n");

    let _ = write!(
        out,
        "<footer><p class=\"note\">Limitaciones: {}</p><p>Generado el {} por KATIA.</p></footer>\n</body>\n</html>\n",
        html_escape(&LIMITATIONS.join(" ")),
        html_escape(&generated_at.to_rfc3339()),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_every_special_character() {
        assert_eq!(
            html_escape("<script>alert('x')&\"</script>"),
            "&lt;script&gt;alert(&#x27;x&#x27;)&amp;&quot;&lt;/script&gt;"
        );
    }

    #[test]
    fn csv_quotes_and_guards_formulas() {
        assert_eq!(csv_cell("a\"b"), "\"a\"\"b\"");
        assert_eq!(
            csv_cell("=HYPERLINK(\"http://x\")"),
            "\"'=HYPERLINK(\"\"http://x\"\")\""
        );
        assert_eq!(csv_cell("plain, text"), "\"plain, text\"");
    }
}
