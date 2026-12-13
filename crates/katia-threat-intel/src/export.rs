//! Export of analysis results and indicator records to JSON and CSV.
//!
//! CSV cells that start with a spreadsheet formula trigger (`= + - @`, tab, CR) are prefixed
//! with an apostrophe, so exported files cannot run formulas when opened in a spreadsheet.

use katia_core::result::AnalysisResult;
use katia_core::{KatiaError, KatiaResult};
use serde::Serialize;

use crate::store::IndicatorDetail;

/// Export format chosen by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Json,
    Csv,
}

/// Neutralizes spreadsheet formula triggers in one CSV cell.
pub fn safe_cell(value: &str) -> String {
    match value.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{value}"),
        _ => value.to_string(),
    }
}

fn enum_text<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text,
        _ => String::new(),
    }
}

fn write_csv(rows: &[Vec<String>]) -> KatiaResult<String> {
    let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());
    for row in rows {
        let cells: Vec<String> = row.iter().map(|cell| safe_cell(cell)).collect();
        writer
            .write_record(&cells)
            .map_err(|_| KatiaError::Internal("escritura CSV".into()))?;
    }
    let bytes = writer
        .into_inner()
        .map_err(|_| KatiaError::Internal("escritura CSV".into()))?;
    String::from_utf8(bytes).map_err(|_| KatiaError::Internal("codificación CSV".into()))
}

/// Pretty JSON of one analysis result.
pub fn result_json(result: &AnalysisResult) -> KatiaResult<String> {
    serde_json::to_string_pretty(result)
        .map_err(|_| KatiaError::Internal("serialización JSON".into()))
}

/// CSV of one analysis result: one row per summary item, indicator, evidence and source.
pub fn result_csv(result: &AnalysisResult) -> KatiaResult<String> {
    let mut rows = vec![
        ["seccion", "etiqueta", "valor", "origen", "detalle"]
            .map(String::from)
            .to_vec(),
        vec![
            "resumen".into(),
            result.tool.clone(),
            result.summary.clone(),
            enum_text(&result.verdict),
            enum_text(&result.risk),
        ],
    ];
    for indicator in &result.indicators {
        rows.push(vec![
            "indicador".into(),
            indicator.title.clone(),
            indicator.detail.clone(),
            enum_text(&indicator.confidence),
            enum_text(&indicator.severity),
        ]);
    }
    for item in &result.evidence {
        rows.push(vec![
            "evidencia".into(),
            item.label.clone(),
            item.value.clone(),
            item.source.clone(),
            String::new(),
        ]);
    }
    for source in &result.sources {
        rows.push(vec![
            "fuente".into(),
            source.source.clone(),
            enum_text(&source.state),
            source.last_sync.map(|t| t.to_rfc3339()).unwrap_or_default(),
            format!(
                "límites: {} | términos: {}",
                source.limits.clone().unwrap_or_default(),
                source.terms.clone().unwrap_or_default()
            ),
        ]);
    }
    for limitation in &result.limitations {
        rows.push(vec![
            "limitacion".into(),
            String::new(),
            limitation.clone(),
            String::new(),
            String::new(),
        ]);
    }
    write_csv(&rows)
}

/// Pretty JSON of an indicator record (classification, notes, relations).
pub fn indicator_json(detail: &IndicatorDetail) -> KatiaResult<String> {
    serde_json::to_string_pretty(detail)
        .map_err(|_| KatiaError::Internal("serialización JSON".into()))
}

/// CSV of an indicator record: notes and relations.
pub fn indicator_csv(detail: &IndicatorDetail) -> KatiaResult<String> {
    let mut rows = vec![
        ["seccion", "tipo", "valor", "relacionado_con", "fecha"]
            .map(String::from)
            .to_vec(),
    ];
    if let Some(indicator) = &detail.indicator {
        rows.push(vec![
            "indicador".into(),
            enum_text(&indicator.kind),
            indicator.value.clone(),
            enum_text(&indicator.classification),
            indicator.created_at.to_rfc3339(),
        ]);
    }
    for note in &detail.notes {
        rows.push(vec![
            "nota".into(),
            String::new(),
            note.body.clone(),
            String::new(),
            note.created_at.to_rfc3339(),
        ]);
    }
    for relation in &detail.relations {
        rows.push(vec![
            "relacion".into(),
            enum_text(&relation.relation_kind),
            format!("{} -> {}", relation.source.value, relation.target.value),
            relation.note.clone().unwrap_or_default(),
            relation.created_at.to_rfc3339(),
        ]);
    }
    write_csv(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formula_triggers_are_neutralized() {
        assert_eq!(safe_cell("=HYPERLINK(\"x\")"), "'=HYPERLINK(\"x\")");
        assert_eq!(safe_cell("+1"), "'+1");
        assert_eq!(safe_cell("@SUM"), "'@SUM");
        assert_eq!(safe_cell("example.com"), "example.com");
    }

    #[test]
    fn csv_quotes_commas_and_neutralizes_cells() {
        let rows = vec![vec!["a,b".to_string(), "=cmd".to_string()]];
        let text = write_csv(&rows).expect("csv");
        assert_eq!(text, "\"a,b\",'=cmd\n");
    }

    #[test]
    fn result_export_contains_five_verdict_safe_fields() {
        let result = AnalysisResult::new("threat_lookup", "resumen de prueba");
        let json = result_json(&result).expect("json");
        assert!(json.contains("\"verdict\""));
        let csv = result_csv(&result).expect("csv");
        assert!(csv.starts_with("seccion,etiqueta,valor,origen,detalle"));
    }
}
