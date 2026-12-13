//! Local IOC feed import (CSV or JSON) and the local source adapter.
//!
//! Strict validation: every row must validate as an indicator, a declared kind must match the
//! classification of the value, labels are length-limited and free of control characters.
//! Invalid rows are counted and reported by line number only, never with their content.
//! The caller bounds the file size before calling [`parse_feed`].

use std::fmt;

use katia_core::result::Evidence;
use katia_core::{KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::adapter::{BoxFuture, Lookup, LookupCtx, SourceAdapter, SourceKind, SourceMeta};
use crate::ioc::{Indicator, IndicatorKind};
use crate::store;

/// Maximum rows accepted per import.
pub const MAX_FEED_ROWS: usize = 50_000;
/// Maximum label length in characters.
pub const MAX_LABEL_CHARS: usize = 200;
/// Maximum number of rejection messages returned.
const MAX_REPORTED_ERRORS: usize = 10;

/// Declared file format. The file extension is never trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedFormat {
    Csv,
    Json,
}

/// One validated row ready to store.
#[derive(Debug, Clone, PartialEq)]
pub struct FeedRow {
    pub indicator: Indicator,
    pub label: Option<String>,
}

/// Outcome of parsing a feed.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ParsedFeed {
    pub rows: Vec<FeedRow>,
    pub rejected: usize,
    /// Up to 10 messages of the form `línea N: motivo`. Never contains indicator values.
    pub errors: Vec<String>,
}

impl fmt::Display for FeedFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Csv => "csv",
            Self::Json => "json",
        })
    }
}

/// Parses and validates a feed. Fails only when the file as a whole is unusable.
pub fn parse_feed(bytes: &[u8], format: FeedFormat) -> KatiaResult<ParsedFeed> {
    let mut parsed = ParsedFeed::default();
    match format {
        FeedFormat::Csv => parse_csv(bytes, &mut parsed)?,
        FeedFormat::Json => parse_json(bytes, &mut parsed)?,
    }
    Ok(parsed)
}

fn reject(parsed: &mut ParsedFeed, line: usize, reason: &str) {
    parsed.rejected += 1;
    if parsed.errors.len() < MAX_REPORTED_ERRORS {
        parsed.errors.push(format!("línea {line}: {reason}"));
    }
}

fn check_capacity(parsed: &ParsedFeed) -> KatiaResult<()> {
    if parsed.rows.len() + parsed.rejected > MAX_FEED_ROWS {
        return Err(KatiaError::InvalidInput(format!(
            "la lista supera el máximo de {MAX_FEED_ROWS} filas"
        )));
    }
    Ok(())
}

/// Validates one row. Returns a reason (without the value) when invalid.
fn validate_row(
    value: &str,
    declared_kind: Option<&str>,
    label: Option<&str>,
) -> Result<FeedRow, &'static str> {
    let indicator = Indicator::parse(value).map_err(|_| "valor no válido")?;
    if let Some(kind) = declared_kind.map(str::trim).filter(|k| !k.is_empty())
        && IndicatorKind::from_text(kind) != Some(indicator.kind)
    {
        return Err("el tipo declarado no coincide con el valor");
    }
    let label = match label.map(str::trim).filter(|l| !l.is_empty()) {
        None => None,
        Some(text) => {
            if text.chars().count() > MAX_LABEL_CHARS || text.chars().any(char::is_control) {
                return Err("etiqueta no válida");
            }
            Some(text.to_string())
        }
    };
    Ok(FeedRow { indicator, label })
}

fn parse_csv(bytes: &[u8], parsed: &mut ParsedFeed) -> KatiaResult<()> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(bytes);
    let headers: Vec<String> = reader
        .headers()
        .map_err(|_| KatiaError::InvalidInput("cabecera CSV no válida".into()))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let column = |name: &str| headers.iter().position(|h| h == name);
    let value_col = column("value")
        .ok_or_else(|| KatiaError::InvalidInput("el CSV necesita una columna `value`".into()))?;
    let kind_col = column("kind");
    let label_col = column("label");

    for record in reader.records() {
        let Ok(record) = record else {
            // The line number is unknown here; report the rejection without a line.
            parsed.rejected += 1;
            if parsed.errors.len() < MAX_REPORTED_ERRORS {
                parsed.errors.push("fila CSV no válida".to_string());
            }
            check_capacity(parsed)?;
            continue;
        };
        let line = record
            .position()
            .map_or(0, |p| usize::try_from(p.line()).unwrap_or(0));
        let value = record.get(value_col).unwrap_or("");
        let kind = kind_col.and_then(|i| record.get(i));
        let label = label_col.and_then(|i| record.get(i));
        match validate_row(value, kind, label) {
            Ok(row) => parsed.rows.push(row),
            Err(reason) => reject(parsed, line, reason),
        }
        check_capacity(parsed)?;
    }
    Ok(())
}

fn parse_json(bytes: &[u8], parsed: &mut ParsedFeed) -> KatiaResult<()> {
    let document: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| KatiaError::InvalidInput("JSON no válido".into()))?;
    let items = match &document {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(map) => match map.get("indicators") {
            Some(serde_json::Value::Array(items)) => items,
            _ => {
                return Err(KatiaError::InvalidInput(
                    "formato JSON no admitido: se espera una lista o un objeto con `indicators`"
                        .into(),
                ));
            }
        },
        _ => {
            return Err(KatiaError::InvalidInput(
                "formato JSON no admitido: se espera una lista o un objeto con `indicators`".into(),
            ));
        }
    };
    for (index, item) in items.iter().enumerate() {
        let line = index + 1;
        let Some(object) = item.as_object() else {
            reject(parsed, line, "el elemento no es un objeto");
            check_capacity(parsed)?;
            continue;
        };
        let value = object.get("value").and_then(serde_json::Value::as_str);
        let kind = object.get("kind").and_then(serde_json::Value::as_str);
        let label = object.get("label").and_then(serde_json::Value::as_str);
        match value {
            None => reject(parsed, line, "falta el campo `value` o no es texto"),
            Some(value) => match validate_row(value, kind, label) {
                Ok(row) => parsed.rows.push(row),
                Err(reason) => reject(parsed, line, reason),
            },
        }
        check_capacity(parsed)?;
    }
    Ok(())
}

/// Local source: answers from imported feeds stored in SQLite. Works offline.
pub struct LocalFeedAdapter {
    pool: SqlitePool,
}

impl LocalFeedAdapter {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

impl SourceAdapter for LocalFeedAdapter {
    fn meta(&self) -> SourceMeta {
        SourceMeta {
            id: "local_feed",
            label: "Listas locales importadas",
            kind: SourceKind::Local,
            auth: "Ninguna. Son listas que usted importa desde archivos CSV o JSON.",
            requires_key: false,
            limits: "Tamaño máximo del archivo según ajustes; 50 000 filas por importación.",
            terms: "Usted es responsable de la licencia y procedencia de cada lista importada.",
            availability: "Siempre disponible. No requiere red.",
        }
    }

    fn supports(&self, _kind: IndicatorKind) -> bool {
        true
    }

    fn lookup<'a>(
        &'a self,
        indicator: &'a Indicator,
        _ctx: LookupCtx<'a>,
    ) -> BoxFuture<'a, KatiaResult<Lookup>> {
        Box::pin(async move {
            let hits = store::local_hits(&self.pool, indicator).await?;
            if hits.is_empty() {
                return Ok(Lookup::NotListed);
            }
            let evidence = hits
                .iter()
                .map(|hit| Evidence {
                    label: format!("lista: {}", hit.feed_name),
                    value: hit
                        .label
                        .clone()
                        .unwrap_or_else(|| "sin etiqueta".to_string()),
                    source: "source:local_feed".to_string(),
                })
                .collect();
            Ok(Lookup::Listed {
                // A user-imported list is not a confirmation by a verifiable source.
                confirmed: false,
                summary: format!(
                    "Aparece en {} lista(s) local(es) importada(s) por el usuario",
                    hits.len()
                ),
                evidence,
            })
        })
    }

    fn test<'a>(&'a self, _ctx: LookupCtx<'a>) -> BoxFuture<'a, KatiaResult<()>> {
        Box::pin(async move {
            store::local_entry_count(&self.pool).await?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &str = "kind,value,label\n\
        ipv4,192.0.2.10,campaña de prueba\n\
        domain,example.com,\n\
        ,https://example.org/a,url sin tipo\n\
        ipv4,example.net,tipo incorrecto\n\
        sha256,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,hash\n\
        domain,bad..name,dominio roto\n";

    #[test]
    fn csv_rows_are_validated_and_bad_rows_counted() {
        let parsed = parse_feed(CSV.as_bytes(), FeedFormat::Csv).expect("parses");
        assert_eq!(parsed.rows.len(), 4);
        assert_eq!(parsed.rejected, 2);
        assert_eq!(parsed.rows[0].indicator.kind, IndicatorKind::Ipv4);
        assert_eq!(parsed.rows[1].label, None);
        assert_eq!(parsed.rows[2].indicator.kind, IndicatorKind::Url);
        assert!(parsed.errors.iter().all(|e| e.starts_with("línea ")));
        // Rejection messages never echo the value.
        assert!(parsed.errors.iter().all(|e| !e.contains("example.net")));
    }

    #[test]
    fn csv_without_value_column_is_refused() {
        let result = parse_feed(b"kind,label\nipv4,x\n", FeedFormat::Csv);
        assert!(matches!(result, Err(KatiaError::InvalidInput(_))));
    }

    #[test]
    fn json_accepts_list_and_indicators_object() {
        let list =
            br#"[{"value":"192.0.2.1","label":"a"},{"value":"example.com","kind":"domain"}]"#;
        let parsed = parse_feed(list, FeedFormat::Json).expect("list");
        assert_eq!(parsed.rows.len(), 2);

        let wrapped = br#"{"indicators":[{"value":"not a thing!"},{"value":42}]}"#;
        let parsed = parse_feed(wrapped, FeedFormat::Json).expect("object");
        assert_eq!(parsed.rows.len(), 0);
        assert_eq!(parsed.rejected, 2);
    }

    #[test]
    fn json_rejects_unknown_shapes() {
        assert!(parse_feed(br#"{"other":1}"#, FeedFormat::Json).is_err());
        assert!(parse_feed(b"not json", FeedFormat::Json).is_err());
    }

    #[test]
    fn oversized_label_is_rejected() {
        let label = "x".repeat(MAX_LABEL_CHARS + 1);
        let csv = format!("value,label\n192.0.2.1,{label}\n");
        let parsed = parse_feed(csv.as_bytes(), FeedFormat::Csv).expect("parses");
        assert_eq!(parsed.rows.len(), 0);
        assert_eq!(parsed.rejected, 1);
    }
}
