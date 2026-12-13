//! Persistence of phishing analyses. Uses the shared database pool.
//!
//! - Table `phishing_analysis` (migration `0011_phishing.sql`): SHA-256, size, verdict, risk and the
//!   serialized report. The analyzed content itself is never stored.
//! - One entry in `investigation_history` (shared repository) so the analysis appears in the global history.

use katia_core::{KatiaError, KatiaResult, RiskLevel, Verdict};
use katia_database::history::HistoryEntry;
use katia_database::time_text;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::model::{InputKind, PhishingHistoryItem, PhishingReport};

fn storage(operation: &'static str) -> impl FnOnce(sqlx::Error) -> KatiaError {
    move |_| {
        tracing::warn!(operation, "fallo de base de datos en análisis de phishing");
        KatiaError::Storage(format!("fallo al {operation}"))
    }
}

fn enum_text<T: Serialize>(value: &T) -> KatiaResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(KatiaError::Internal("serialización de enumeración".into())),
    }
}

fn enum_from_text<T: DeserializeOwned>(text: &str) -> KatiaResult<T> {
    serde_json::from_value(serde_json::Value::String(text.to_string()))
        .map_err(|_| KatiaError::Storage("valor de enumeración almacenado no válido".into()))
}

/// Stores an analysis and returns its id.
pub async fn save(pool: &SqlitePool, report: &PhishingReport) -> KatiaResult<String> {
    let id = Uuid::new_v4().to_string();
    let title = format!(
        "Estafas y phishing: {} ({} indicadores)",
        report.input_kind.label(),
        report.result.indicators.len()
    );
    let history = HistoryEntry::from_analysis(title, &report.result, None)?;
    katia_database::history::insert(pool, &history).await?;

    let report_json = serde_json::to_string(report)
        .map_err(|_| KatiaError::Internal("serialización del informe".into()))?;
    let indicator_count = i64::try_from(report.result.indicators.len()).unwrap_or(i64::MAX);
    sqlx::query(
        "INSERT INTO phishing_analysis (id, input_kind, input_sha256, input_bytes, verdict, risk, \
         indicator_count, summary, report_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(&id)
    .bind(enum_text(&report.input_kind)?)
    .bind(&report.input_sha256)
    .bind(i64::try_from(report.input_bytes).unwrap_or(i64::MAX))
    .bind(enum_text(&report.result.verdict)?)
    .bind(enum_text(&report.result.risk)?)
    .bind(indicator_count)
    .bind(&report.result.summary)
    .bind(report_json)
    .bind(time_text::to_db(chrono::Utc::now()))
    .execute(pool)
    .await
    .map_err(storage("guardar análisis de phishing"))?;
    Ok(id)
}

/// Most recent analyses, newest first. `limit` is clamped to 1..=200.
pub async fn list(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<PhishingHistoryItem>> {
    let rows = sqlx::query(
        "SELECT id, input_kind, verdict, risk, indicator_count, summary, created_at \
         FROM phishing_analysis ORDER BY created_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 200)))
    .fetch_all(pool)
    .await
    .map_err(storage("leer historial de phishing"))?;

    rows.iter()
        .map(|row| {
            let read = |error: sqlx::Error| {
                tracing::warn!("fila de análisis de phishing no legible");
                let _ = error;
                KatiaError::Storage("fila de análisis no legible".into())
            };
            let input_kind: String = row.try_get("input_kind").map_err(read)?;
            let verdict: String = row.try_get("verdict").map_err(read)?;
            let risk: String = row.try_get("risk").map_err(read)?;
            let indicator_count: i64 = row.try_get("indicator_count").map_err(read)?;
            let created_at: String = row.try_get("created_at").map_err(read)?;
            Ok(PhishingHistoryItem {
                id: row.try_get("id").map_err(read)?,
                input_kind: enum_from_text::<InputKind>(&input_kind)?,
                verdict: enum_from_text::<Verdict>(&verdict)?,
                risk: enum_from_text::<RiskLevel>(&risk)?,
                indicator_count: u32::try_from(indicator_count).unwrap_or(0),
                summary: row.try_get("summary").map_err(read)?,
                created_at,
            })
        })
        .collect()
}

/// Full report of one stored analysis.
pub async fn get(pool: &SqlitePool, id: &str) -> KatiaResult<PhishingReport> {
    let uuid =
        Uuid::parse_str(id).map_err(|_| KatiaError::NotFound("análisis de phishing".into()))?;
    let row = sqlx::query("SELECT report_json FROM phishing_analysis WHERE id = ?1")
        .bind(uuid.to_string())
        .fetch_optional(pool)
        .await
        .map_err(storage("leer análisis de phishing"))?
        .ok_or_else(|| KatiaError::NotFound("análisis de phishing".into()))?;
    let json: String = row
        .try_get("report_json")
        .map_err(storage("leer análisis de phishing"))?;
    serde_json::from_str(&json)
        .map_err(|_| KatiaError::Storage("informe almacenado no válido".into()))
}
