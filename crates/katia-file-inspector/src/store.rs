//! Persistence of file inspections in the `file_analysis` table (migration `0012_file.sql`).
//!
//! Stores hashes, the verdict, the risk and the serialized [`FileInspection`]. Never stores the file
//! path or file contents. Timestamps use the fixed-width UTC text of `katia_database::time_text`
//! format (`YYYY-MM-DDTHH:MM:SS.mmmZ`), reproduced here so this crate does not depend on the database
//! crate.

use chrono::{DateTime, SecondsFormat, Utc};
use katia_core::result::{RiskLevel, Verdict};
use katia_core::{KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::report::FileInspection;

/// Row summary for history lists. Contains no result body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAnalysisSummary {
    pub id: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub detected_format: String,
    pub format_mismatch: bool,
    pub verdict: Verdict,
    pub risk: RiskLevel,
    pub created_at: DateTime<Utc>,
}

/// Stores an inspection and returns its identifier.
pub async fn insert(pool: &SqlitePool, inspection: &FileInspection) -> KatiaResult<Uuid> {
    let id = Uuid::new_v4();
    let report = &inspection.report;
    let result_json = serde_json::to_string(inspection)
        .map_err(|_| KatiaError::Internal("serialización de la inspección".into()))?;
    let detected = serde_json::to_value(report.format.detected)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string());
    sqlx::query(
        "INSERT INTO file_analysis (id, file_name, size_bytes, sha256, sha1, md5, detected_format, \
         declared_extension, format_mismatch, verdict, risk, result_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )
    .bind(id.to_string())
    .bind(&report.file_name)
    .bind(i64::try_from(report.size_bytes).unwrap_or(i64::MAX))
    .bind(&report.hashes.sha256)
    .bind(&report.hashes.sha1)
    .bind(&report.hashes.md5)
    .bind(detected)
    .bind(report.format.declared_extension.clone())
    .bind(i64::from(report.format.mismatch))
    .bind(verdict_text(inspection.result.verdict)?)
    .bind(risk_text(inspection.result.risk)?)
    .bind(result_json)
    .bind(to_db(inspection.result.analyzed_at))
    .execute(pool)
    .await
    .map_err(|_| KatiaError::Storage("fallo al guardar el análisis de archivo".into()))?;
    Ok(id)
}

/// Most recent analyses, newest first. `limit` is clamped to 1..=500.
pub async fn list_recent(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<FileAnalysisSummary>> {
    let rows = sqlx::query(
        "SELECT id, file_name, size_bytes, sha256, detected_format, format_mismatch, verdict, risk, created_at \
         FROM file_analysis ORDER BY created_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 500)))
    .fetch_all(pool)
    .await
    .map_err(|_| KatiaError::Storage("fallo al leer análisis de archivo".into()))?;

    rows.iter()
        .map(|row| {
            let read = |_| KatiaError::Storage("fallo al leer análisis de archivo".into());
            let size: i64 = row.try_get("size_bytes").map_err(read)?;
            let mismatch: i64 = row.try_get("format_mismatch").map_err(read)?;
            let verdict: String = row.try_get("verdict").map_err(read)?;
            let risk: String = row.try_get("risk").map_err(read)?;
            let created: String = row.try_get("created_at").map_err(read)?;
            Ok(FileAnalysisSummary {
                id: row.try_get("id").map_err(read)?,
                file_name: row.try_get("file_name").map_err(read)?,
                size_bytes: u64::try_from(size).unwrap_or(0),
                sha256: row.try_get("sha256").map_err(read)?,
                detected_format: row.try_get("detected_format").map_err(read)?,
                format_mismatch: mismatch != 0,
                verdict: verdict_from_text(&verdict)?,
                risk: risk_from_text(&risk)?,
                created_at: from_db(&created)?,
            })
        })
        .collect()
}

/// Loads one stored inspection by identifier.
pub async fn get(pool: &SqlitePool, id: &str) -> KatiaResult<Option<FileInspection>> {
    let row = sqlx::query("SELECT result_json FROM file_analysis WHERE id = ?1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|_| KatiaError::Storage("fallo al leer análisis de archivo".into()))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let json: String = row
        .try_get("result_json")
        .map_err(|_| KatiaError::Storage("fallo al leer análisis de archivo".into()))?;
    let inspection = serde_json::from_str(&json)
        .map_err(|_| KatiaError::Storage("análisis almacenado no válido".into()))?;
    Ok(Some(inspection))
}

fn verdict_text(verdict: Verdict) -> KatiaResult<String> {
    enum_text(&verdict)
}

fn risk_text(risk: RiskLevel) -> KatiaResult<String> {
    enum_text(&risk)
}

fn verdict_from_text(text: &str) -> KatiaResult<Verdict> {
    enum_from_text(text)
}

fn risk_from_text(text: &str) -> KatiaResult<RiskLevel> {
    enum_from_text(text)
}

fn enum_text<T: Serialize>(value: &T) -> KatiaResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(KatiaError::Internal("serialización de enumeración".into())),
    }
}

fn enum_from_text<T: serde::de::DeserializeOwned>(text: &str) -> KatiaResult<T> {
    serde_json::from_value(serde_json::Value::String(text.to_string()))
        .map_err(|_| KatiaError::Storage("valor de enumeración almacenado no válido".into()))
}

fn to_db(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn from_db(text: &str) -> KatiaResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| KatiaError::Storage("marca temporal almacenada no válida".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::{InspectOptions, inspect_local};
    use crate::report::FileInspection;
    use crate::reputation::{NoReputationSource, check_reputation};
    use katia_core::safe_fs::validate_regular_file;
    use sqlx::sqlite::SqlitePoolOptions;

    #[tokio::test]
    async fn insert_list_and_get_roundtrip() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("pool");
        sqlx::query(include_str!("../../../migrations/0012_file.sql"))
            .execute(&pool)
            .await
            .expect("migration");

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("note.txt");
        std::fs::write(&path, b"hello").expect("write");
        let file = validate_regular_file(&path, 1024).expect("validate");
        let report = inspect_local(&file, &InspectOptions::default()).expect("inspect");
        let check = check_reputation(&NoReputationSource, &report.hashes.sha256, false).await;
        let inspection = FileInspection::assemble(report, check, Vec::new());

        let id = insert(&pool, &inspection).await.expect("insert");
        let list = list_recent(&pool, 10).await.expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].sha256, inspection.report.hashes.sha256);
        assert_eq!(list[0].verdict, Verdict::NoKnownDetections);

        let loaded = get(&pool, &id.to_string())
            .await
            .expect("get")
            .expect("found");
        assert_eq!(loaded, inspection);
        assert!(get(&pool, "missing").await.expect("get").is_none());
    }
}
