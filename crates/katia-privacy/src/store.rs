//! Persistence for the privacy module: `privacy_analysis` and `privacy_clean_exports`.
//! Stores masked results only. Raw values, paths and file contents are never written.

use chrono::{DateTime, SecondsFormat, Utc};
use katia_core::result::{RiskLevel, Verdict};
use katia_core::{KatiaError, KatiaResult};
use serde::Serialize;
use sqlx::{Row, SqlitePool};

use crate::analysis::PrivacyAnalysis;
use crate::clean::CleanExportReport;
use crate::model::FindingGroup;

/// One row of the analysis history.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrivacyAnalysisSummary {
    pub id: String,
    pub file_name: String,
    pub format: String,
    pub verdict: Verdict,
    pub risk: RiskLevel,
    pub findings_count: i64,
    pub gps_present: bool,
    pub created_at: DateTime<Utc>,
}

/// Stored analysis loaded from history (masked result only; raw findings are never persisted).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrivacyStoredAnalysis {
    pub id: String,
    pub file_name: String,
    pub format: String,
    pub verdict: Verdict,
    pub risk: RiskLevel,
    pub findings_count: i64,
    pub gps_present: bool,
    pub created_at: DateTime<Utc>,
    pub result: katia_core::result::AnalysisResult,
}

fn to_db(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn from_db(text: &str) -> KatiaResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| KatiaError::Storage("marca temporal almacenada no válida".into()))
}

fn snake<T: Serialize>(value: &T) -> KatiaResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(KatiaError::Internal("serialización de enumeración".into())),
    }
}

fn from_snake<T: serde::de::DeserializeOwned>(text: &str) -> KatiaResult<T> {
    serde_json::from_value(serde_json::Value::String(text.to_string()))
        .map_err(|_| KatiaError::Storage("valor almacenado no válido".into()))
}

fn storage(operation: &'static str) -> impl FnOnce(sqlx::Error) -> KatiaError {
    move |_| {
        tracing::warn!(operation, "fallo de base de datos");
        KatiaError::Storage(format!("fallo al {operation}"))
    }
}

fn read_error(_: sqlx::Error) -> KatiaError {
    KatiaError::Storage("fallo al leer análisis de privacidad".into())
}

/// Stores one analysis (masked result only).
pub async fn insert_analysis(pool: &SqlitePool, analysis: &PrivacyAnalysis) -> KatiaResult<()> {
    let result_json = serde_json::to_string(&analysis.result)
        .map_err(|_| KatiaError::Internal("serialización de resultado".into()))?;
    let gps_present = analysis
        .findings
        .iter()
        .any(|f| f.group == FindingGroup::Gps);
    sqlx::query(
        "INSERT INTO privacy_analysis \
         (id, file_name, file_sha256, size_bytes, format, verdict, risk, findings_count, gps_present, result_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .bind(&analysis.analysis_id)
    .bind(&analysis.file_name)
    .bind(&analysis.file_sha256)
    .bind(i64::try_from(analysis.size_bytes).unwrap_or(i64::MAX))
    .bind(snake(&analysis.format)?)
    .bind(snake(&analysis.result.verdict)?)
    .bind(snake(&analysis.result.risk)?)
    .bind(i64::try_from(analysis.findings.len()).unwrap_or(i64::MAX))
    .bind(i64::from(gps_present))
    .bind(result_json)
    .bind(to_db(analysis.created_at))
    .execute(pool)
    .await
    .map_err(storage("guardar el análisis de privacidad"))?;
    Ok(())
}

/// Stores the comparison of one clean export. Hashes and counts only.
pub async fn insert_clean_export(pool: &SqlitePool, report: &CleanExportReport) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO privacy_clean_exports \
         (id, original_sha256, copy_sha256, copy_file_name, original_size, copy_size, removed_count, original_findings, copy_findings, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&report.original_sha256)
    .bind(&report.copy_sha256)
    .bind(&report.copy_file_name)
    .bind(i64::try_from(report.original_size).unwrap_or(i64::MAX))
    .bind(i64::try_from(report.copy_size).unwrap_or(i64::MAX))
    .bind(i64::try_from(report.removed_items).unwrap_or(i64::MAX))
    .bind(i64::try_from(report.original_findings).unwrap_or(i64::MAX))
    .bind(i64::try_from(report.copy_findings).unwrap_or(i64::MAX))
    .bind(to_db(report.created_at))
    .execute(pool)
    .await
    .map_err(storage("guardar la exportación limpia"))?;
    Ok(())
}

/// Most recent analyses, newest first. `limit` is clamped to 1..=500.
pub async fn list_recent(
    pool: &SqlitePool,
    limit: u32,
) -> KatiaResult<Vec<PrivacyAnalysisSummary>> {
    let rows = sqlx::query(
        "SELECT id, file_name, format, verdict, risk, findings_count, gps_present, created_at \
         FROM privacy_analysis ORDER BY created_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 500)))
    .fetch_all(pool)
    .await
    .map_err(storage("leer análisis de privacidad"))?;

    rows.iter()
        .map(|row| {
            let verdict: String = row.try_get("verdict").map_err(read_error)?;
            let risk: String = row.try_get("risk").map_err(read_error)?;
            let created: String = row.try_get("created_at").map_err(read_error)?;
            let gps: i64 = row.try_get("gps_present").map_err(read_error)?;
            Ok(PrivacyAnalysisSummary {
                id: row.try_get("id").map_err(read_error)?,
                file_name: row.try_get("file_name").map_err(read_error)?,
                format: row.try_get("format").map_err(read_error)?,
                verdict: from_snake(&verdict)?,
                risk: from_snake(&risk)?,
                findings_count: row.try_get("findings_count").map_err(read_error)?,
                gps_present: gps != 0,
                created_at: from_db(&created)?,
            })
        })
        .collect()
}

/// Loads one stored analysis by id.
pub async fn get_analysis(pool: &SqlitePool, id: &str) -> KatiaResult<PrivacyStoredAnalysis> {
    let row = sqlx::query(
        "SELECT id, file_name, format, verdict, risk, findings_count, gps_present, result_json, created_at \
         FROM privacy_analysis WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(storage("leer análisis de privacidad"))?
    .ok_or_else(|| KatiaError::NotFound("análisis de privacidad no encontrado".into()))?;

    let verdict: String = row.try_get("verdict").map_err(read_error)?;
    let risk: String = row.try_get("risk").map_err(read_error)?;
    let created: String = row.try_get("created_at").map_err(read_error)?;
    let gps: i64 = row.try_get("gps_present").map_err(read_error)?;
    let result_json: String = row.try_get("result_json").map_err(read_error)?;
    let result = serde_json::from_str(&result_json)
        .map_err(|_| KatiaError::Storage("resultado de privacidad almacenado no válido".into()))?;

    Ok(PrivacyStoredAnalysis {
        id: row.try_get("id").map_err(read_error)?,
        file_name: row.try_get("file_name").map_err(read_error)?,
        format: row.try_get("format").map_err(read_error)?,
        verdict: from_snake(&verdict)?,
        risk: from_snake(&risk)?,
        findings_count: row.try_get("findings_count").map_err(read_error)?,
        gps_present: gps != 0,
        created_at: from_db(&created)?,
        result,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::analyze;
    use crate::clean::{build_clean_copy, compare};
    use crate::fixtures::sample_jpeg;
    use crate::inspector::inspect;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn memory_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("in-memory sqlite");
        sqlx::raw_sql(include_str!("../../../migrations/0013_privacy.sql"))
            .execute(&pool)
            .await
            .expect("privacy migration applies");
        pool
    }

    #[tokio::test]
    async fn stores_and_lists_analyses_and_exports() {
        let pool = memory_pool().await;
        let analysis = analyze("foto.jpg", &sample_jpeg());
        insert_analysis(&pool, &analysis)
            .await
            .expect("insert analysis");

        let listed = list_recent(&pool, 10).await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].file_name, "foto.jpg");
        assert_eq!(listed[0].verdict, Verdict::SuspiciousHeuristic);
        assert!(listed[0].gps_present);
        assert_eq!(listed[0].findings_count, analysis.findings.len() as i64);

        let report = inspect(&sample_jpeg());
        let copy = build_clean_copy(&sample_jpeg()).expect("cleanable");
        let comparison = compare(&report, "foto_limpia.jpg", &copy.bytes, copy.removals);
        insert_clean_export(&pool, &comparison)
            .await
            .expect("insert export");
        let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM privacy_clean_exports")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(stored, 1);
    }

    #[tokio::test]
    async fn stored_result_is_masked() {
        let pool = memory_pool().await;
        let analysis = analyze("foto.jpg", &sample_jpeg());
        insert_analysis(&pool, &analysis).await.expect("insert");
        let json: String = sqlx::query_scalar("SELECT result_json FROM privacy_analysis")
            .fetch_one(&pool)
            .await
            .expect("row");
        assert!(!json.contains("Ana Lopez"));
        assert!(!json.contains("41.4"));
    }
}
