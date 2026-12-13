//! Investigation history (`investigation_history`): one row per completed analysis.

use chrono::{DateTime, Utc};
use katia_core::{AnalysisResult, KatiaError, KatiaResult, RiskLevel, Verdict};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::{enum_from_text, enum_text, storage_error, time_text};

#[derive(Debug, Clone, PartialEq)]
pub struct HistoryEntry {
    pub id: Uuid,
    pub tool: String,
    pub title: String,
    pub verdict: Option<Verdict>,
    pub risk: Option<RiskLevel>,
    pub job_id: Option<Uuid>,
    pub result_json: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl HistoryEntry {
    /// Builds an entry from a finished analysis.
    pub fn from_analysis(
        title: impl Into<String>,
        result: &AnalysisResult,
        job_id: Option<Uuid>,
    ) -> KatiaResult<Self> {
        let result_json = serde_json::to_string(result)
            .map_err(|_| KatiaError::Internal("serialización de resultado".into()))?;
        Ok(Self {
            id: Uuid::new_v4(),
            tool: result.tool.clone(),
            title: title.into(),
            verdict: Some(result.verdict),
            risk: Some(result.risk),
            job_id,
            result_json: Some(result_json),
            created_at: Utc::now(),
        })
    }
}

pub async fn insert(pool: &SqlitePool, entry: &HistoryEntry) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO investigation_history (id, tool, title, verdict, risk, job_id, result_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(entry.id.to_string())
    .bind(&entry.tool)
    .bind(&entry.title)
    .bind(entry.verdict.as_ref().map(enum_text).transpose()?)
    .bind(entry.risk.as_ref().map(enum_text).transpose()?)
    .bind(entry.job_id.map(|id| id.to_string()))
    .bind(&entry.result_json)
    .bind(time_text::to_db(entry.created_at))
    .execute(pool)
    .await
    .map_err(storage_error("guardar historial"))?;
    Ok(())
}

/// Most recent history entries, newest first. `limit` is clamped to 1..=500.
pub async fn list_recent(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<HistoryEntry>> {
    let rows = sqlx::query(
        "SELECT id, tool, title, verdict, risk, job_id, result_json, created_at \
         FROM investigation_history ORDER BY created_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 500)))
    .fetch_all(pool)
    .await
    .map_err(storage_error("leer historial"))?;

    rows.iter()
        .map(|row| {
            let e = || storage_error("leer historial");
            let id: String = row.try_get("id").map_err(|err| e()(err))?;
            let verdict: Option<String> = row.try_get("verdict").map_err(|err| e()(err))?;
            let risk: Option<String> = row.try_get("risk").map_err(|err| e()(err))?;
            let job_id: Option<String> = row.try_get("job_id").map_err(|err| e()(err))?;
            let created: String = row.try_get("created_at").map_err(|err| e()(err))?;
            Ok(HistoryEntry {
                id: Uuid::parse_str(&id)
                    .map_err(|_| KatiaError::Storage("identificador no válido".into()))?,
                tool: row.try_get("tool").map_err(|err| e()(err))?,
                title: row.try_get("title").map_err(|err| e()(err))?,
                verdict: verdict.as_deref().map(enum_from_text).transpose()?,
                risk: risk.as_deref().map(enum_from_text).transpose()?,
                job_id: job_id
                    .as_deref()
                    .map(Uuid::parse_str)
                    .transpose()
                    .map_err(|_| KatiaError::Storage("identificador no válido".into()))?,
                result_json: row.try_get("result_json").map_err(|err| e()(err))?,
                created_at: time_text::from_db(&created)?,
            })
        })
        .collect()
}
