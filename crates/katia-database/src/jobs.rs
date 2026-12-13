//! Analysis job records (`analysis_jobs`). The in-memory scheduler lives in `katia_core::jobs`;
//! this table keeps the durable record and the serialized result.

use chrono::{DateTime, Utc};
use katia_core::KatiaResult;
use katia_core::jobs::JobStatus;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::{enum_from_text, enum_text, storage_error, time_text};

#[derive(Debug, Clone, PartialEq)]
pub struct AnalysisJobRecord {
    pub id: Uuid,
    pub tool: String,
    pub status: JobStatus,
    /// Non-sensitive description of the input (never the content itself).
    pub input_summary: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error_code: Option<String>,
    /// Serialized `AnalysisResult` JSON.
    pub result_json: Option<String>,
}

pub async fn insert(pool: &SqlitePool, job: &AnalysisJobRecord) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO analysis_jobs (id, tool, status, input_summary, created_at, started_at, finished_at, error_code, result_json) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(job.id.to_string())
    .bind(&job.tool)
    .bind(enum_text(&job.status)?)
    .bind(&job.input_summary)
    .bind(time_text::to_db(job.created_at))
    .bind(job.started_at.map(time_text::to_db))
    .bind(job.finished_at.map(time_text::to_db))
    .bind(&job.error_code)
    .bind(&job.result_json)
    .execute(pool)
    .await
    .map_err(storage_error("registrar tarea de análisis"))?;
    Ok(())
}

/// Updates status and, when terminal, finish time, error code and result.
pub async fn update_status(
    pool: &SqlitePool,
    id: Uuid,
    status: JobStatus,
    finished_at: Option<DateTime<Utc>>,
    error_code: Option<&str>,
    result_json: Option<&str>,
) -> KatiaResult<()> {
    sqlx::query(
        "UPDATE analysis_jobs SET status = ?1, finished_at = COALESCE(?2, finished_at), \
         error_code = ?3, result_json = COALESCE(?4, result_json) WHERE id = ?5",
    )
    .bind(enum_text(&status)?)
    .bind(finished_at.map(time_text::to_db))
    .bind(error_code)
    .bind(result_json)
    .bind(id.to_string())
    .execute(pool)
    .await
    .map_err(storage_error("actualizar tarea de análisis"))?;
    Ok(())
}

pub async fn get(pool: &SqlitePool, id: Uuid) -> KatiaResult<Option<AnalysisJobRecord>> {
    let row = sqlx::query(
        "SELECT id, tool, status, input_summary, created_at, started_at, finished_at, error_code, result_json \
         FROM analysis_jobs WHERE id = ?1",
    )
    .bind(id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(storage_error("leer tarea de análisis"))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let read_err = storage_error("leer tarea de análisis");
    let status: String = row.try_get("status").map_err(read_err)?;
    let created: String = row
        .try_get("created_at")
        .map_err(storage_error("leer tarea de análisis"))?;
    let started: Option<String> = row
        .try_get("started_at")
        .map_err(storage_error("leer tarea de análisis"))?;
    let finished: Option<String> = row
        .try_get("finished_at")
        .map_err(storage_error("leer tarea de análisis"))?;
    Ok(Some(AnalysisJobRecord {
        id,
        tool: row
            .try_get("tool")
            .map_err(storage_error("leer tarea de análisis"))?,
        status: enum_from_text(&status)?,
        input_summary: row
            .try_get("input_summary")
            .map_err(storage_error("leer tarea de análisis"))?,
        created_at: time_text::from_db(&created)?,
        started_at: started.as_deref().map(time_text::from_db).transpose()?,
        finished_at: finished.as_deref().map(time_text::from_db).transpose()?,
        error_code: row
            .try_get("error_code")
            .map_err(storage_error("leer tarea de análisis"))?,
        result_json: row
            .try_get("result_json")
            .map_err(storage_error("leer tarea de análisis"))?,
    }))
}
