//! Tool execution log (`tool_executions`). Records every tool call, including denied ones.

use chrono::{DateTime, Utc};
use katia_audit::AuditActor;
use katia_core::KatiaResult;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::audit::{actor_columns, actor_from_columns};
use crate::{enum_from_text, enum_text, storage_error, time_text};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Running,
    Success,
    Denied,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ToolExecution {
    pub id: Uuid,
    pub tool: String,
    pub actor: AuditActor,
    pub job_id: Option<Uuid>,
    pub confirmed: bool,
    pub status: ExecutionStatus,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error_code: Option<String>,
}

/// Inserts a new execution in `running` state.
pub async fn start(pool: &SqlitePool, execution: &ToolExecution) -> KatiaResult<()> {
    let (actor_kind, agent_run_id) = actor_columns(&execution.actor);
    sqlx::query(
        "INSERT INTO tool_executions (id, tool, actor_kind, agent_run_id, job_id, confirmed, status, started_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(execution.id.to_string())
    .bind(&execution.tool)
    .bind(actor_kind)
    .bind(agent_run_id)
    .bind(execution.job_id.map(|id| id.to_string()))
    .bind(i64::from(execution.confirmed))
    .bind(enum_text(&execution.status)?)
    .bind(time_text::to_db(execution.started_at))
    .execute(pool)
    .await
    .map_err(storage_error("registrar ejecución"))?;
    Ok(())
}

/// Sets the final status of an execution.
pub async fn complete(
    pool: &SqlitePool,
    id: Uuid,
    status: ExecutionStatus,
    error_code: Option<&str>,
) -> KatiaResult<()> {
    sqlx::query(
        "UPDATE tool_executions SET status = ?1, finished_at = ?2, error_code = ?3 WHERE id = ?4",
    )
    .bind(enum_text(&status)?)
    .bind(time_text::to_db(Utc::now()))
    .bind(error_code)
    .bind(id.to_string())
    .execute(pool)
    .await
    .map_err(storage_error("actualizar ejecución"))?;
    Ok(())
}

/// Most recent executions, newest first. `limit` is clamped to 1..=500.
pub async fn list_recent(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<ToolExecution>> {
    let rows = sqlx::query(
        "SELECT id, tool, actor_kind, agent_run_id, job_id, confirmed, status, started_at, finished_at, error_code \
         FROM tool_executions ORDER BY started_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 500)))
    .fetch_all(pool)
    .await
    .map_err(storage_error("leer ejecuciones"))?;

    rows.iter()
        .map(|row| {
            let err = storage_error("leer ejecuciones");
            let id: String = row.try_get("id").map_err(err)?;
            let actor_kind: String = row
                .try_get("actor_kind")
                .map_err(storage_error("leer ejecuciones"))?;
            let run_id: Option<String> = row
                .try_get("agent_run_id")
                .map_err(storage_error("leer ejecuciones"))?;
            let job_id: Option<String> = row
                .try_get("job_id")
                .map_err(storage_error("leer ejecuciones"))?;
            let confirmed: i64 = row
                .try_get("confirmed")
                .map_err(storage_error("leer ejecuciones"))?;
            let status: String = row
                .try_get("status")
                .map_err(storage_error("leer ejecuciones"))?;
            let started: String = row
                .try_get("started_at")
                .map_err(storage_error("leer ejecuciones"))?;
            let finished: Option<String> = row
                .try_get("finished_at")
                .map_err(storage_error("leer ejecuciones"))?;
            Ok(ToolExecution {
                id: parse_uuid(&id)?,
                tool: row
                    .try_get("tool")
                    .map_err(storage_error("leer ejecuciones"))?,
                actor: actor_from_columns(&actor_kind, run_id)?,
                job_id: job_id.as_deref().map(parse_uuid).transpose()?,
                confirmed: confirmed != 0,
                status: enum_from_text(&status)?,
                started_at: time_text::from_db(&started)?,
                finished_at: finished.as_deref().map(time_text::from_db).transpose()?,
                error_code: row
                    .try_get("error_code")
                    .map_err(storage_error("leer ejecuciones"))?,
            })
        })
        .collect()
}

fn parse_uuid(text: &str) -> KatiaResult<Uuid> {
    Uuid::parse_str(text)
        .map_err(|_| katia_core::KatiaError::Storage("identificador no válido".into()))
}
