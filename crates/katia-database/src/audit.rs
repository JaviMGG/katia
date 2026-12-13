//! Append-only audit writer and reader. There is intentionally no update or delete function.

use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::{KatiaError, KatiaResult};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::{storage_error, time_text};

/// SQLite implementation of [`AuditSink`]. Only `INSERT` is issued.
#[derive(Clone, Debug)]
pub struct SqliteAuditSink {
    pool: SqlitePool,
}

impl SqliteAuditSink {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

impl AuditSink for SqliteAuditSink {
    async fn record(&self, event: AuditEvent) -> KatiaResult<()> {
        let (actor_kind, agent_run_id) = actor_columns(&event.actor);
        sqlx::query(
            "INSERT INTO audit_events \
             (id, occurred_at, actor_kind, agent_run_id, action, tool, outcome, target_kind, target_ref, detail) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(event.id.to_string())
        .bind(time_text::to_db(event.occurred_at))
        .bind(actor_kind)
        .bind(agent_run_id)
        .bind(event.action)
        .bind(event.tool)
        .bind(outcome_text(event.outcome))
        .bind(event.target_kind)
        .bind(event.target_ref)
        .bind(event.detail)
        .execute(&self.pool)
        .await
        .map_err(storage_error("registrar auditoría"))?;
        Ok(())
    }
}

/// Most recent audit events, newest first. `limit` is clamped to 1..=500.
pub async fn list_recent(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<AuditEvent>> {
    let limit = i64::from(limit.clamp(1, 500));
    let rows = sqlx::query(
        "SELECT id, occurred_at, actor_kind, agent_run_id, action, tool, outcome, target_kind, target_ref, detail \
         FROM audit_events ORDER BY occurred_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(storage_error("leer auditoría"))?;

    rows.iter()
        .map(|row| {
            let id: String = row.try_get("id").map_err(storage_error("leer auditoría"))?;
            let occurred: String = row
                .try_get("occurred_at")
                .map_err(storage_error("leer auditoría"))?;
            let actor_kind: String = row
                .try_get("actor_kind")
                .map_err(storage_error("leer auditoría"))?;
            let agent_run_id: Option<String> = row
                .try_get("agent_run_id")
                .map_err(storage_error("leer auditoría"))?;
            let outcome: String = row
                .try_get("outcome")
                .map_err(storage_error("leer auditoría"))?;
            Ok(AuditEvent {
                id: Uuid::parse_str(&id).map_err(|_| {
                    KatiaError::Storage("identificador de auditoría no válido".into())
                })?,
                occurred_at: time_text::from_db(&occurred)?,
                actor: actor_from_columns(&actor_kind, agent_run_id)?,
                action: row
                    .try_get("action")
                    .map_err(storage_error("leer auditoría"))?,
                tool: row
                    .try_get("tool")
                    .map_err(storage_error("leer auditoría"))?,
                outcome: outcome_from_text(&outcome)?,
                target_kind: row
                    .try_get("target_kind")
                    .map_err(storage_error("leer auditoría"))?,
                target_ref: row
                    .try_get("target_ref")
                    .map_err(storage_error("leer auditoría"))?,
                detail: row
                    .try_get("detail")
                    .map_err(storage_error("leer auditoría"))?,
            })
        })
        .collect()
}

pub(crate) fn actor_columns(actor: &AuditActor) -> (&'static str, Option<String>) {
    match actor {
        AuditActor::User => ("user", None),
        AuditActor::System => ("system", None),
        AuditActor::Agent { run_id } => ("agent", Some(run_id.clone())),
    }
}

pub(crate) fn actor_from_columns(kind: &str, run_id: Option<String>) -> KatiaResult<AuditActor> {
    match (kind, run_id) {
        ("user", _) => Ok(AuditActor::User),
        ("system", _) => Ok(AuditActor::System),
        ("agent", Some(run_id)) => Ok(AuditActor::Agent { run_id }),
        _ => Err(KatiaError::Storage("actor de auditoría no válido".into())),
    }
}

fn outcome_text(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Success => "success",
        AuditOutcome::Denied => "denied",
        AuditOutcome::Failed => "failed",
        AuditOutcome::Cancelled => "cancelled",
    }
}

fn outcome_from_text(text: &str) -> KatiaResult<AuditOutcome> {
    match text {
        "success" => Ok(AuditOutcome::Success),
        "denied" => Ok(AuditOutcome::Denied),
        "failed" => Ok(AuditOutcome::Failed),
        "cancelled" => Ok(AuditOutcome::Cancelled),
        _ => Err(KatiaError::Storage(
            "resultado de auditoría no válido".into(),
        )),
    }
}
