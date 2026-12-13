//! Run log persistence (`agent_runs`, `agent_steps`). Metadata only: no request text, no tool
//! arguments, no prompts or model output. The final `AnalysisResult` is stored as JSON.

use chrono::{DateTime, Utc};
use katia_core::permissions::Permission;
use katia_core::result::{AnalysisResult, RiskLevel, Verdict};
use katia_core::{KatiaError, KatiaResult};
use katia_database::time_text;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::model::{
    AgentStep, ExecutionMode, RunReport, RunStatus, RunSummary, StepKind, StepStatus,
};
use crate::roles::AgentRole;

/// Data needed to open a run row.
#[derive(Debug, Clone)]
pub struct NewRun {
    pub id: Uuid,
    pub mode: ExecutionMode,
    pub roles: Vec<AgentRole>,
    pub request_label: String,
    pub request_sha256: String,
    pub provider_config_id: Option<String>,
    pub model: Option<String>,
    pub remote_provider: bool,
    pub granted_permissions: Vec<Permission>,
    pub confirmed_tools: Vec<String>,
    pub started_at: DateTime<Utc>,
}

/// Data written when a run ends.
#[derive(Debug, Clone)]
pub struct RunEnd {
    pub status: RunStatus,
    pub iterations: u32,
    pub tokens_used: u64,
    pub error_code: Option<String>,
    pub verdict: Option<Verdict>,
    pub risk: Option<RiskLevel>,
    pub result: Option<AnalysisResult>,
    pub finished_at: DateTime<Utc>,
}

fn db(operation: &'static str) -> impl FnOnce(sqlx::Error) -> KatiaError {
    move |_| {
        tracing::warn!(
            operation,
            "fallo de base de datos en el registro de agentes"
        );
        KatiaError::Storage(format!("fallo al {operation}"))
    }
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn json_text<T: serde::Serialize>(value: &T) -> KatiaResult<String> {
    serde_json::to_string(value)
        .map_err(|_| KatiaError::Internal("serialización del registro".into()))
}

fn enum_text<T: serde::Serialize>(value: &T) -> KatiaResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(KatiaError::Internal("serialización de enumeración".into())),
    }
}

fn enum_from<T: serde::de::DeserializeOwned>(text: &str) -> KatiaResult<T> {
    serde_json::from_value(serde_json::Value::String(text.to_string()))
        .map_err(|_| KatiaError::Storage("valor almacenado no válido".into()))
}

/// Opens a run in `running` state.
pub async fn insert_run(pool: &SqlitePool, run: &NewRun) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO agent_runs (id, status, mode, roles_json, request_label, request_sha256, \
         provider_config_id, model, remote_provider, granted_permissions_json, confirmed_tools_json, \
         started_at) VALUES (?1, 'running', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .bind(run.id.to_string())
    .bind(run.mode.as_str())
    .bind(json_text(&run.roles)?)
    .bind(&run.request_label)
    .bind(&run.request_sha256)
    .bind(&run.provider_config_id)
    .bind(&run.model)
    .bind(i64::from(run.remote_provider))
    .bind(json_text(&run.granted_permissions)?)
    .bind(json_text(&run.confirmed_tools)?)
    .bind(time_text::to_db(run.started_at))
    .execute(pool)
    .await
    .map_err(db("registrar ejecución de agentes"))?;
    Ok(())
}

/// Writes the final state of a run.
pub async fn finish_run(pool: &SqlitePool, run_id: Uuid, end: &RunEnd) -> KatiaResult<()> {
    let verdict = end.verdict.map(|v| enum_text(&v)).transpose()?;
    let risk = end.risk.map(|r| enum_text(&r)).transpose()?;
    let result = end.result.as_ref().map(json_text).transpose()?;
    sqlx::query(
        "UPDATE agent_runs SET status = ?1, iterations = ?2, tokens_used = ?3, error_code = ?4, \
         verdict = ?5, risk = ?6, result_json = ?7, finished_at = ?8 WHERE id = ?9",
    )
    .bind(end.status.as_str())
    .bind(i64::from(end.iterations))
    .bind(to_i64(end.tokens_used))
    .bind(&end.error_code)
    .bind(verdict)
    .bind(risk)
    .bind(result)
    .bind(time_text::to_db(end.finished_at))
    .bind(run_id.to_string())
    .execute(pool)
    .await
    .map_err(db("actualizar ejecución de agentes"))?;
    Ok(())
}

/// Appends one step. `seq` is unique per run.
pub async fn insert_step(pool: &SqlitePool, run_id: Uuid, step: &AgentStep) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO agent_steps (id, run_id, seq, depth, role, kind, tool, status, error_code, \
         args_sha256, detail, tool_execution_id, started_at, finished_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(run_id.to_string())
    .bind(i64::from(step.seq))
    .bind(i64::from(step.depth))
    .bind(enum_text(&step.role)?)
    .bind(step.kind.as_str())
    .bind(&step.tool)
    .bind(step.status.as_str())
    .bind(&step.error_code)
    .bind(&step.args_sha256)
    .bind(&step.detail)
    .bind(&step.tool_execution_id)
    .bind(time_text::to_db(step.started_at))
    .bind(time_text::to_db(step.finished_at))
    .execute(pool)
    .await
    .map_err(db("registrar paso de agente"))?;
    Ok(())
}

/// Most recent runs, newest first. `limit` is clamped to 1..=200.
pub async fn list_runs(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<RunSummary>> {
    let rows = sqlx::query(
        "SELECT id, status, mode, roles_json, request_label, iterations, tokens_used, verdict, risk, \
         error_code, model, remote_provider, started_at, finished_at FROM agent_runs \
         ORDER BY started_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 200)))
    .fetch_all(pool)
    .await
    .map_err(db("leer ejecuciones de agentes"))?;
    rows.iter().map(summary_from_row).collect()
}

fn summary_from_row(row: &sqlx::sqlite::SqliteRow) -> KatiaResult<RunSummary> {
    let status: String = row
        .try_get("status")
        .map_err(db("leer ejecuciones de agentes"))?;
    let mode: String = row
        .try_get("mode")
        .map_err(db("leer ejecuciones de agentes"))?;
    let roles_json: String = row
        .try_get("roles_json")
        .map_err(db("leer ejecuciones de agentes"))?;
    let iterations: i64 = row
        .try_get("iterations")
        .map_err(db("leer ejecuciones de agentes"))?;
    let tokens: i64 = row
        .try_get("tokens_used")
        .map_err(db("leer ejecuciones de agentes"))?;
    let verdict: Option<String> = row
        .try_get("verdict")
        .map_err(db("leer ejecuciones de agentes"))?;
    let risk: Option<String> = row
        .try_get("risk")
        .map_err(db("leer ejecuciones de agentes"))?;
    let remote: i64 = row
        .try_get("remote_provider")
        .map_err(db("leer ejecuciones de agentes"))?;
    let started: String = row
        .try_get("started_at")
        .map_err(db("leer ejecuciones de agentes"))?;
    let finished: Option<String> = row
        .try_get("finished_at")
        .map_err(db("leer ejecuciones de agentes"))?;
    let id: String = row
        .try_get("id")
        .map_err(db("leer ejecuciones de agentes"))?;
    Ok(RunSummary {
        run_id: id,
        status: RunStatus::parse(&status)
            .ok_or_else(|| KatiaError::Storage("estado de ejecución no válido".into()))?,
        mode: ExecutionMode::parse(&mode)
            .ok_or_else(|| KatiaError::Storage("modo de ejecución no válido".into()))?,
        roles: serde_json::from_str(&roles_json)
            .map_err(|_| KatiaError::Storage("roles almacenados no válidos".into()))?,
        request_label: row
            .try_get("request_label")
            .map_err(db("leer ejecuciones de agentes"))?,
        iterations: u32::try_from(iterations).unwrap_or(u32::MAX),
        tokens_used: u64::try_from(tokens).unwrap_or(0),
        verdict: verdict.as_deref().map(enum_from).transpose()?,
        risk: risk.as_deref().map(enum_from).transpose()?,
        error_code: row
            .try_get("error_code")
            .map_err(db("leer ejecuciones de agentes"))?,
        model: row
            .try_get("model")
            .map_err(db("leer ejecuciones de agentes"))?,
        remote_provider: remote != 0,
        started_at: time_text::from_db(&started)?,
        finished_at: finished.as_deref().map(time_text::from_db).transpose()?,
    })
}

/// One run with its steps and final result. `None` when the id is unknown.
pub async fn get_run(pool: &SqlitePool, run_id: Uuid) -> KatiaResult<Option<RunReport>> {
    let id = run_id.to_string();
    let Some(row) = sqlx::query(
        "SELECT id, status, mode, roles_json, request_label, iterations, tokens_used, verdict, risk, \
         provider_config_id, model, remote_provider, error_code, result_json, started_at, finished_at \
         FROM agent_runs WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(pool)
    .await
    .map_err(db("leer ejecución de agentes"))?
    else {
        return Ok(None);
    };
    let summary = summary_from_row(&row)?;
    let provider_config_id: Option<String> = row
        .try_get("provider_config_id")
        .map_err(db("leer ejecución de agentes"))?;
    let result_json: Option<String> = row
        .try_get("result_json")
        .map_err(db("leer ejecución de agentes"))?;
    let result = result_json
        .map(|text| serde_json::from_str::<AnalysisResult>(&text))
        .transpose()
        .map_err(|_| KatiaError::Storage("resultado almacenado no válido".into()))?;

    let step_rows = sqlx::query(
        "SELECT seq, depth, role, kind, tool, status, error_code, args_sha256, detail, \
         tool_execution_id, started_at, finished_at FROM agent_steps WHERE run_id = ?1 ORDER BY seq ASC",
    )
    .bind(&id)
    .fetch_all(pool)
    .await
    .map_err(db("leer pasos de agentes"))?;
    let steps = step_rows
        .iter()
        .map(step_from_row)
        .collect::<KatiaResult<Vec<_>>>()?;

    Ok(Some(RunReport {
        run_id: summary.run_id,
        status: summary.status,
        mode: summary.mode,
        roles: summary.roles,
        iterations: summary.iterations,
        tokens_used: summary.tokens_used,
        provider_config_id,
        model: summary.model,
        remote_provider: summary.remote_provider,
        error_code: summary.error_code,
        started_at: summary.started_at,
        finished_at: summary.finished_at,
        steps,
        result,
    }))
}

fn step_from_row(row: &sqlx::sqlite::SqliteRow) -> KatiaResult<AgentStep> {
    let seq: i64 = row.try_get("seq").map_err(db("leer pasos de agentes"))?;
    let depth: i64 = row.try_get("depth").map_err(db("leer pasos de agentes"))?;
    let role: String = row.try_get("role").map_err(db("leer pasos de agentes"))?;
    let kind: String = row.try_get("kind").map_err(db("leer pasos de agentes"))?;
    let status: String = row.try_get("status").map_err(db("leer pasos de agentes"))?;
    let started: String = row
        .try_get("started_at")
        .map_err(db("leer pasos de agentes"))?;
    let finished: String = row
        .try_get("finished_at")
        .map_err(db("leer pasos de agentes"))?;
    Ok(AgentStep {
        seq: u32::try_from(seq).unwrap_or(u32::MAX),
        depth: u32::try_from(depth).unwrap_or(u32::MAX),
        role: enum_from(&role)?,
        kind: StepKind::parse(&kind).ok_or_else(|| KatiaError::Storage("paso no válido".into()))?,
        tool: row.try_get("tool").map_err(db("leer pasos de agentes"))?,
        status: StepStatus::parse(&status)
            .ok_or_else(|| KatiaError::Storage("estado de paso no válido".into()))?,
        error_code: row
            .try_get("error_code")
            .map_err(db("leer pasos de agentes"))?,
        args_sha256: row
            .try_get("args_sha256")
            .map_err(db("leer pasos de agentes"))?,
        detail: row.try_get("detail").map_err(db("leer pasos de agentes"))?,
        tool_execution_id: row
            .try_get("tool_execution_id")
            .map_err(db("leer pasos de agentes"))?,
        started_at: time_text::from_db(&started)?,
        finished_at: time_text::from_db(&finished)?,
    })
}
