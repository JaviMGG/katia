//! File Safety Inspector commands (area `file`, spec 5.3).
//!
//! - The frontend sends a grant token from `pick_file`, never a path.
//! - Nothing here executes, opens for writing, moves or deletes the file.
//! - Every call is authorized through the shared descriptor and recorded in `tool_executions`.
//!   Analyses are stored in `file_analysis` and in the investigation history.

use chrono::Utc;
use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::permissions::PermissionSet;
use katia_core::tools::authorize;
use katia_core::{KatiaError, KatiaResult};
use katia_database::executions::{self, ExecutionStatus, ToolExecution};
use katia_database::history::{self, HistoryEntry};
use katia_file_inspector::store::{self as file_store, FileAnalysisSummary};
use katia_file_inspector::{
    FileInspection, InspectOptions, NoReputationSource, inspect_file, tool_descriptor,
};
use tauri::State;
use uuid::Uuid;

use crate::state::AppState;

/// Default number of rows returned by `file_list_analyses`.
const DEFAULT_HISTORY_LIMIT: u32 = 50;

/// Inspects a granted file and stores the result.
///
/// The file is validated again at each use (`FileGrants::resolve`). Local analysis runs without
/// network. The reputation source is `NoReputationSource` until threat intelligence provides one.
#[tauri::command]
pub async fn file_inspect(
    state: State<'_, AppState>,
    token: String,
) -> KatiaResult<FileInspection> {
    let descriptor = tool_descriptor();
    let granted = PermissionSet::interactive_user();
    if let Err(error) = authorize(&descriptor, &granted, false) {
        record_denied(&state, &descriptor.name, error.code()).await;
        return Err(error);
    }

    let (max_bytes, offline) = {
        let settings = state.settings.read().await;
        (settings.max_file_bytes(), settings.offline_mode)
    };
    let execution = start_execution(&state, &descriptor.name).await?;

    let outcome = match state.grants.resolve(&token, max_bytes) {
        Ok(file) => {
            inspect_file(
                file,
                InspectOptions::default(),
                &NoReputationSource,
                offline,
            )
            .await
        }
        Err(error) => Err(error),
    };
    let inspection = match outcome {
        Ok(inspection) => inspection,
        Err(error) => {
            finish_execution(
                &state,
                execution,
                ExecutionStatus::Failed,
                Some(error.code()),
            )
            .await;
            return Err(error);
        }
    };

    let title = format!("Seguridad de archivos: {}", inspection.report.file_name);
    let history_entry = HistoryEntry::from_analysis(title, &inspection.result, None)?;
    file_store::insert(state.database.pool(), &inspection).await?;
    history::insert(state.database.pool(), &history_entry).await?;
    finish_execution(&state, execution, ExecutionStatus::Success, None).await;

    state
        .audit
        .record(
            AuditEvent::new(AuditActor::User, "file.inspected", AuditOutcome::Success)
                .with_tool(descriptor.name.clone())
                .with_target("file_analysis", inspection.report.hashes.sha256.clone()),
        )
        .await?;
    Ok(inspection)
}

/// Most recent file inspections, newest first. `limit` is clamped to 1..=500.
#[tauri::command]
pub async fn file_list_analyses(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<FileAnalysisSummary>> {
    file_store::list_recent(
        state.database.pool(),
        limit.unwrap_or(DEFAULT_HISTORY_LIMIT),
    )
    .await
}

/// Loads one stored file inspection by its identifier.
#[tauri::command]
pub async fn file_get_analysis(
    state: State<'_, AppState>,
    id: String,
) -> KatiaResult<FileInspection> {
    file_store::get(state.database.pool(), &id)
        .await?
        .ok_or_else(|| KatiaError::NotFound("análisis de archivo".into()))
}

async fn start_execution(state: &AppState, tool: &str) -> KatiaResult<Uuid> {
    let id = Uuid::new_v4();
    executions::start(
        state.database.pool(),
        &ToolExecution {
            id,
            tool: tool.to_string(),
            actor: AuditActor::User,
            job_id: None,
            confirmed: false,
            status: ExecutionStatus::Running,
            started_at: Utc::now(),
            finished_at: None,
            error_code: None,
        },
    )
    .await?;
    Ok(id)
}

async fn finish_execution(
    state: &AppState,
    id: Uuid,
    status: ExecutionStatus,
    error_code: Option<&str>,
) {
    // A failed bookkeeping write must not hide the analysis outcome; the error is logged without content.
    if executions::complete(state.database.pool(), id, status, error_code)
        .await
        .is_err()
    {
        tracing::warn!("no se pudo actualizar el registro de ejecución de file_inspect");
    }
}

async fn record_denied(state: &AppState, tool: &str, code: &str) {
    if let Ok(id) = start_execution(state, tool).await {
        finish_execution(state, id, ExecutionStatus::Denied, Some(code)).await;
    }
}
