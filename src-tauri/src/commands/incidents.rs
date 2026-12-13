//! Incident investigation commands (`katia-incidents`).
//!
//! Rules:
//! - Argument names are snake_case (`rename_all = "snake_case"`) and match the frontend service.
//! - Files enter only through grant tokens (`FileGrants::resolve`); the token is revoked after use.
//! - Every mutating command authorizes its tool through the registry before doing any work.
//! - Export writes to a location chosen in the native save dialog (backend side). The frontend
//!   never supplies a path, and the response carries only the file name.

use std::fs;

use katia_core::permissions::PermissionSet;
use katia_core::{KatiaError, KatiaResult};
use katia_database::audit::SqliteAuditSink;
use katia_incidents::model::{
    CaseDetail, CasePatch, CaseSummary, EvidenceItem, EvidenceKind, EvidencePatch, ExportFormat,
    IncidentCase, NewCase, NewEvidence, NewRelation, NewTimelineEntry, Relation, TimelineEntry,
    TimelinePatch,
};
use katia_incidents::service::{ImportOptions, IncidentService};
use katia_incidents::{TOOL_CASE_EDIT, TOOL_EVIDENCE_IMPORT, TOOL_EXPORT};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

use crate::state::AppState;

/// Directory under the app data dir that holds the case vaults (one subdirectory per case).
const VAULT_DIR: &str = "incident_vault";

/// Input for importing a granted file or screenshot.
#[derive(Debug, Deserialize)]
pub struct ImportEvidenceInput {
    pub kind: EvidenceKind,
    pub label: Option<String>,
    pub origin: String,
    pub store_copy: bool,
}

/// Returned after an export is written. Never contains the chosen path.
#[derive(Debug, Serialize)]
pub struct ExportReceipt {
    pub file_name: String,
    pub bytes: u64,
    pub format: ExportFormat,
}

fn authorize(state: &AppState, tool: &str) -> KatiaResult<()> {
    state
        .registry
        .authorize_call(tool, &PermissionSet::interactive_user(), false)
        .map(|_| ())
}

pub(crate) fn service(
    app: &AppHandle,
    state: &AppState,
) -> KatiaResult<IncidentService<SqliteAuditSink>> {
    let data_dir = app
        .path()
        .app_data_dir()
        .map_err(|_| KatiaError::Internal("directorio de datos no disponible".into()))?;
    Ok(IncidentService::new(
        state.database.pool().clone(),
        state.audit.clone(),
        data_dir.join(VAULT_DIR),
    ))
}

fn parse_id(value: &str) -> KatiaResult<Uuid> {
    Uuid::parse_str(value).map_err(|_| KatiaError::InvalidInput("identificador no válido".into()))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_list_cases(
    app: AppHandle,
    state: State<'_, AppState>,
) -> KatiaResult<Vec<CaseSummary>> {
    service(&app, &state)?.list_cases().await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_create_case(
    app: AppHandle,
    state: State<'_, AppState>,
    input: NewCase,
) -> KatiaResult<IncidentCase> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?.create_case(input).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_get_case(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
) -> KatiaResult<CaseDetail> {
    service(&app, &state)?.get_case(parse_id(&case_id)?).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_update_case(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    patch: CasePatch,
) -> KatiaResult<IncidentCase> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?
        .update_case(parse_id(&case_id)?, patch)
        .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_add_manual_evidence(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    input: NewEvidence,
) -> KatiaResult<EvidenceItem> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?
        .add_manual_evidence(parse_id(&case_id)?, input)
        .await
}

/// Imports a file or screenshot from a grant token. The token is single-use.
#[tauri::command(rename_all = "snake_case")]
pub async fn incident_import_evidence(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    grant_token: String,
    input: ImportEvidenceInput,
) -> KatiaResult<EvidenceItem> {
    authorize(&state, TOOL_EVIDENCE_IMPORT)?;
    let max_bytes = state.settings.read().await.max_file_bytes();
    let resolved = state.grants.resolve(&grant_token, max_bytes);
    state.grants.revoke(&grant_token);
    let file = resolved?;
    service(&app, &state)?
        .import_file(
            parse_id(&case_id)?,
            &file,
            max_bytes,
            ImportOptions {
                kind: input.kind,
                label: input.label,
                origin: input.origin,
                store_copy: input.store_copy,
            },
        )
        .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_update_evidence(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    evidence_id: String,
    patch: EvidencePatch,
) -> KatiaResult<EvidenceItem> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?
        .update_evidence(parse_id(&case_id)?, parse_id(&evidence_id)?, patch)
        .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_remove_evidence(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    evidence_id: String,
    reason: String,
) -> KatiaResult<()> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?
        .remove_evidence(parse_id(&case_id)?, parse_id(&evidence_id)?, &reason)
        .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_add_timeline_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    input: NewTimelineEntry,
) -> KatiaResult<TimelineEntry> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?
        .add_timeline_entry(parse_id(&case_id)?, input)
        .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_update_timeline_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    entry_id: String,
    patch: TimelinePatch,
) -> KatiaResult<TimelineEntry> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?
        .update_timeline_entry(parse_id(&case_id)?, parse_id(&entry_id)?, patch)
        .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_remove_timeline_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    entry_id: String,
    reason: String,
) -> KatiaResult<()> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?
        .remove_timeline_entry(parse_id(&case_id)?, parse_id(&entry_id)?, &reason)
        .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_add_relation(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    input: NewRelation,
) -> KatiaResult<Relation> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?
        .add_relation(parse_id(&case_id)?, input)
        .await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn incident_remove_relation(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    relation_id: String,
    reason: String,
) -> KatiaResult<()> {
    authorize(&state, TOOL_CASE_EDIT)?;
    service(&app, &state)?
        .remove_relation(parse_id(&case_id)?, parse_id(&relation_id)?, &reason)
        .await
}

/// Renders the export, asks the user where to save it, writes it, and audits the write.
/// Returns `None` when the user cancels the dialog.
#[tauri::command(rename_all = "snake_case")]
pub async fn incident_export(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    format: ExportFormat,
) -> KatiaResult<Option<ExportReceipt>> {
    authorize(&state, TOOL_EXPORT)?;
    let case_id = parse_id(&case_id)?;
    let service = service(&app, &state)?;
    let artifact = service.export(case_id, format).await?;

    let (filter_name, extension) = match format {
        ExportFormat::Json => ("JSON", "json"),
        ExportFormat::IndicatorsCsv | ExportFormat::TimelineCsv | ExportFormat::InventoryCsv => {
            ("CSV", "csv")
        }
        ExportFormat::HtmlReport => ("HTML", "html"),
    };
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_file_name(&artifact.file_name)
        .add_filter(filter_name, &[extension])
        .save_file(move |picked| {
            let _ = sender.send(picked);
        });
    let picked = receiver.await.map_err(|_| {
        KatiaError::Internal("el diálogo de guardado se cerró inesperadamente".into())
    })?;
    let Some(file_path) = picked else {
        return Ok(None);
    };
    let path = file_path.into_path().map_err(|_| KatiaError::InvalidPath)?;
    fs::write(&path, artifact.content.as_bytes())?;
    service.record_export(case_id, format).await?;
    Ok(Some(ExportReceipt {
        file_name: artifact.file_name,
        bytes: u64::try_from(artifact.content.len()).unwrap_or(u64::MAX),
        format,
    }))
}
