//! Privacy inspector commands (area `privacy`, spec 5.4).
//!
//! - The frontend sends a grant token from `pick_file`, never a path.
//! - The original is only read. A clean copy is written to a NEW file chosen in the native
//!   save dialog, opened by the backend. The output path never reaches the frontend.
//! - Nothing is sent to external providers.
//! - Every call is authorized through the shared descriptors and recorded in `tool_executions`.
//! - Results are persisted with masked values only.

use chrono::Utc;
use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::permissions::PermissionSet;
use katia_core::safe_fs::{ValidatedFile, read_bounded};
use katia_core::tools::{ToolDescriptor, authorize};
use katia_core::{KatiaError, KatiaResult};
use katia_database::executions::{self, ExecutionStatus, ToolExecution};
use katia_database::history::{self, HistoryEntry};
use katia_privacy::{
    CLEAN_TOOL, CleanCopy, CleanExportReport, INSPECT_TOOL, PrivacyAnalysis,
    PrivacyAnalysisSummary, PrivacyReport, PrivacyStoredAnalysis, build_clean_copy, compare,
    inspect, sha256_hex, store, write_new_copy,
};
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

use crate::state::AppState;

/// Inspects the granted file and returns findings (raw values for local reveal, masked result
/// persisted). The file is not modified.
#[tauri::command]
pub async fn privacy_analyze(
    state: State<'_, AppState>,
    token: String,
) -> KatiaResult<PrivacyAnalysis> {
    let descriptor = descriptor(INSPECT_TOOL)?;
    authorize(&descriptor, &PermissionSet::interactive_user(), false)?;
    let max_bytes = state.settings.read().await.max_file_bytes();
    let file = state.grants.resolve(&token, max_bytes)?;

    let execution_id = start_execution(&state, INSPECT_TOOL, false).await?;
    let outcome = analyze_and_store(&state, &file, max_bytes).await;
    finish_execution(&state, execution_id, &outcome).await?;
    outcome
}

async fn analyze_and_store(
    state: &AppState,
    file: &ValidatedFile,
    max_bytes: u64,
) -> KatiaResult<PrivacyAnalysis> {
    let name = file.display_name();
    let granted = file.clone();
    // Reading and parsing are CPU and disk bound: keep them off the async runtime.
    let analysis = tokio::task::spawn_blocking(move || -> KatiaResult<PrivacyAnalysis> {
        let bytes = read_bounded(&granted, max_bytes)?;
        Ok(katia_privacy::analyze(&name, &bytes))
    })
    .await
    .map_err(|_| KatiaError::Internal("análisis de privacidad interrumpido".into()))??;

    let pool = state.database.pool();
    store::insert_analysis(pool, &analysis).await?;
    let entry = HistoryEntry::from_analysis(
        format!("Privacidad: {}", analysis.file_name),
        &analysis.result,
        None,
    )?;
    history::insert(pool, &entry).await?;
    state
        .audit
        .record(
            AuditEvent::new(AuditActor::User, "tool.executed", AuditOutcome::Success)
                .with_tool(INSPECT_TOOL)
                .with_target("file", analysis.file_sha256.clone()),
        )
        .await?;
    Ok(analysis)
}

/// Writes a clean copy of the granted file to a location the user picks in the save dialog.
///
/// `expected_sha256` must be the hash shown in the preview. If the file changed since then the
/// call fails and nothing is written. The original is never a valid target.
#[tauri::command(rename_all = "snake_case")]
pub async fn privacy_export_clean(
    app: AppHandle,
    state: State<'_, AppState>,
    token: String,
    expected_sha256: String,
) -> KatiaResult<CleanExportReport> {
    if !is_sha256_hex(&expected_sha256) {
        return Err(KatiaError::InvalidInput(
            "hash SHA-256 esperado no válido".into(),
        ));
    }
    let descriptor = descriptor(CLEAN_TOOL)?;
    authorize(&descriptor, &PermissionSet::interactive_user(), false)?;
    let max_bytes = state.settings.read().await.max_file_bytes();
    let file = state.grants.resolve(&token, max_bytes)?;

    let execution_id = start_execution(&state, CLEAN_TOOL, false).await?;
    let outcome = export_clean(&app, &state, &file, max_bytes, &expected_sha256).await;
    finish_execution(&state, execution_id, &outcome).await?;
    outcome
}

async fn export_clean(
    app: &AppHandle,
    state: &AppState,
    file: &ValidatedFile,
    max_bytes: u64,
    expected_sha256: &str,
) -> KatiaResult<CleanExportReport> {
    // Verify the preview hash and build the copy from the same bytes, off the async runtime.
    let granted = file.clone();
    let expected = expected_sha256.to_string();
    let prepared = tokio::task::spawn_blocking(
        move || -> KatiaResult<(PrivacyReport, CleanCopy, &'static str)> {
            let bytes = read_bounded(&granted, max_bytes)?;
            let report = inspect(&bytes);
            if report.sha256 != expected {
                return Err(KatiaError::InvalidInput(
                    "el archivo cambió desde el análisis; vuelve a analizarlo antes de exportar"
                        .into(),
                ));
            }
            let extension = report.format.clean_extension().ok_or_else(|| {
                KatiaError::InvalidInput(
                    "la copia limpia solo está disponible para JPEG y PNG".into(),
                )
            })?;
            let copy = build_clean_copy(&bytes)?;
            Ok((report, copy, extension))
        },
    )
    .await
    .map_err(|_| KatiaError::Internal("preparación de la copia interrumpida".into()))??;
    let (report, copy, extension) = prepared;

    let suggested = suggested_name(&file.display_name(), extension);
    let target = pick_save_target(app, suggested, extension)
        .await?
        .ok_or(KatiaError::Cancelled)?;
    write_new_copy(file, &target, &copy.bytes)?;

    // Verify what reached the disk, not what was computed in memory.
    let written = std::fs::read(&target)?;
    if sha256_hex(&written) != sha256_hex(&copy.bytes) {
        return Err(KatiaError::Storage(
            "la copia escrita no coincide con la previsualización".into(),
        ));
    }
    let copy_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let comparison = compare(&report, &copy_name, &written, copy.removals);

    store::insert_clean_export(state.database.pool(), &comparison).await?;
    state
        .audit
        .record(
            AuditEvent::new(
                AuditActor::User,
                "privacy.clean_copy_created",
                AuditOutcome::Success,
            )
            .with_tool(CLEAN_TOOL)
            .with_target("file", comparison.copy_sha256.clone())
            .with_detail(format!("removed_items={}", comparison.removed_items)),
        )
        .await?;
    Ok(comparison)
}

/// Recent privacy analyses, newest first (masked summaries).
#[tauri::command]
pub async fn privacy_list_analyses(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<PrivacyAnalysisSummary>> {
    store::list_recent(state.database.pool(), limit.unwrap_or(50)).await
}

/// One stored privacy analysis (masked result only).
#[tauri::command]
pub async fn privacy_get_analysis(
    state: State<'_, AppState>,
    id: String,
) -> KatiaResult<PrivacyStoredAnalysis> {
    store::get_analysis(state.database.pool(), &id).await
}

fn descriptor(name: &str) -> KatiaResult<ToolDescriptor> {
    katia_privacy::tool_descriptors()
        .into_iter()
        .find(|tool| tool.name == name)
        .ok_or_else(|| KatiaError::Internal(format!("herramienta `{name}` no declarada")))
}

async fn start_execution(state: &AppState, tool: &str, confirmed: bool) -> KatiaResult<Uuid> {
    let id = Uuid::new_v4();
    executions::start(
        state.database.pool(),
        &ToolExecution {
            id,
            tool: tool.to_string(),
            actor: AuditActor::User,
            job_id: None,
            confirmed,
            status: ExecutionStatus::Running,
            started_at: Utc::now(),
            finished_at: None,
            error_code: None,
        },
    )
    .await?;
    Ok(id)
}

async fn finish_execution<T>(
    state: &AppState,
    id: Uuid,
    outcome: &KatiaResult<T>,
) -> KatiaResult<()> {
    let (status, code) = match outcome {
        Ok(_) => (ExecutionStatus::Success, None),
        Err(KatiaError::Cancelled) => (ExecutionStatus::Cancelled, Some("cancelled")),
        Err(error) => (ExecutionStatus::Failed, Some(error.code())),
    };
    executions::complete(state.database.pool(), id, status, code).await
}

/// Opens the native save dialog (backend side). Returns `None` when the user cancels.
async fn pick_save_target(
    app: &AppHandle,
    suggested: String,
    extension: &str,
) -> KatiaResult<Option<std::path::PathBuf>> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_file_name(suggested)
        .add_filter("Copia limpia", &[extension])
        .save_file(move |picked| {
            let _ = sender.send(picked);
        });
    let picked = receiver.await.map_err(|_| {
        KatiaError::Internal("el diálogo de guardado se cerró inesperadamente".into())
    })?;
    match picked {
        None => Ok(None),
        Some(file_path) => file_path
            .into_path()
            .map(Some)
            .map_err(|_| KatiaError::InvalidPath),
    }
}

/// `informe.jpg` + `jpg` -> `informe_limpia.jpg`. Only the display name is used.
fn suggested_name(original: &str, extension: &str) -> String {
    let stem = std::path::Path::new(original)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "archivo".to_string());
    format!("{stem}_limpia.{extension}")
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_name_keeps_stem_and_extension() {
        assert_eq!(suggested_name("viaje.jpeg", "jpg"), "viaje_limpia.jpg");
        assert_eq!(suggested_name("", "png"), "archivo_limpia.png");
    }

    #[test]
    fn validates_sha256_text() {
        assert!(is_sha256_hex(&"a".repeat(64)));
        assert!(!is_sha256_hex(&"A".repeat(64)));
        assert!(!is_sha256_hex("abc"));
    }
}
