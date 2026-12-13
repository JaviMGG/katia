//! Link and QR inspector commands (area `link`, spec 5.1).
//!
//! - The frontend sends URLs as text and QR images as grant tokens, never as paths.
//! - Nothing here opens a link. The remote redirect probe runs only when `remote` is true and
//!   the network permission and offline mode allow it.
//! - Every call is authorized through the shared descriptors before it runs and is recorded in
//!   `tool_executions`. Analyses are stored in `link_analysis` and in the investigation history.

use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::KatiaResult;
use katia_core::permissions::PermissionSet;
use katia_core::safe_fs;
use katia_core::tools::{ToolDescriptor, authorize};
use katia_database::executions::ExecutionStatus;
use katia_link_inspector::analysis::{AnalyzeOptions, analyze_url};
use katia_link_inspector::store::{self, LinkRecord};
use katia_link_inspector::{inspect_descriptor, qr, qr_descriptor, remote_descriptor};
use tauri::State;

use crate::state::AppState;

/// Default number of history rows returned by `link_history`.
const DEFAULT_HISTORY_LIMIT: u32 = 50;

/// Authorizes a descriptor for the interactive user. A denied call is recorded in `tool_executions`.
async fn authorize_interactive(state: &AppState, descriptor: &ToolDescriptor) -> KatiaResult<()> {
    let granted = PermissionSet::interactive_user();
    match authorize(descriptor, &granted, false) {
        Ok(()) => Ok(()),
        Err(error) => {
            if let Ok(id) = store::start_execution(state.database.pool(), &descriptor.name).await {
                let _ = store::finish_execution(
                    state.database.pool(),
                    id,
                    ExecutionStatus::Denied,
                    Some(error.code()),
                )
                .await;
            }
            Err(error)
        }
    }
}

/// Analyzes a URL typed or pasted by the user and stores the result.
///
/// `remote = true` follows the redirect chain by reading headers only (SSRF-controlled client).
/// Without it, the analysis is local and makes no network request.
#[tauri::command]
pub async fn link_inspect(
    state: State<'_, AppState>,
    url: String,
    remote: Option<bool>,
) -> KatiaResult<LinkRecord> {
    let inspect = inspect_descriptor();
    authorize_interactive(&state, &inspect).await?;
    let remote = remote.unwrap_or(false);
    if remote {
        authorize_interactive(&state, &remote_descriptor()).await?;
    }

    let execution = store::start_execution(state.database.pool(), &inspect.name).await?;
    let settings = state.settings.read().await.clone();
    let options = AnalyzeOptions::from_settings(&settings, remote);
    let outcome = analyze_url(&url, &options).await;
    let (status, error_code) = match &outcome {
        Ok(_) => (ExecutionStatus::Success, None),
        Err(error) => (ExecutionStatus::Failed, Some(error.code())),
    };
    store::finish_execution(state.database.pool(), execution, status, error_code).await?;
    let analysis = outcome?;

    let remote_checked = analysis.redirect.is_some();
    let record = LinkRecord::from_url(analysis, remote_checked);
    store::save(state.database.pool(), &record).await?;
    state
        .audit
        .record(
            AuditEvent::new(AuditActor::User, "link.inspected", AuditOutcome::Success)
                .with_tool(inspect.name.clone())
                .with_target("link_analysis", record.id.to_string()),
        )
        .await?;
    Ok(record)
}

/// Reads QR codes from a granted image, previews the decoded URLs and stores the result.
/// The payloads are never opened; redirect probing is not applied to them.
#[tauri::command]
pub async fn link_qr_read(state: State<'_, AppState>, token: String) -> KatiaResult<LinkRecord> {
    let descriptor = qr_descriptor();
    authorize_interactive(&state, &descriptor).await?;

    let max_bytes = state.settings.read().await.max_file_bytes();
    let file = state.grants.resolve(&token, max_bytes)?;
    let bytes = safe_fs::read_bounded(&file, max_bytes)?;
    let file_name = file.display_name();

    let execution = store::start_execution(state.database.pool(), &descriptor.name).await?;
    let settings = state.settings.read().await.clone();
    let options = AnalyzeOptions::from_settings(&settings, false);
    let outcome = qr::analyze_qr(&bytes, &file_name, &options).await;
    let (status, error_code) = match &outcome {
        Ok(_) => (ExecutionStatus::Success, None),
        Err(error) => (ExecutionStatus::Failed, Some(error.code())),
    };
    store::finish_execution(state.database.pool(), execution, status, error_code).await?;
    let analysis = outcome?;

    let record = LinkRecord::from_qr(&file_name, analysis.result, analysis.payloads);
    store::save(state.database.pool(), &record).await?;
    state
        .audit
        .record(
            AuditEvent::new(AuditActor::User, "link.qr_read", AuditOutcome::Success)
                .with_tool(descriptor.name.clone())
                .with_target("link_analysis", record.id.to_string()),
        )
        .await?;
    Ok(record)
}

/// Most recent link and QR analyses, newest first. `limit` is clamped to 1..=200.
#[tauri::command]
pub async fn link_history(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<LinkRecord>> {
    store::list_recent(
        state.database.pool(),
        limit.unwrap_or(DEFAULT_HISTORY_LIMIT),
    )
    .await
}
