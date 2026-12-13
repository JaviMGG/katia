//! Integration (source) commands. Not registered in `generate_handler!` yet (the integrator does that).
//! API keys are accepted once on save and are never returned: responses only say whether one is stored.

use katia_audit::{AuditActor, AuditEvent, AuditOutcome};
use katia_core::KatiaResult;
use katia_core::permissions::Permission;
use katia_core::safe_fs::read_bounded;
use katia_integrations::local_feed::FeedFormat;
use katia_integrations::manager::{ImportReport, MAX_FEED_BYTES, SourceConfigInput, SourceInfo};
use katia_integrations::store::FeedSummary;
use tauri::State;

use super::threat::{record_audit, require, source_manager};
use crate::state::AppState;

/// Lists every source with its state, limits and terms. Never returns key values.
#[tauri::command]
pub async fn integrations_list_sources(state: State<'_, AppState>) -> KatiaResult<Vec<SourceInfo>> {
    let offline = state.settings.read().await.offline_mode;
    source_manager(&state).list(offline).await
}

/// Saves the configuration of a remote source (enabled flag, HTTP template and fields).
#[tauri::command]
pub async fn integrations_configure_source(
    state: State<'_, AppState>,
    id: String,
    config: SourceConfigInput,
) -> KatiaResult<SourceInfo> {
    require("integrations_configure_source", &[], false, true)?;
    let info = source_manager(&state).configure(&id, config).await?;
    record_audit(
        &state,
        AuditEvent::new(
            AuditActor::User,
            "integration.configured",
            AuditOutcome::Success,
        )
        .with_target("integration", id),
    )
    .await?;
    Ok(info)
}

/// Stores an API key in the OS keyring. The key is not logged or returned.
#[tauri::command]
pub async fn integrations_set_api_key(
    state: State<'_, AppState>,
    id: String,
    api_key: String,
) -> KatiaResult<SourceInfo> {
    require(
        "integrations_set_api_key",
        &[Permission::ManageSecrets],
        false,
        true,
    )?;
    let info = source_manager(&state).set_api_key(&id, api_key).await?;
    record_audit(
        &state,
        AuditEvent::new(
            AuditActor::User,
            "integration.key_updated",
            AuditOutcome::Success,
        )
        .with_target("integration", id),
    )
    .await?;
    Ok(info)
}

/// Removes the stored API key of a source.
#[tauri::command]
pub async fn integrations_delete_api_key(
    state: State<'_, AppState>,
    id: String,
) -> KatiaResult<SourceInfo> {
    require(
        "integrations_delete_api_key",
        &[Permission::ManageSecrets],
        false,
        true,
    )?;
    let info = source_manager(&state).delete_api_key(&id).await?;
    record_audit(
        &state,
        AuditEvent::new(
            AuditActor::User,
            "integration.key_removed",
            AuditOutcome::Success,
        )
        .with_target("integration", id),
    )
    .await?;
    Ok(info)
}

/// Tests the connection of a source. Remote tests are refused in offline mode.
#[tauri::command]
pub async fn integrations_test_source(
    state: State<'_, AppState>,
    id: String,
) -> KatiaResult<SourceInfo> {
    let offline = state.settings.read().await.offline_mode;
    require(
        "integrations_test_source",
        &[Permission::NetworkRead],
        true,
        false,
    )?;
    let info = source_manager(&state).test(&id, offline).await?;
    record_audit(
        &state,
        AuditEvent::new(
            AuditActor::User,
            "integration.tested",
            AuditOutcome::Success,
        )
        .with_target("integration", id),
    )
    .await?;
    Ok(info)
}

/// Lists imported local feeds.
#[tauri::command]
pub async fn integrations_list_local_feeds(
    state: State<'_, AppState>,
) -> KatiaResult<Vec<FeedSummary>> {
    source_manager(&state).local_feeds().await
}

/// Imports a local CSV or JSON feed from a file the user granted through `pick_file`.
#[tauri::command]
pub async fn integrations_import_local_feed(
    state: State<'_, AppState>,
    token: String,
    format: FeedFormat,
) -> KatiaResult<ImportReport> {
    require(
        "integrations_import_local_feed",
        &[Permission::ReadGrantedFile],
        false,
        true,
    )?;
    let settings = state.settings.read().await.clone();
    let max_bytes = settings
        .max_file_bytes()
        .min(u64::try_from(MAX_FEED_BYTES).unwrap_or(u64::MAX));
    let file = state.grants.resolve(&token, max_bytes)?;
    let name = file.display_name();
    let bytes = read_bounded(&file, max_bytes)?;
    let report = source_manager(&state)
        .import_local_feed(&name, &bytes, format)
        .await?;
    record_audit(
        &state,
        AuditEvent::new(
            AuditActor::User,
            "local_feed.imported",
            AuditOutcome::Success,
        )
        .with_detail(format!(
            "stored={} rejected={}",
            report.stored, report.rejected
        )),
    )
    .await?;
    Ok(report)
}

/// Deletes an imported local feed. Returns the number of entries removed.
#[tauri::command]
pub async fn integrations_delete_local_feed(
    state: State<'_, AppState>,
    feed_name: String,
) -> KatiaResult<u64> {
    require("integrations_delete_local_feed", &[], false, true)?;
    source_manager(&state).delete_local_feed(&feed_name).await
}
