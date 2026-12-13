//! Tauri commands of the digital exposure check (spec 5.5). Owned by the exposure module.
//!
//! Not registered yet: the integrator adds these to `generate_handler!` in `lib.rs` and the
//! descriptors from `katia_exposure::tool_descriptors()` to `build_registry()`.
//!
//! Every command that transmits data goes through `exposure_prepare_check` (preview) and then
//! `exposure_run_check` (confirmation). The frontend never receives API keys or raw emails back.

use std::sync::Arc;

use katia_core::KatiaResult;
use katia_core::secrets::{OsKeyringStore, SecretStore};
use katia_database::cache::SqliteCache;
use katia_exposure::model::{
    CheckInput, CheckPreview, CheckSummary, ExposureAlert, ExposureReport, OwnershipChallenge,
    ProviderInput, ProviderView,
};
use katia_exposure::service;
use tauri::State;

use crate::state::AppState;

/// Keyring service namespace of KATIA. Exposure keys are stored as `exposure/<provider id>`.
const SECRET_SERVICE: &str = "dev.katia.desktop";

fn secrets() -> Arc<dyn SecretStore> {
    Arc::new(OsKeyringStore::new(SECRET_SERVICE))
}

/// Lists the configured providers. Never returns API keys, only whether one is stored.
#[tauri::command]
pub async fn exposure_list_providers(state: State<'_, AppState>) -> KatiaResult<Vec<ProviderView>> {
    service::list_providers(state.database.pool()).await
}

/// Creates or updates a provider. The API key is written to the OS keyring and never returned.
#[tauri::command]
pub async fn exposure_save_provider(
    state: State<'_, AppState>,
    provider: ProviderInput,
) -> KatiaResult<ProviderView> {
    service::save_provider(state.database.pool(), secrets(), &state.audit, provider).await
}

/// Deletes a provider and its keyring entry.
#[tauri::command]
pub async fn exposure_delete_provider(state: State<'_, AppState>, id: String) -> KatiaResult<()> {
    service::delete_provider(state.database.pool(), secrets(), &state.audit, &id).await
}

/// Starts the domain ownership procedure and returns the DNS TXT record the user must publish.
#[tauri::command]
pub async fn exposure_domain_ownership_start(
    state: State<'_, AppState>,
    domain: String,
) -> KatiaResult<OwnershipChallenge> {
    service::ownership_start(state.database.pool(), &domain).await
}

/// Validates the input and returns a preview of exactly what would be sent and where.
/// Nothing is transmitted in this step.
#[tauri::command]
pub async fn exposure_prepare_check(
    state: State<'_, AppState>,
    input: CheckInput,
) -> KatiaResult<CheckPreview> {
    let settings = state.settings.read().await.clone();
    service::prepare_check(state.database.pool(), &state.audit, &settings, input).await
}

/// Discards a preview and records the refusal. Unknown or expired previews are ignored.
#[tauri::command]
pub async fn exposure_cancel_check(
    state: State<'_, AppState>,
    preview_id: String,
) -> KatiaResult<()> {
    service::cancel_check(state.database.pool(), &state.audit, &preview_id).await
}

/// Confirms a preview: records the consent, performs the check (or serves cached data offline)
/// and stores the result. The preview is single-use.
#[tauri::command]
pub async fn exposure_run_check(
    state: State<'_, AppState>,
    preview_id: String,
) -> KatiaResult<ExposureReport> {
    let settings = state.settings.read().await.clone();
    let cache = SqliteCache::new(state.database.pool().clone());
    service::run_check(
        state.database.pool(),
        secrets(),
        &state.audit,
        &cache,
        &settings,
        &preview_id,
    )
    .await
}

/// Most recent exposure checks, newest first (`limit` clamped to 1..=200 by the repository).
#[tauri::command]
pub async fn exposure_list_checks(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<CheckSummary>> {
    service::list_checks(state.database.pool(), limit.unwrap_or(50)).await
}

/// Full stored result of one check. Cached data keeps its fetch time in `check.data_fetched_at`.
#[tauri::command]
pub async fn exposure_get_check(
    state: State<'_, AppState>,
    id: String,
) -> KatiaResult<ExposureReport> {
    service::get_check(state.database.pool(), &id).await
}

/// Alerts raised when a check shows results absent from the previous comparable check.
#[tauri::command]
pub async fn exposure_list_alerts(
    state: State<'_, AppState>,
    only_open: Option<bool>,
    limit: Option<u32>,
) -> KatiaResult<Vec<ExposureAlert>> {
    service::list_alerts(
        state.database.pool(),
        only_open.unwrap_or(true),
        limit.unwrap_or(50),
    )
    .await
}

/// Marks an alert as reviewed.
#[tauri::command]
pub async fn exposure_acknowledge_alert(state: State<'_, AppState>, id: String) -> KatiaResult<()> {
    service::acknowledge_alert(state.database.pool(), &id).await
}
