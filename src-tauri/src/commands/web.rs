//! Web Security Auditor commands (`katia-web-audit`). Registered in `generate_handler!` by the integrator.
//!
//! The frontend sends domain names only, never paths. Every audit requires an active
//! authorization for the domain plus a confirmation for the run; see `katia_web_audit::service`.

use katia_core::{KatiaError, KatiaResult};
use katia_web_audit::model::{AuditSummary, AuthorizedDomain, WebAuditReport};
use katia_web_audit::service::{self, AuditRequest};
use katia_web_audit::store;
use tauri::State;

use crate::state::AppState;

/// Domains with an active authorization, alphabetical.
#[tauri::command]
pub async fn web_list_authorized_domains(
    state: State<'_, AppState>,
) -> KatiaResult<Vec<AuthorizedDomain>> {
    store::list_authorized(state.database.pool()).await
}

/// Records that the user controls or is authorized for `domain`. `confirmed` must be `true`.
#[tauri::command]
pub async fn web_authorize_domain(
    state: State<'_, AppState>,
    domain: String,
    confirmed: bool,
) -> KatiaResult<AuthorizedDomain> {
    service::authorize_domain(state.database.pool(), &state.audit, &domain, confirmed).await
}

/// Revokes the authorization for `domain`. Returns `false` when no active authorization existed.
#[tauri::command]
pub async fn web_revoke_domain(state: State<'_, AppState>, domain: String) -> KatiaResult<bool> {
    service::revoke_domain(state.database.pool(), &state.audit, &domain).await
}

/// Runs a passive audit of an authorized domain. `confirmed` must be `true` for this run.
#[tauri::command]
pub async fn web_run_audit(
    state: State<'_, AppState>,
    domain: String,
    confirmed: bool,
) -> KatiaResult<WebAuditReport> {
    let offline_mode = state.settings.read().await.offline_mode;
    service::run_audit(
        state.database.pool(),
        &state.audit,
        AuditRequest {
            domain,
            confirmed,
            offline_mode,
        },
    )
    .await
}

/// Most recent stored audits, newest first (`limit` defaults to 50).
#[tauri::command]
pub async fn web_list_audits(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<AuditSummary>> {
    store::list_audits(state.database.pool(), limit.unwrap_or(50)).await
}

/// Full report of a stored audit.
#[tauri::command]
pub async fn web_get_audit(state: State<'_, AppState>, id: String) -> KatiaResult<WebAuditReport> {
    store::get_audit(state.database.pool(), &id)
        .await?
        .ok_or_else(|| KatiaError::NotFound("auditoría web".into()))
}
