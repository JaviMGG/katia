//! Threat intelligence commands. Not registered in `generate_handler!` yet (the integrator does that).
//! Every command validates input in Rust; the frontend never supplies paths or SQL.

use std::sync::Arc;

use chrono::Utc;
use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::permissions::{Permission, PermissionSet};
use katia_core::result::AnalysisResult;
use katia_core::secrets::OsKeyringStore;
use katia_core::tools::{ToolCategory, ToolDescriptor, authorize};
use katia_core::{KatiaError, KatiaResult};
use katia_database::cache::SqliteCache;
use katia_integrations::{KEYRING_SERVICE, SourceManager};
use katia_threat_intel::export::{self, ExportFormat};
use katia_threat_intel::store::{self, Classification, IndicatorDetail, RelationKind};
use katia_threat_intel::{
    Indicator, IndicatorKind, LookupOptions, RecentLookup, lookup_indicator, recent_lookups,
};
use serde::Serialize;
use tauri::State;

use crate::state::AppState;

/// Result of local classification (no network).
#[derive(Debug, Serialize)]
pub struct IndicatorInfo {
    pub kind: IndicatorKind,
    pub value: String,
}

/// Checks the permission model for a command, using the interactive user's grants.
/// The tool is not registered in the registry; this applies the same rules as `tools::authorize`.
pub(crate) fn require(
    name: &str,
    permissions: &[Permission],
    needs_internet: bool,
    modifies_data: bool,
) -> KatiaResult<()> {
    let descriptor = ToolDescriptor {
        name: name.to_string(),
        description: String::new(),
        category: ToolCategory::Intelligence,
        parameters: serde_json::json!({}),
        permissions: permissions.to_vec(),
        needs_internet,
        modifies_data,
        requires_confirmation: false,
    };
    authorize(&descriptor, &PermissionSet::interactive_user(), true)
}

pub(crate) fn source_manager(state: &AppState) -> SourceManager {
    SourceManager::new(
        state.database.pool().clone(),
        Arc::new(OsKeyringStore::new(KEYRING_SERVICE)),
    )
}

pub(crate) async fn record_audit(state: &AppState, event: AuditEvent) -> KatiaResult<()> {
    state.audit.record(event).await
}

fn outcome_of<T>(result: &KatiaResult<T>) -> AuditOutcome {
    match result {
        Ok(_) => AuditOutcome::Success,
        Err(
            KatiaError::PermissionDenied(_)
            | KatiaError::ConfirmationRequired(_)
            | KatiaError::InvalidInput(_),
        ) => AuditOutcome::Denied,
        Err(_) => AuditOutcome::Failed,
    }
}

/// Validates and classifies an indicator locally. Never touches the network.
#[tauri::command]
pub fn threat_classify(value: String) -> KatiaResult<IndicatorInfo> {
    let indicator = Indicator::parse(&value)?;
    Ok(IndicatorInfo {
        kind: indicator.kind,
        value: indicator.value,
    })
}

/// Looks up an indicator in the configured sources. `confirmed` must be true when remote
/// sources will receive the indicator and the user has confirmed it.
#[tauri::command]
pub async fn threat_lookup(
    state: State<'_, AppState>,
    value: String,
    confirmed: Option<bool>,
) -> KatiaResult<AnalysisResult> {
    let settings = state.settings.read().await.clone();
    let confirmed = confirmed.unwrap_or(false);
    let manager = source_manager(&state);
    let cache = SqliteCache::new(state.database.pool().clone());
    let options = LookupOptions {
        offline: settings.offline_mode,
        confirmed,
        require_confirmation: settings.confirm_external_transmission,
        now: Utc::now(),
    };
    let result = lookup_indicator(&value, &manager, &cache, state.database.pool(), options).await;
    let kind = Indicator::parse(&value)
        .map(|i| i.kind.as_str())
        .unwrap_or("invalid");
    let event = AuditEvent::new(AuditActor::User, "threat.lookup", outcome_of(&result))
        .with_tool("threat_lookup")
        .with_target("indicator", kind);
    record_audit(&state, event).await?;
    result
}

/// Recent lookups from history, newest first.
#[tauri::command]
pub async fn threat_recent_lookups(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<RecentLookup>> {
    recent_lookups(state.database.pool(), limit.unwrap_or(50)).await
}

/// Classification, notes and relations of an indicator.
#[tauri::command]
pub async fn threat_get_indicator(
    state: State<'_, AppState>,
    value: String,
) -> KatiaResult<IndicatorDetail> {
    let indicator = Indicator::parse(&value)?;
    store::detail(state.database.pool(), &indicator).await
}

/// Sets the manual classification of an indicator.
#[tauri::command]
pub async fn threat_set_classification(
    state: State<'_, AppState>,
    value: String,
    classification: Classification,
) -> KatiaResult<IndicatorDetail> {
    require("threat_set_classification", &[], false, true)?;
    let indicator = Indicator::parse(&value)?;
    store::set_classification(
        state.database.pool(),
        &indicator,
        classification,
        Utc::now(),
    )
    .await?;
    store::detail(state.database.pool(), &indicator).await
}

/// Adds an investigation note to an indicator.
#[tauri::command]
pub async fn threat_add_note(
    state: State<'_, AppState>,
    value: String,
    body: String,
) -> KatiaResult<IndicatorDetail> {
    require("threat_add_note", &[], false, true)?;
    let indicator = Indicator::parse(&value)?;
    store::add_note(state.database.pool(), &indicator, &body, Utc::now()).await?;
    store::detail(state.database.pool(), &indicator).await
}

/// Deletes an investigation note.
#[tauri::command]
pub async fn threat_delete_note(state: State<'_, AppState>, note_id: String) -> KatiaResult<()> {
    require("threat_delete_note", &[], false, true)?;
    if store::delete_note(state.database.pool(), &note_id).await? {
        Ok(())
    } else {
        Err(KatiaError::NotFound("nota".into()))
    }
}

/// Adds a relation from `source_value` to `target_value`. Returns the source indicator's record.
#[tauri::command]
pub async fn threat_add_relation(
    state: State<'_, AppState>,
    source_value: String,
    target_value: String,
    relation_kind: RelationKind,
    note: Option<String>,
) -> KatiaResult<IndicatorDetail> {
    require("threat_add_relation", &[], false, true)?;
    let source = Indicator::parse(&source_value)?;
    let target = Indicator::parse(&target_value)?;
    store::add_relation(
        state.database.pool(),
        &source,
        &target,
        relation_kind,
        note.as_deref(),
        Utc::now(),
    )
    .await?;
    store::detail(state.database.pool(), &source).await
}

/// Deletes a relation.
#[tauri::command]
pub async fn threat_delete_relation(
    state: State<'_, AppState>,
    relation_id: String,
) -> KatiaResult<()> {
    require("threat_delete_relation", &[], false, true)?;
    if store::delete_relation(state.database.pool(), &relation_id).await? {
        Ok(())
    } else {
        Err(KatiaError::NotFound("relación".into()))
    }
}

/// Serializes a lookup result the frontend holds. Returns the file content; the frontend saves it.
#[tauri::command]
pub fn threat_export_result(format: ExportFormat, result: AnalysisResult) -> KatiaResult<String> {
    match format {
        ExportFormat::Json => export::result_json(&result),
        ExportFormat::Csv => export::result_csv(&result),
    }
}

/// Serializes an indicator record (notes, relations) as JSON or CSV.
#[tauri::command]
pub async fn threat_export_indicator(
    state: State<'_, AppState>,
    value: String,
    format: ExportFormat,
) -> KatiaResult<String> {
    let indicator = Indicator::parse(&value)?;
    let detail = store::detail(state.database.pool(), &indicator).await?;
    match format {
        ExportFormat::Json => export::indicator_json(&detail),
        ExportFormat::Csv => export::indicator_csv(&detail),
    }
}
