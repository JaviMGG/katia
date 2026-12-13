//! Dashboard summary (core area). Read-only: one call gathers what the home screen shows.
//!
//! Every figure is a count or a value stored by its module. Nothing here computes a score.

use std::collections::HashSet;

use katia_ai::store as ai_store;
use katia_audit::AuditEvent;
use katia_core::KatiaResult;
use katia_core::result::SourceStatus;
use katia_database::audit as audit_store;
use katia_incidents::model::CaseStatus;
use katia_vulnerability::store as vuln_store;
use serde::Serialize;
use tauri::{AppHandle, State};

use super::history::{RecentAnalysis, recent_analyses};
use super::incidents::service as incident_service;
use super::threat::source_manager;
use crate::state::AppState;

const RECENT_ANALYSES: u32 = 10;
const RECENT_ACTIVITY: u32 = 10;
/// Scans read to find the latest scan of each file. Anything older is not needed for the dashboard.
const SCANS_CONSIDERED: u32 = 200;

/// State of the AI assistant. `status` is a configuration state: no provider request is made here.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiSummary {
    pub configured: bool,
    pub provider_name: Option<String>,
    /// One of `disabled`, `no_provider`, `provider_disabled`, `configured`.
    pub status: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSummary {
    pub recent_analyses: Vec<RecentAnalysis>,
    pub open_cases: u32,
    /// Findings in the latest scan of each file name (the sum over those files).
    pub vulnerability_findings_count: u32,
    pub integrations: Vec<SourceStatus>,
    pub ai: AiSummary,
    pub recent_activity: Vec<AuditEvent>,
}

/// Gathers the dashboard. A failing store fails the whole call instead of showing partial zeros.
#[tauri::command]
pub async fn dashboard_summary(
    app: AppHandle,
    state: State<'_, AppState>,
) -> KatiaResult<DashboardSummary> {
    let settings = state.settings.read().await.clone();

    let recent = recent_analyses(&state, RECENT_ANALYSES).await?;

    let cases = incident_service(&app, &state)?.list_cases().await?;
    let open_cases = u32::try_from(
        cases
            .iter()
            .filter(|case| matches!(case.status, CaseStatus::Open))
            .count(),
    )
    .unwrap_or(u32::MAX);

    let scans = vuln_store::list_scans(state.database.pool(), SCANS_CONSIDERED).await?;
    let mut seen_files = HashSet::new();
    let vulnerability_findings_count = scans
        .iter()
        .filter(|scan| seen_files.insert(scan.file_name.as_str()))
        .fold(0u32, |total, scan| total.saturating_add(scan.finding_count));

    let sources = source_manager(&state)
        .list(settings.offline_mode)
        .await?
        .into_iter()
        .map(|info| SourceStatus {
            source: info.id,
            state: info.state,
            last_sync: info.last_sync,
            limits: Some(info.limits),
            terms: Some(info.terms),
        })
        .collect();

    let provider = match settings.default_ai_provider.as_deref() {
        Some(id) => ai_store::get_provider(state.database.pool(), id).await?,
        None => None,
    };
    let (configured, status) = match (&provider, settings.ai_enabled) {
        (_, false) => (false, "disabled"),
        (None, true) => (false, "no_provider"),
        (Some(config), true) if !config.enabled => (false, "provider_disabled"),
        (Some(_), true) => (true, "configured"),
    };
    let ai = AiSummary {
        configured,
        provider_name: provider.map(|config| config.label),
        status,
    };

    let recent_activity = audit_store::list_recent(state.database.pool(), RECENT_ACTIVITY).await?;

    Ok(DashboardSummary {
        recent_analyses: recent,
        open_cases,
        vulnerability_findings_count,
        integrations: sources,
        ai,
        recent_activity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_summary_serializes_contract_keys() -> Result<(), serde_json::Error> {
        let summary = DashboardSummary {
            recent_analyses: Vec::new(),
            open_cases: 0,
            vulnerability_findings_count: 0,
            integrations: Vec::new(),
            ai: AiSummary {
                configured: false,
                provider_name: None,
                status: "disabled",
            },
            recent_activity: Vec::new(),
        };
        let value = serde_json::to_value(&summary)?;
        for key in [
            "recentAnalyses",
            "openCases",
            "vulnerabilityFindingsCount",
            "integrations",
            "ai",
            "recentActivity",
        ] {
            assert!(value.get(key).is_some(), "falta el campo {key}");
        }
        assert_eq!(value["openCases"], 0);
        assert!(value["ai"]["providerName"].is_null());
        assert_eq!(value["ai"]["status"], "disabled");
        assert!(value.get("open_cases").is_none());
        Ok(())
    }
}
