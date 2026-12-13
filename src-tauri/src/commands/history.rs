//! Investigation history across all tools (core area). Read-only.
//!
//! Each tool writes its own `investigation_history` row when an analysis completes. These
//! commands only read those rows, newest first.

use chrono::{DateTime, Utc};
use katia_core::{KatiaResult, RiskLevel, Verdict};
use katia_database::history::{self, HistoryEntry};
use serde::Serialize;
use tauri::State;
use uuid::Uuid;

use crate::state::AppState;

/// Entries returned when the caller gives no limit.
pub const DEFAULT_HISTORY_LIMIT: u32 = 50;
/// Largest page the frontend can request.
pub const MAX_HISTORY_LIMIT: u32 = 200;

/// One completed analysis, as shown in the dashboard and in the history list.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentAnalysis {
    pub id: Uuid,
    pub tool: String,
    pub title: String,
    pub verdict: Option<Verdict>,
    pub risk: Option<RiskLevel>,
    pub analyzed_at: DateTime<Utc>,
}

impl From<HistoryEntry> for RecentAnalysis {
    fn from(entry: HistoryEntry) -> Self {
        Self {
            id: entry.id,
            tool: entry.tool,
            title: entry.title,
            verdict: entry.verdict,
            risk: entry.risk,
            analyzed_at: entry.created_at,
        }
    }
}

/// Newest analyses across all tools. `limit` is clamped by the caller.
pub async fn recent_analyses(state: &AppState, limit: u32) -> KatiaResult<Vec<RecentAnalysis>> {
    let entries = history::list_recent(state.database.pool(), limit).await?;
    Ok(entries.into_iter().map(RecentAnalysis::from).collect())
}

/// Investigation history, newest first. `limit` defaults to 50 and is clamped to 1..=200.
#[tauri::command]
pub async fn history_list(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<RecentAnalysis>> {
    let limit = limit
        .unwrap_or(DEFAULT_HISTORY_LIMIT)
        .clamp(1, MAX_HISTORY_LIMIT);
    recent_analyses(&state, limit).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_analysis_serializes_camel_case_fields() -> Result<(), serde_json::Error> {
        let analysis = RecentAnalysis {
            id: Uuid::nil(),
            tool: "file_inspect".into(),
            title: "muestra.exe".into(),
            verdict: None,
            risk: None,
            analyzed_at: DateTime::<Utc>::UNIX_EPOCH,
        };
        let value = serde_json::to_value(&analysis)?;
        assert_eq!(value["tool"], "file_inspect");
        assert!(value["verdict"].is_null());
        assert!(value["analyzedAt"].is_string());
        assert!(value.get("analyzed_at").is_none());
        Ok(())
    }
}
