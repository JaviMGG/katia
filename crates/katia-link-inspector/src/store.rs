//! Persistence of link analyses (`link_analysis`) and their entry in the investigation history.

use chrono::{DateTime, Utc};
use katia_audit::AuditActor;
use katia_core::{AnalysisResult, KatiaError, KatiaResult, RiskLevel, Verdict};
use katia_database::executions::{self, ExecutionStatus, ToolExecution};
use katia_database::history::{self, HistoryEntry};
use katia_database::time_text;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::analysis::LinkAnalysis;
use crate::normalize::UrlView;
use crate::qr::QrPayloadAnalysis;
use crate::remote::RedirectChain;

/// Origin of a stored analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Url,
    Qr,
}

/// Type-specific details, stored as JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // one record per analysis; the size difference is irrelevant
pub enum RecordDetails {
    Url {
        view: UrlView,
        redirect: Option<RedirectChain>,
    },
    Qr {
        file_name: String,
        payloads: Vec<QrPayloadAnalysis>,
    },
}

/// A stored analysis as returned to the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkRecord {
    pub id: Uuid,
    pub source_kind: SourceKind,
    pub input_text: String,
    pub host: Option<String>,
    pub verdict: Verdict,
    pub risk: RiskLevel,
    pub remote_checked: bool,
    pub result: AnalysisResult,
    pub details: RecordDetails,
    pub created_at: DateTime<Utc>,
}

impl LinkRecord {
    /// Builds a record for a URL analysis.
    pub fn from_url(analysis: LinkAnalysis, remote_checked: bool) -> Self {
        let host = analysis.view.host_ascii.clone();
        Self {
            id: Uuid::new_v4(),
            source_kind: SourceKind::Url,
            input_text: analysis.view.url.clone(),
            host,
            verdict: analysis.result.verdict,
            risk: analysis.result.risk,
            remote_checked,
            details: RecordDetails::Url {
                view: analysis.view,
                redirect: analysis.redirect,
            },
            result: analysis.result,
            created_at: Utc::now(),
        }
    }

    /// Builds a record for a QR read.
    pub fn from_qr(
        file_name: &str,
        result: AnalysisResult,
        payloads: Vec<QrPayloadAnalysis>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            source_kind: SourceKind::Qr,
            input_text: file_name.to_string(),
            host: None,
            verdict: result.verdict,
            risk: result.risk,
            remote_checked: false,
            details: RecordDetails::Qr {
                file_name: file_name.to_string(),
                payloads,
            },
            result,
            created_at: Utc::now(),
        }
    }
}

fn text_of<T: Serialize>(value: &T) -> KatiaResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(KatiaError::Internal("serialización de enumeración".into())),
    }
}

fn parse_text<T: serde::de::DeserializeOwned>(text: &str) -> KatiaResult<T> {
    serde_json::from_value(serde_json::Value::String(text.to_string()))
        .map_err(|_| KatiaError::Storage("valor almacenado no válido".into()))
}

/// Saves a record in `link_analysis` and in the shared investigation history.
pub async fn save(pool: &SqlitePool, record: &LinkRecord) -> KatiaResult<()> {
    let result_json = serde_json::to_string(&record.result)
        .map_err(|_| KatiaError::Internal("serialización de resultado".into()))?;
    let details_json = serde_json::to_string(&record.details)
        .map_err(|_| KatiaError::Internal("serialización de detalles".into()))?;
    sqlx::query(
        "INSERT INTO link_analysis (id, source_kind, input_text, host, verdict, risk, remote_checked, result_json, details_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(record.id.to_string())
    .bind(text_of(&record.source_kind)?)
    .bind(&record.input_text)
    .bind(record.host.as_deref())
    .bind(text_of(&record.verdict)?)
    .bind(text_of(&record.risk)?)
    .bind(i64::from(record.remote_checked))
    .bind(result_json)
    .bind(details_json)
    .bind(time_text::to_db(record.created_at))
    .execute(pool)
    .await
    .map_err(|_| KatiaError::Storage("fallo al guardar el análisis de enlace".into()))?;

    let title = match record.source_kind {
        SourceKind::Url => format!("Enlace: {}", record.host.clone().unwrap_or_default()),
        SourceKind::Qr => format!("QR: {}", record.input_text),
    };
    let entry = HistoryEntry::from_analysis(title, &record.result, None)?;
    history::insert(pool, &entry).await
}

/// Most recent link analyses, newest first. `limit` is clamped to 1..=200.
pub async fn list_recent(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<LinkRecord>> {
    let rows = sqlx::query(
        "SELECT id, source_kind, input_text, host, verdict, risk, remote_checked, result_json, details_json, created_at \
         FROM link_analysis ORDER BY created_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 200)))
    .fetch_all(pool)
    .await
    .map_err(|_| KatiaError::Storage("fallo al leer el historial de enlaces".into()))?;
    rows.iter().map(record_from_row).collect()
}

fn record_from_row(row: &sqlx::sqlite::SqliteRow) -> KatiaResult<LinkRecord> {
    let storage = || KatiaError::Storage("fila de análisis de enlace no válida".into());
    let id: String = row.try_get("id").map_err(|_| storage())?;
    let source_kind: String = row.try_get("source_kind").map_err(|_| storage())?;
    let verdict: String = row.try_get("verdict").map_err(|_| storage())?;
    let risk: String = row.try_get("risk").map_err(|_| storage())?;
    let remote: i64 = row.try_get("remote_checked").map_err(|_| storage())?;
    let result_json: String = row.try_get("result_json").map_err(|_| storage())?;
    let details_json: String = row.try_get("details_json").map_err(|_| storage())?;
    let created: String = row.try_get("created_at").map_err(|_| storage())?;
    Ok(LinkRecord {
        id: Uuid::parse_str(&id).map_err(|_| storage())?,
        source_kind: parse_text(&source_kind)?,
        input_text: row.try_get("input_text").map_err(|_| storage())?,
        host: row.try_get("host").map_err(|_| storage())?,
        verdict: parse_text(&verdict)?,
        risk: parse_text(&risk)?,
        remote_checked: remote != 0,
        result: serde_json::from_str(&result_json).map_err(|_| storage())?,
        details: serde_json::from_str(&details_json).map_err(|_| storage())?,
        created_at: time_text::from_db(&created)?,
    })
}

/// Records the start of a tool call in `tool_executions` and returns its id.
pub async fn start_execution(pool: &SqlitePool, tool: &str) -> KatiaResult<Uuid> {
    let execution = ToolExecution {
        id: Uuid::new_v4(),
        tool: tool.to_string(),
        actor: AuditActor::User,
        job_id: None,
        confirmed: false,
        status: ExecutionStatus::Running,
        started_at: Utc::now(),
        finished_at: None,
        error_code: None,
    };
    executions::start(pool, &execution).await?;
    Ok(execution.id)
}

/// Sets the final status of a recorded tool call.
pub async fn finish_execution(
    pool: &SqlitePool,
    id: Uuid,
    status: ExecutionStatus,
    error_code: Option<&str>,
) -> KatiaResult<()> {
    executions::complete(pool, id, status, error_code).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{AnalyzeOptions, analyze_url};
    use katia_database::Database;

    #[tokio::test]
    async fn url_analysis_round_trips_through_sqlite_and_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(&dir.path().join("katia.sqlite3"))
            .await
            .expect("database opens and applies migrations");
        let analysis = analyze_url(
            "https://paypa1-secure.example/login",
            &AnalyzeOptions::local(false),
        )
        .await
        .expect("analyzes");
        let expected_indicators = analysis.result.indicators.len();
        let record = LinkRecord::from_url(analysis, false);

        save(db.pool(), &record).await.expect("saves");
        let listed = list_recent(db.pool(), 10).await.expect("lists");
        assert_eq!(listed.len(), 1);
        let stored = &listed[0];
        assert_eq!(stored.id, record.id);
        assert_eq!(stored.input_text, "https://paypa1-secure.example/login");
        assert_eq!(stored.verdict, Verdict::SuspiciousHeuristic);
        assert_eq!(stored.risk, RiskLevel::High);
        assert_eq!(stored.result.indicators.len(), expected_indicators);
        assert!(!stored.remote_checked);
        assert!(matches!(stored.details, RecordDetails::Url { .. }));

        let history = katia_database::history::list_recent(db.pool(), 10)
            .await
            .expect("history lists");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].tool, "link_inspect");
        assert_eq!(history[0].verdict, Some(Verdict::SuspiciousHeuristic));

        let execution = start_execution(db.pool(), "link_inspect")
            .await
            .expect("execution starts");
        finish_execution(db.pool(), execution, ExecutionStatus::Success, None)
            .await
            .expect("execution finishes");
        let executions = katia_database::executions::list_recent(db.pool(), 10)
            .await
            .expect("executions list");
        assert!(
            executions
                .iter()
                .any(|e| e.id == execution && e.status == ExecutionStatus::Success)
        );

        db.close().await;
    }
}
