//! Scam and phishing detector commands (crate `katia-phishing`, spec 5.2).
//!
//! The frontend never sends paths: files arrive as grant tokens (`pick_file`). Results are stored in
//! `phishing_analysis` and `investigation_history`; the analyzed content is never stored.

use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::permissions::PermissionSet;
use katia_core::safe_fs;
use katia_core::tools::{ToolDescriptor, authorize};
use katia_core::{KatiaError, KatiaResult};
use katia_phishing::{InputKind, InputSource, PhishingHistoryItem, PhishingReport};
use tauri::State;

use crate::state::AppState;

const TOOL_TEXT: &str = "phishing_analyze_text";
const TOOL_FILE: &str = "phishing_analyze_file";

/// Analyzes pasted text, an SMS, a conversation, URLs or raw headers.
/// `kind` is one of `text`, `sms`, `conversation`, `url`, `headers`. EML goes through `analyze_phishing_file`.
#[tauri::command]
pub async fn analyze_phishing_text(
    state: State<'_, AppState>,
    kind: InputKind,
    content: String,
) -> KatiaResult<PhishingReport> {
    if kind == InputKind::Eml {
        return Err(KatiaError::InvalidInput(
            "los correos EML se analizan desde un archivo".into(),
        ));
    }
    authorize_tool(TOOL_TEXT)?;
    run_analysis(
        &state,
        kind,
        InputSource::Pasted,
        content.into_bytes(),
        TOOL_TEXT,
    )
    .await
}

/// Analyzes an EML message from a granted file token. Attachments are hashed, never opened.
#[tauri::command]
pub async fn analyze_phishing_file(
    state: State<'_, AppState>,
    token: String,
) -> KatiaResult<PhishingReport> {
    authorize_tool(TOOL_FILE)?;
    let limit = {
        let settings = state.settings.read().await;
        settings
            .max_file_bytes()
            .min(u64::try_from(katia_phishing::MAX_MESSAGE_BYTES).unwrap_or(u64::MAX))
    };
    let file = state.grants.resolve(&token, limit)?;
    let bytes = safe_fs::read_bounded(&file, limit)?;
    run_analysis(
        &state,
        InputKind::Eml,
        InputSource::GrantedFile,
        bytes,
        TOOL_FILE,
    )
    .await
}

/// Most recent phishing analyses, newest first (summaries only).
#[tauri::command]
pub async fn list_phishing_history(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<PhishingHistoryItem>> {
    katia_phishing::store::list(state.database.pool(), limit.unwrap_or(50)).await
}

/// Full stored report of one phishing analysis.
#[tauri::command]
pub async fn get_phishing_analysis(
    state: State<'_, AppState>,
    id: String,
) -> KatiaResult<PhishingReport> {
    katia_phishing::store::get(state.database.pool(), &id).await
}

fn authorize_tool(name: &str) -> KatiaResult<()> {
    let descriptor: ToolDescriptor = katia_phishing::tool_descriptors()
        .into_iter()
        .find(|tool| tool.name == name)
        .ok_or_else(|| KatiaError::Internal("herramienta de phishing no declarada".into()))?;
    authorize(&descriptor, &PermissionSet::interactive_user(), false)
}

async fn run_analysis(
    state: &AppState,
    kind: InputKind,
    source: InputSource,
    bytes: Vec<u8>,
    tool: &str,
) -> KatiaResult<PhishingReport> {
    // Analysis is CPU-bound; keep it off the async runtime threads.
    let report = tokio::task::spawn_blocking(move || katia_phishing::analyze(kind, source, &bytes))
        .await
        .map_err(|_| KatiaError::Internal("el análisis de phishing se interrumpió".into()))??;

    katia_phishing::store::save(state.database.pool(), &report).await?;
    state
        .audit
        .record(
            AuditEvent::new(AuditActor::User, "phishing.analyzed", AuditOutcome::Success)
                .with_tool(tool)
                .with_target("phishing_input", report.input_sha256.clone()),
        )
        .await?;
    Ok(report)
}
