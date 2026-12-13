//! Tauri command layer.
//!
//! Core commands are implemented here. Area commands live in one file per area. Every command
//! function is listed in `generate_handler!` in `lib.rs`; the registry of tools is in `state.rs`.

pub mod agents;
pub mod ai;
pub mod dashboard;
pub mod exposure;
pub mod file;
pub mod history;
pub mod incidents;
pub mod integrations;
pub mod link;
pub mod malware;
pub mod phishing;
pub mod privacy;
pub mod threat;
pub mod vuln;
pub mod web;

use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::config::AppSettings;
use katia_core::events::{EVENT_CHANNEL, KatiaEvent};
use katia_core::result::{SourceState, SourceStatus};
use katia_core::tools::ToolDescriptor;
use katia_core::{KatiaError, KatiaResult};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_dialog::DialogExt;

use crate::grants::GrantedFile;
use crate::state::AppState;

/// Sources that KATIA knows about. None is configured in the foundation.
const KNOWN_SOURCES: &[&str] = &["urlhaus", "osv", "virustotal"];

#[derive(Debug, Serialize)]
pub struct AppInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub platform: &'static str,
    pub arch: &'static str,
}

#[tauri::command]
pub fn get_app_info() -> AppInfo {
    AppInfo {
        name: "KATIA",
        version: env!("CARGO_PKG_VERSION"),
        platform: std::env::consts::OS,
        arch: std::env::consts::ARCH,
    }
}

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> KatiaResult<AppSettings> {
    Ok(state.settings.read().await.clone())
}

#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: AppSettings,
) -> KatiaResult<AppSettings> {
    let saved = katia_database::settings::save(state.database.pool(), settings).await?;
    *state.settings.write().await = saved.clone();
    state
        .audit
        .record(
            AuditEvent::new(AuditActor::User, "settings.updated", AuditOutcome::Success)
                .with_target("settings", "app"),
        )
        .await?;
    emit(
        &app,
        KatiaEvent::SettingsChanged {
            settings: saved.clone(),
        },
    );
    Ok(saved)
}

#[tauri::command]
pub fn list_tools(state: State<'_, AppState>) -> Vec<ToolDescriptor> {
    state.registry.list()
}

#[tauri::command]
pub async fn list_audit_events(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<AuditEvent>> {
    katia_database::audit::list_recent(state.database.pool(), limit.unwrap_or(100)).await
}

#[tauri::command]
pub fn get_source_status() -> Vec<SourceStatus> {
    KNOWN_SOURCES
        .iter()
        .map(|source| SourceStatus {
            source: (*source).to_string(),
            state: SourceState::NotConfigured,
            last_sync: None,
            limits: None,
            terms: None,
        })
        .collect()
}

/// Opens the native file dialog (backend side) and returns a grant token, or `None` if cancelled.
#[tauri::command]
pub async fn pick_file(
    app: AppHandle,
    state: State<'_, AppState>,
) -> KatiaResult<Option<GrantedFile>> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app.dialog().file().pick_file(move |picked| {
        let _ = sender.send(picked);
    });
    let picked = receiver.await.map_err(|_| {
        KatiaError::Internal("el diálogo de archivos se cerró inesperadamente".into())
    })?;
    let Some(file_path) = picked else {
        return Ok(None);
    };
    let path = file_path.into_path().map_err(|_| KatiaError::InvalidPath)?;
    let max_bytes = state.settings.read().await.max_file_bytes();
    let granted = state.grants.issue(&path, max_bytes)?;
    state
        .audit
        .record(
            AuditEvent::new(AuditActor::User, "file.granted", AuditOutcome::Success)
                .with_target("file", granted.token.clone()),
        )
        .await?;
    Ok(Some(granted))
}

/// Emits an event to the frontend. A failed emit must not fail the command, so it is logged.
pub fn emit(app: &AppHandle, event: KatiaEvent) {
    if let Err(error) = app.emit(EVENT_CHANNEL, event) {
        tracing::warn!(?error, "no se pudo emitir el evento al frontend");
    }
}
