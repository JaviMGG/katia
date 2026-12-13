//! Events pushed from the backend to the frontend. Serialized as tagged JSON
//! (`{"type": "...", ...}`). Mirrored in `frontend/src/types/app.ts`.

use serde::Serialize;

use crate::config::AppSettings;
use crate::jobs::JobSnapshot;
use crate::result::SourceState;

/// Tauri event channel used for all KATIA events.
pub const EVENT_CHANNEL: &str = "katia://event";

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KatiaEvent {
    /// A job changed state.
    JobUpdated { job: JobSnapshot },
    /// Settings were saved.
    SettingsChanged { settings: AppSettings },
    /// A source changed connection state.
    SourceStatusChanged { source: String, state: SourceState },
    /// Short user notification. Text must not contain secrets or file contents.
    Notification {
        level: NotificationLevel,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationLevel {
    Info,
    Success,
    Warning,
    Error,
}
