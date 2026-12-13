//! Settings repository. `AppSettings` is stored as one JSON document under key `app`.

use chrono::Utc;
use katia_core::KatiaResult;
use katia_core::config::AppSettings;
use sqlx::SqlitePool;

use crate::{storage_error, time_text};

const APP_KEY: &str = "app";

/// Loads settings. Returns defaults when none are stored or the stored JSON is unreadable
/// (the unreadable case is logged, not fatal).
pub async fn load(pool: &SqlitePool) -> KatiaResult<AppSettings> {
    let stored = sqlx::query_scalar::<_, String>("SELECT value_json FROM settings WHERE key = ?1")
        .bind(APP_KEY)
        .fetch_optional(pool)
        .await
        .map_err(storage_error("leer la configuración"))?;
    match stored {
        None => Ok(AppSettings::default()),
        Some(json) => match serde_json::from_str::<AppSettings>(&json) {
            Ok(settings) => Ok(settings.validated().unwrap_or_default()),
            Err(_) => {
                tracing::warn!("configuración almacenada ilegible; se usan valores por defecto");
                Ok(AppSettings::default())
            }
        },
    }
}

/// Validates and saves settings. Returns the normalized settings that were stored.
pub async fn save(pool: &SqlitePool, settings: AppSettings) -> KatiaResult<AppSettings> {
    let settings = settings.validated()?;
    let json = serde_json::to_string(&settings)
        .map_err(|_| katia_core::KatiaError::Internal("serialización de configuración".into()))?;
    sqlx::query(
        "INSERT INTO settings (key, value_json, updated_at) VALUES (?1, ?2, ?3) \
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
    )
    .bind(APP_KEY)
    .bind(json)
    .bind(time_text::to_db(Utc::now()))
    .execute(pool)
    .await
    .map_err(storage_error("guardar la configuración"))?;
    Ok(settings)
}
