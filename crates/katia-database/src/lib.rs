//! SQLite persistence for KATIA.
//!
//! - [`Database::open`] opens the pool (WAL, foreign keys on, busy timeout) and applies migrations
//!   from `../../migrations` (embedded at compile time by `sqlx::migrate!`).
//! - Queries use the runtime API (`sqlx::query*`), so no `DATABASE_URL` is needed at build time.
//! - Repositories: [`settings`], [`audit`] (append-only), [`executions`], [`jobs`], [`history`], [`cache`].
//!
//! Timestamps are stored with [`time_text`] helpers as fixed-width UTC strings.

pub mod audit;
pub mod cache;
pub mod executions;
pub mod history;
pub mod jobs;
pub mod settings;
pub mod time_text;

use std::path::Path;
use std::time::Duration;

use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

use katia_core::{KatiaError, KatiaResult};

/// Handle to the KATIA database. Cheap to clone (wraps a pool).
#[derive(Clone, Debug)]
pub struct Database {
    pool: SqlitePool,
}

impl Database {
    /// Opens (creating if needed) the database at `path` and applies pending migrations.
    pub async fn open(path: &Path) -> KatiaResult<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .map_err(storage_error("abrir la base de datos"))?;
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .map_err(storage_error("aplicar migraciones"))?;
        tracing::info!("base de datos lista");
        Ok(Self { pool })
    }

    /// Underlying pool, for repositories and tests.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Closes all connections.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// Maps a `sqlx` error to a safe [`KatiaError::Storage`]. Row values and SQL text are not included.
pub(crate) fn storage_error<E>(operation: &'static str) -> impl FnOnce(E) -> KatiaError {
    move |_err: E| {
        tracing::warn!(operation, "fallo de base de datos");
        KatiaError::Storage(format!("fallo al {operation}"))
    }
}

/// Serializes a snake_case enum to its database text (e.g. `Verdict::NoKnownDetections` -> `no_known_detections`).
pub(crate) fn enum_text<T: serde::Serialize>(value: &T) -> KatiaResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(KatiaError::Internal("serialización de enumeración".into())),
    }
}

/// Parses a snake_case enum from database text.
pub(crate) fn enum_from_text<T: serde::de::DeserializeOwned>(text: &str) -> KatiaResult<T> {
    serde_json::from_value(serde_json::Value::String(text.to_string()))
        .map_err(|_| KatiaError::Storage("valor de enumeración almacenado no válido".into()))
}
