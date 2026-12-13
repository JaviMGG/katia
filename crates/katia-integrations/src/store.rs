//! SQLite repository for source configuration and local feed entries.
//! Runtime queries only (no `query!` macros, no `DATABASE_URL` at build time).

use chrono::{DateTime, SecondsFormat, Utc};
use katia_core::{KatiaError, KatiaResult};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::config::{SourceRow, SourceSettings};
use crate::ioc::{Indicator, IndicatorKind};
use crate::local_feed::FeedRow;

fn storage(operation: &'static str) -> impl FnOnce(sqlx::Error) -> KatiaError {
    move |_| {
        tracing::warn!(operation, "fallo de base de datos");
        KatiaError::Storage(format!("fallo al {operation}"))
    }
}

fn to_db(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn from_db(text: &str) -> KatiaResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| KatiaError::Storage("marca temporal almacenada no válida".into()))
}

/// Loads the configuration of one source, if it was ever saved.
pub async fn load_row(pool: &SqlitePool, id: &str) -> KatiaResult<Option<SourceRow>> {
    let row = sqlx::query(
        "SELECT id, enabled, base_url, secret_ref, settings_json, last_sync_at, last_error_code, updated_at \
         FROM intelligence_sources WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(storage("leer fuentes"))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let settings_json: String = row
        .try_get("settings_json")
        .map_err(storage("leer fuentes"))?;
    let settings: SourceSettings = serde_json::from_str(&settings_json)
        .map_err(|_| KatiaError::Storage("configuración de fuente no válida".into()))?;
    let last_sync: Option<String> = row
        .try_get("last_sync_at")
        .map_err(storage("leer fuentes"))?;
    let updated: String = row.try_get("updated_at").map_err(storage("leer fuentes"))?;
    let enabled: i64 = row.try_get("enabled").map_err(storage("leer fuentes"))?;
    Ok(Some(SourceRow {
        id: row.try_get("id").map_err(storage("leer fuentes"))?,
        enabled: enabled != 0,
        base_url: row.try_get("base_url").map_err(storage("leer fuentes"))?,
        secret_ref: row.try_get("secret_ref").map_err(storage("leer fuentes"))?,
        settings,
        last_sync_at: last_sync.as_deref().map(from_db).transpose()?,
        last_error_code: row
            .try_get("last_error_code")
            .map_err(storage("leer fuentes"))?,
        updated_at: from_db(&updated)?,
    }))
}

/// Inserts or replaces the configuration of a source.
pub async fn save_row(pool: &SqlitePool, row: &SourceRow) -> KatiaResult<()> {
    let settings_json = serde_json::to_string(&row.settings)
        .map_err(|_| KatiaError::Internal("serialización de configuración".into()))?;
    sqlx::query(
        "INSERT INTO intelligence_sources (id, enabled, base_url, secret_ref, settings_json, last_sync_at, last_error_code, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, base_url = excluded.base_url, \
         secret_ref = excluded.secret_ref, settings_json = excluded.settings_json, \
         last_sync_at = excluded.last_sync_at, last_error_code = excluded.last_error_code, \
         updated_at = excluded.updated_at",
    )
    .bind(&row.id)
    .bind(i64::from(row.enabled))
    .bind(&row.base_url)
    .bind(&row.secret_ref)
    .bind(settings_json)
    .bind(row.last_sync_at.map(to_db))
    .bind(&row.last_error_code)
    .bind(to_db(row.updated_at))
    .execute(pool)
    .await
    .map_err(storage("guardar fuente"))?;
    Ok(())
}

/// Records a successful contact with a source and clears its last error.
pub async fn record_success(pool: &SqlitePool, id: &str, now: DateTime<Utc>) -> KatiaResult<()> {
    sqlx::query(
        "UPDATE intelligence_sources SET last_sync_at = ?2, last_error_code = NULL, updated_at = ?2 WHERE id = ?1",
    )
    .bind(id)
    .bind(to_db(now))
    .execute(pool)
    .await
    .map_err(storage("registrar fuente"))?;
    Ok(())
}

/// Records a failure code (stable, no detail) for a source.
pub async fn record_error(
    pool: &SqlitePool,
    id: &str,
    code: &str,
    now: DateTime<Utc>,
) -> KatiaResult<()> {
    sqlx::query(
        "UPDATE intelligence_sources SET last_error_code = ?2, updated_at = ?3 WHERE id = ?1",
    )
    .bind(id)
    .bind(code)
    .bind(to_db(now))
    .execute(pool)
    .await
    .map_err(storage("registrar error de fuente"))?;
    Ok(())
}

/// One local list hit for an indicator.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalHit {
    pub feed_name: String,
    pub label: Option<String>,
    pub imported_at: DateTime<Utc>,
}

/// Summary of an imported feed.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct FeedSummary {
    pub feed_name: String,
    pub entries: i64,
    pub imported_at: DateTime<Utc>,
}

/// Total number of stored local entries.
pub async fn local_entry_count(pool: &SqlitePool) -> KatiaResult<i64> {
    sqlx::query_scalar("SELECT COUNT(*) FROM local_feed_entries")
        .fetch_one(pool)
        .await
        .map_err(storage("contar entradas locales"))
}

/// Replaces all entries of `feed_name` with `rows` in one transaction. Returns rows stored.
pub async fn replace_feed(
    pool: &SqlitePool,
    feed_name: &str,
    rows: &[FeedRow],
    now: DateTime<Utc>,
) -> KatiaResult<u64> {
    let mut tx = pool.begin().await.map_err(storage("importar lista"))?;
    sqlx::query("DELETE FROM local_feed_entries WHERE feed_name = ?1")
        .bind(feed_name)
        .execute(&mut *tx)
        .await
        .map_err(storage("importar lista"))?;
    let mut stored = 0u64;
    for row in rows {
        let result = sqlx::query(
            "INSERT OR IGNORE INTO local_feed_entries (id, feed_name, kind, value, label, imported_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(feed_name)
        .bind(row.indicator.kind.as_str())
        .bind(&row.indicator.value)
        .bind(&row.label)
        .bind(to_db(now))
        .execute(&mut *tx)
        .await
        .map_err(storage("importar lista"))?;
        stored += result.rows_affected();
    }
    tx.commit().await.map_err(storage("importar lista"))?;
    Ok(stored)
}

/// Feeds that contain the indicator.
pub async fn local_hits(pool: &SqlitePool, indicator: &Indicator) -> KatiaResult<Vec<LocalHit>> {
    let rows = sqlx::query(
        "SELECT feed_name, label, imported_at FROM local_feed_entries WHERE kind = ?1 AND value = ?2 \
         ORDER BY feed_name LIMIT 50",
    )
    .bind(indicator.kind.as_str())
    .bind(&indicator.value)
    .fetch_all(pool)
    .await
    .map_err(storage("consultar listas locales"))?;
    rows.iter()
        .map(|row| {
            let imported: String = row
                .try_get("imported_at")
                .map_err(storage("consultar listas locales"))?;
            Ok(LocalHit {
                feed_name: row
                    .try_get("feed_name")
                    .map_err(storage("consultar listas locales"))?,
                label: row
                    .try_get("label")
                    .map_err(storage("consultar listas locales"))?,
                imported_at: from_db(&imported)?,
            })
        })
        .collect()
}

/// All imported feeds with their entry counts.
pub async fn feed_summaries(pool: &SqlitePool) -> KatiaResult<Vec<FeedSummary>> {
    let rows = sqlx::query(
        "SELECT feed_name, COUNT(*) AS entries, MAX(imported_at) AS imported_at \
         FROM local_feed_entries GROUP BY feed_name ORDER BY feed_name",
    )
    .fetch_all(pool)
    .await
    .map_err(storage("listar listas locales"))?;
    rows.iter()
        .map(|row| {
            let imported: String = row
                .try_get("imported_at")
                .map_err(storage("listar listas locales"))?;
            Ok(FeedSummary {
                feed_name: row
                    .try_get("feed_name")
                    .map_err(storage("listar listas locales"))?,
                entries: row
                    .try_get("entries")
                    .map_err(storage("listar listas locales"))?,
                imported_at: from_db(&imported)?,
            })
        })
        .collect()
}

/// Deletes all entries of a feed. Returns rows removed.
pub async fn delete_feed(pool: &SqlitePool, feed_name: &str) -> KatiaResult<u64> {
    let result = sqlx::query("DELETE FROM local_feed_entries WHERE feed_name = ?1")
        .bind(feed_name)
        .execute(pool)
        .await
        .map_err(storage("eliminar lista local"))?;
    Ok(result.rows_affected())
}

/// Parses a stored kind back into [`IndicatorKind`].
pub fn kind_from_text(text: &str) -> KatiaResult<IndicatorKind> {
    IndicatorKind::from_text(text)
        .ok_or_else(|| KatiaError::Storage("tipo de indicador no válido".into()))
}
