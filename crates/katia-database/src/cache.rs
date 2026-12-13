//! SQLite implementation of the `katia_core::cache::TtlCache` contract.

use chrono::{DateTime, Utc};
use katia_core::KatiaResult;
use katia_core::cache::{CacheEntry, TtlCache};
use sqlx::{Row, SqlitePool};

use crate::{storage_error, time_text};

#[derive(Clone, Debug)]
pub struct SqliteCache {
    pool: SqlitePool,
}

impl SqliteCache {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

impl TtlCache for SqliteCache {
    async fn get(&self, namespace: &str, key: &str) -> KatiaResult<Option<CacheEntry>> {
        let row = sqlx::query(
            "SELECT value_json, fetched_at, expires_at FROM cache_entries WHERE namespace = ?1 AND cache_key = ?2",
        )
        .bind(namespace)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_error("leer caché"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let fetched: String = row
            .try_get("fetched_at")
            .map_err(storage_error("leer caché"))?;
        let expires: String = row
            .try_get("expires_at")
            .map_err(storage_error("leer caché"))?;
        Ok(Some(CacheEntry {
            namespace: namespace.to_string(),
            key: key.to_string(),
            value_json: row
                .try_get("value_json")
                .map_err(storage_error("leer caché"))?,
            fetched_at: time_text::from_db(&fetched)?,
            expires_at: time_text::from_db(&expires)?,
        }))
    }

    async fn put(&self, entry: CacheEntry) -> KatiaResult<()> {
        sqlx::query(
            "INSERT INTO cache_entries (namespace, cache_key, value_json, fetched_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(namespace, cache_key) DO UPDATE SET value_json = excluded.value_json, \
             fetched_at = excluded.fetched_at, expires_at = excluded.expires_at",
        )
        .bind(entry.namespace)
        .bind(entry.key)
        .bind(entry.value_json)
        .bind(time_text::to_db(entry.fetched_at))
        .bind(time_text::to_db(entry.expires_at))
        .execute(&self.pool)
        .await
        .map_err(storage_error("guardar caché"))?;
        Ok(())
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> KatiaResult<u64> {
        let result = sqlx::query("DELETE FROM cache_entries WHERE expires_at <= ?1")
            .bind(time_text::to_db(now))
            .execute(&self.pool)
            .await
            .map_err(storage_error("purgar caché"))?;
        Ok(result.rows_affected())
    }
}
