//! TTL cache contract. The SQLite implementation lives in `katia-database`.
//!
//! Cached values are JSON text. Callers MUST check `expires_at` and show the age of data
//! to the user when it is served offline (spec §13: never present stale data as current).

use std::future::Future;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::error::KatiaResult;

/// One cached entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheEntry {
    /// Logical group, usually the tool or source name (e.g. `osv`).
    pub namespace: String,
    pub key: String,
    /// JSON payload.
    pub value_json: String,
    pub fetched_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl CacheEntry {
    /// Builds an entry that expires `ttl` after `fetched_at`.
    pub fn new(
        namespace: impl Into<String>,
        key: impl Into<String>,
        value_json: impl Into<String>,
        fetched_at: DateTime<Utc>,
        ttl: Duration,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            key: key.into(),
            value_json: value_json.into(),
            fetched_at,
            expires_at: fetched_at + ttl,
        }
    }

    /// Whether the entry is still valid at `now`.
    pub fn is_fresh(&self, now: DateTime<Utc>) -> bool {
        now < self.expires_at
    }
}

/// Storage-agnostic TTL cache.
pub trait TtlCache: Send + Sync {
    /// Returns the entry if present (expired or not). Callers check freshness.
    fn get(
        &self,
        namespace: &str,
        key: &str,
    ) -> impl Future<Output = KatiaResult<Option<CacheEntry>>> + Send;

    /// Inserts or replaces an entry.
    fn put(&self, entry: CacheEntry) -> impl Future<Output = KatiaResult<()>> + Send;

    /// Deletes all entries that expired before `now`. Returns the number removed.
    fn purge_expired(&self, now: DateTime<Utc>) -> impl Future<Output = KatiaResult<u64>> + Send;
}
