//! Source manager: owns the adapters, their persisted configuration and their API keys.
//!
//! - Keys go to the OS keyring under `integration/<source id>`; only the entry NAME is stored.
//! - [`SourceInfo`] never contains a key, only whether one is configured.
//! - Remote sources are refused in offline mode. Local sources always work.
//! - A failing source records its error code and nothing else; other sources are unaffected.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use katia_core::result::SourceState;
use katia_core::secrets::{Secret, SecretKey, SecretStore};
use katia_core::{KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::adapter::{Lookup, LookupCtx, SourceAdapter, SourceKind};
use crate::config::{SourceRow, SourceSettings};
use crate::generic_http::{self, GenericHttpAdapter};
use crate::ioc::{Indicator, IndicatorKind};
use crate::local_feed::{self, FeedFormat, LocalFeedAdapter};
use crate::store::{self, FeedSummary};
use crate::urlhaus::UrlhausAdapter;

/// Keyring service name shared by the desktop app.
pub const KEYRING_SERVICE: &str = "dev.katia.desktop";

/// Maximum size accepted for a local feed import (10 MiB).
pub const MAX_FEED_BYTES: usize = 10 * 1024 * 1024;

/// Public view of one source for the UI and the agents.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SourceInfo {
    pub id: String,
    pub label: String,
    pub kind: SourceKind,
    pub enabled: bool,
    pub state: SourceState,
    pub last_sync: Option<DateTime<Utc>>,
    pub limits: String,
    pub terms: String,
    pub auth: String,
    pub availability: String,
    pub requires_key: bool,
    /// Whether a key is stored. The key itself is never returned.
    pub has_api_key: bool,
    pub base_url: Option<String>,
    pub auth_header: Option<String>,
    pub listed_pointer: Option<String>,
    pub last_error_code: Option<String>,
    /// Local sources: number of imported entries.
    pub local_entries: Option<i64>,
}

/// User input for a source configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct SourceConfigInput {
    pub enabled: bool,
    pub base_url: Option<String>,
    pub auth_header: Option<String>,
    pub listed_pointer: Option<String>,
}

/// Outcome of a local feed import.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ImportReport {
    pub feed_name: String,
    pub stored: u64,
    pub rejected: usize,
    pub errors: Vec<String>,
}

/// Owns adapters, configuration rows and keys.
pub struct SourceManager {
    pool: SqlitePool,
    secrets: Arc<dyn SecretStore>,
    adapters: Vec<Box<dyn SourceAdapter>>,
}

impl SourceManager {
    /// Builds the manager with every built-in adapter.
    pub fn new(pool: SqlitePool, secrets: Arc<dyn SecretStore>) -> Self {
        let adapters: Vec<Box<dyn SourceAdapter>> = vec![
            Box::new(UrlhausAdapter::new()),
            Box::new(LocalFeedAdapter::new(pool.clone())),
            Box::new(GenericHttpAdapter::new()),
        ];
        Self {
            pool,
            secrets,
            adapters,
        }
    }

    fn adapter(&self, id: &str) -> KatiaResult<&dyn SourceAdapter> {
        self.adapters
            .iter()
            .find(|adapter| adapter.meta().id == id)
            .map(AsRef::as_ref)
            .ok_or_else(|| KatiaError::NotFound(format!("fuente `{id}`")))
    }

    /// Whether the source can answer for this indicator kind.
    pub fn supports(&self, id: &str, kind: IndicatorKind) -> bool {
        self.adapter(id).is_ok_and(|adapter| adapter.supports(kind))
    }

    /// Lists every source with its current state.
    pub async fn list(&self, offline: bool) -> KatiaResult<Vec<SourceInfo>> {
        let mut infos = Vec::with_capacity(self.adapters.len());
        for adapter in &self.adapters {
            infos.push(self.info_for_adapter(adapter.as_ref(), offline).await?);
        }
        Ok(infos)
    }

    /// Current view of one source.
    pub async fn info(&self, id: &str, offline: bool) -> KatiaResult<SourceInfo> {
        let adapter = self.adapter(id)?;
        self.info_for_adapter(adapter, offline).await
    }

    async fn info_for_adapter(
        &self,
        adapter: &dyn SourceAdapter,
        offline: bool,
    ) -> KatiaResult<SourceInfo> {
        let meta = adapter.meta();
        let row = store::load_row(&self.pool, meta.id)
            .await?
            .unwrap_or_else(|| default_row(meta.id, meta.kind));
        // Listing sources must not fail because the secret store is temporarily unreachable:
        // treat a keyring error as "no key configured" so the rest of the panel still loads.
        let has_key = match self.key_present(meta.id).await {
            Ok(present) => present,
            Err(error) => {
                tracing::warn!(
                    source = meta.id,
                    ?error,
                    "no se pudo consultar el almacén de secretos; se asume que no hay clave"
                );
                false
            }
        };
        let (configured, local_entries) = match meta.kind {
            SourceKind::Local => {
                let count = store::local_entry_count(&self.pool).await?;
                (count > 0, Some(count))
            }
            SourceKind::Remote => {
                let key_ok = !meta.requires_key || has_key;
                let url_ok = meta.id != "generic_http" || row.base_url.is_some();
                (row.enabled && key_ok && url_ok, None)
            }
        };
        let state = if !configured {
            SourceState::NotConfigured
        } else if meta.kind == SourceKind::Remote && offline {
            SourceState::Offline
        } else if row.last_error_code.is_some() {
            SourceState::Error
        } else if row.last_sync_at.is_some() {
            SourceState::Connected
        } else {
            SourceState::Disconnected
        };
        Ok(SourceInfo {
            id: meta.id.to_string(),
            label: meta.label.to_string(),
            kind: meta.kind,
            enabled: row.enabled,
            state,
            last_sync: row.last_sync_at,
            limits: meta.limits.to_string(),
            terms: meta.terms.to_string(),
            auth: meta.auth.to_string(),
            availability: meta.availability.to_string(),
            requires_key: meta.requires_key,
            has_api_key: has_key,
            base_url: row.base_url.clone(),
            auth_header: row.settings.auth_header.clone(),
            listed_pointer: row.settings.listed_pointer.clone(),
            last_error_code: row.last_error_code.clone(),
            local_entries,
        })
    }

    /// Saves the configuration of a remote source. Keys are managed separately.
    pub async fn configure(&self, id: &str, input: SourceConfigInput) -> KatiaResult<SourceInfo> {
        let adapter = self.adapter(id)?;
        if adapter.meta().kind == SourceKind::Local {
            return Err(KatiaError::InvalidInput(
                "las listas locales se gestionan importando archivos".into(),
            ));
        }
        let base_url = normalize(input.base_url);
        let auth_header = normalize(input.auth_header);
        let listed_pointer = normalize(input.listed_pointer);
        if id == "generic_http" {
            generic_http::validate_config(
                base_url.as_deref(),
                auth_header.as_deref(),
                listed_pointer.as_deref(),
            )?;
        }
        if input.enabled && id == "generic_http" && (base_url.is_none() || listed_pointer.is_none())
        {
            return Err(KatiaError::InvalidInput(
                "la fuente HTTP necesita URL y campo de resultado para activarse".into(),
            ));
        }
        let mut row = self.ensure_row(id).await?;
        row.enabled = input.enabled;
        // URLhaus has a fixed endpoint: user-supplied URLs are ignored for it.
        if id == "generic_http" {
            row.base_url = base_url;
        }
        row.settings = SourceSettings {
            auth_header: if id == "generic_http" {
                auth_header
            } else {
                None
            },
            listed_pointer: if id == "generic_http" {
                listed_pointer
            } else {
                None
            },
        };
        row.updated_at = Utc::now();
        store::save_row(&self.pool, &row).await?;
        self.info(id, false).await
    }

    /// Stores an API key in the keyring. The key is never written to the database or logs.
    pub async fn set_api_key(&self, id: &str, api_key: String) -> KatiaResult<SourceInfo> {
        let adapter = self.adapter(id)?;
        if adapter.meta().kind == SourceKind::Local {
            return Err(KatiaError::InvalidInput(
                "esta fuente no usa claves de API".into(),
            ));
        }
        let secret = Secret::new(api_key.trim().to_string())?;
        let key = key_name(id)?;
        let store = Arc::clone(&self.secrets);
        let key_for_store = key.clone();
        tokio::task::spawn_blocking(move || store.store(&key_for_store, &secret))
            .await
            .map_err(|_| KatiaError::Internal("tarea de secretos interrumpida".into()))??;
        let mut row = self.ensure_row(id).await?;
        row.secret_ref = Some(key.as_str().to_string());
        row.last_error_code = None;
        row.updated_at = Utc::now();
        store::save_row(&self.pool, &row).await?;
        self.info(id, false).await
    }

    /// Removes the stored API key.
    pub async fn delete_api_key(&self, id: &str) -> KatiaResult<SourceInfo> {
        self.adapter(id)?;
        let key = key_name(id)?;
        let store = Arc::clone(&self.secrets);
        let key_for_store = key.clone();
        tokio::task::spawn_blocking(move || store.delete(&key_for_store))
            .await
            .map_err(|_| KatiaError::Internal("tarea de secretos interrumpida".into()))??;
        let mut row = self.ensure_row(id).await?;
        row.secret_ref = None;
        row.updated_at = Utc::now();
        store::save_row(&self.pool, &row).await?;
        self.info(id, false).await
    }

    /// Tests the connection of a remote source. Refused offline. Local sources are always testable.
    pub async fn test(&self, id: &str, offline: bool) -> KatiaResult<SourceInfo> {
        let adapter = self.adapter(id)?;
        let meta = adapter.meta();
        if meta.kind == SourceKind::Remote && offline {
            return Err(KatiaError::Unavailable(
                "modo sin conexión: no se puede probar una fuente remota".into(),
            ));
        }
        let info = self.info(id, offline).await?;
        if info.state == SourceState::NotConfigured {
            return Ok(info);
        }
        let row = self.ensure_row(id).await?;
        let key = self.load_key(id).await?;
        let now = Utc::now();
        match adapter
            .test(LookupCtx {
                api_key: key.as_ref(),
                row: &row,
            })
            .await
        {
            Ok(()) => store::record_success(&self.pool, id, now).await?,
            Err(error) => store::record_error(&self.pool, id, error.code(), now).await?,
        }
        self.info(id, offline).await
    }

    /// Queries one source for one indicator. The caller decides caching and aggregation.
    pub async fn lookup_one(
        &self,
        id: &str,
        indicator: &Indicator,
        offline: bool,
    ) -> KatiaResult<Lookup> {
        let adapter = self.adapter(id)?;
        if !adapter.supports(indicator.kind) {
            return Err(KatiaError::InvalidInput(
                "tipo de indicador no soportado por la fuente".into(),
            ));
        }
        let meta = adapter.meta();
        let row = self.ensure_row(id).await?;
        if meta.kind == SourceKind::Remote {
            if offline {
                return Err(KatiaError::Unavailable("modo sin conexión".into()));
            }
            if !row.enabled {
                return Err(KatiaError::Unavailable("fuente desactivada".into()));
            }
        }
        let key = self.load_key(id).await?;
        if meta.requires_key && key.is_none() {
            return Err(KatiaError::Unavailable("falta la clave de API".into()));
        }
        let now = Utc::now();
        let outcome = adapter
            .lookup(
                indicator,
                LookupCtx {
                    api_key: key.as_ref(),
                    row: &row,
                },
            )
            .await;
        if meta.kind == SourceKind::Remote {
            match &outcome {
                Ok(_) => store::record_success(&self.pool, id, now).await?,
                Err(error) => store::record_error(&self.pool, id, error.code(), now).await?,
            }
        }
        outcome
    }

    /// Imports a local CSV or JSON feed, replacing any earlier import with the same name.
    pub async fn import_local_feed(
        &self,
        feed_name: &str,
        bytes: &[u8],
        format: FeedFormat,
    ) -> KatiaResult<ImportReport> {
        let name = feed_name.trim();
        if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
            return Err(KatiaError::InvalidInput("nombre de lista no válido".into()));
        }
        if bytes.len() > MAX_FEED_BYTES {
            return Err(KatiaError::FileTooLarge {
                max_bytes: u64::try_from(MAX_FEED_BYTES).unwrap_or(u64::MAX),
            });
        }
        let parsed = local_feed::parse_feed(bytes, format)?;
        if parsed.rows.is_empty() {
            return Err(KatiaError::InvalidInput(
                "la lista no contiene indicadores válidos".into(),
            ));
        }
        let now = Utc::now();
        let stored = store::replace_feed(&self.pool, name, &parsed.rows, now).await?;
        self.ensure_row("local_feed").await?;
        store::record_success(&self.pool, "local_feed", now).await?;
        Ok(ImportReport {
            feed_name: name.to_string(),
            stored,
            rejected: parsed.rejected,
            errors: parsed.errors,
        })
    }

    /// Imported feeds with entry counts.
    pub async fn local_feeds(&self) -> KatiaResult<Vec<FeedSummary>> {
        store::feed_summaries(&self.pool).await
    }

    /// Removes an imported feed. Returns the number of entries removed.
    pub async fn delete_local_feed(&self, feed_name: &str) -> KatiaResult<u64> {
        store::delete_feed(&self.pool, feed_name.trim()).await
    }

    async fn ensure_row(&self, id: &str) -> KatiaResult<SourceRow> {
        if let Some(row) = store::load_row(&self.pool, id).await? {
            return Ok(row);
        }
        let kind = self.adapter(id)?.meta().kind;
        let row = default_row(id, kind);
        store::save_row(&self.pool, &row).await?;
        Ok(row)
    }

    async fn key_present(&self, id: &str) -> KatiaResult<bool> {
        Ok(self.load_key(id).await?.is_some())
    }

    async fn load_key(&self, id: &str) -> KatiaResult<Option<Secret>> {
        let key = key_name(id)?;
        let store = Arc::clone(&self.secrets);
        tokio::task::spawn_blocking(move || store.load(&key))
            .await
            .map_err(|_| KatiaError::Internal("tarea de secretos interrumpida".into()))?
    }
}

fn key_name(id: &str) -> KatiaResult<SecretKey> {
    SecretKey::new(&format!("integration/{id}"))
}

fn default_row(id: &str, kind: SourceKind) -> SourceRow {
    let mut row = SourceRow::default_for(id);
    row.enabled = kind == SourceKind::Local;
    row
}

fn normalize(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}
