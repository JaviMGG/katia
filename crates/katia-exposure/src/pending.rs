//! In-memory store of previews waiting for the user's decision. The raw (normalized) target lives
//! only here, never in the database, and is dropped on confirmation, cancellation or expiry.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use katia_core::{KatiaError, KatiaResult};

use crate::model::CheckKind;

pub const PREVIEW_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_PENDING: usize = 32;

#[derive(Debug)]
pub struct PendingPreview {
    pub kind: CheckKind,
    /// Normalized email or domain. Sent to the provider or resolver only after confirmation.
    pub value: String,
    pub provider_id: Option<String>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
pub struct PendingStore {
    inner: Mutex<HashMap<String, PendingPreview>>,
}

impl PendingStore {
    pub fn insert(&self, id: String, kind: CheckKind, value: String, provider_id: Option<String>) {
        let now = Instant::now();
        let mut map = self.lock();
        map.retain(|_, preview| preview.expires_at > now);
        while map.len() >= MAX_PENDING {
            let oldest = map
                .iter()
                .min_by_key(|(_, preview)| preview.expires_at)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    map.remove(&key);
                }
                None => break,
            }
        }
        map.insert(
            id,
            PendingPreview {
                kind,
                value,
                provider_id,
                expires_at: now + PREVIEW_TTL,
            },
        );
    }

    /// Removes and returns a preview. Expired or unknown ids return `NotFound`.
    pub fn take(&self, id: &str) -> KatiaResult<PendingPreview> {
        let preview = self
            .lock()
            .remove(id)
            .ok_or_else(|| KatiaError::NotFound("vista previa de comprobación".into()))?;
        if preview.expires_at <= Instant::now() {
            return Err(KatiaError::NotFound(
                "vista previa caducada; vuelve a prepararla".into(),
            ));
        }
        Ok(preview)
    }

    /// Discards a preview. Returns whether it existed.
    pub fn discard(&self, id: &str) -> bool {
        self.lock().remove(id).is_some()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, PendingPreview>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Process-wide store used by the command layer.
pub fn store() -> &'static PendingStore {
    static STORE: OnceLock<PendingStore> = OnceLock::new();
    STORE.get_or_init(PendingStore::default)
}
