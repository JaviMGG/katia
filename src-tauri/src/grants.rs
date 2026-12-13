//! File grants. The user picks a file in a NATIVE dialog opened by the backend; the backend
//! returns an opaque random token. Tool commands accept tokens only, never raw paths.
//!
//! - Tokens are UUID v4 (122 random bits) and expire after `GRANT_TTL`.
//! - At most `MAX_GRANTS` are kept; the oldest is evicted.
//! - Every resolve re-validates the file (it may have changed or been replaced by a symlink).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use katia_core::safe_fs::{self, ValidatedFile};
use katia_core::{KatiaError, KatiaResult};
use serde::Serialize;
use uuid::Uuid;

pub const GRANT_TTL: Duration = Duration::from_secs(30 * 60);
pub const MAX_GRANTS: usize = 32;

/// Data returned to the frontend. The canonical path is never included.
#[derive(Debug, Clone, Serialize)]
pub struct GrantedFile {
    pub token: String,
    pub file_name: String,
    pub size_bytes: u64,
}

struct Grant {
    file: ValidatedFile,
    expires_at: Instant,
}

#[derive(Default)]
pub struct FileGrants {
    inner: Mutex<HashMap<String, Grant>>,
}

impl FileGrants {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates `path` and issues a token for it.
    pub fn issue(&self, path: &Path, max_bytes: u64) -> KatiaResult<GrantedFile> {
        let file = safe_fs::validate_regular_file(path, max_bytes)?;
        let token = Uuid::new_v4().to_string();
        let granted = GrantedFile {
            token: token.clone(),
            file_name: file.display_name(),
            size_bytes: file.size_bytes,
        };
        let now = Instant::now();
        let mut grants = self.lock();
        grants.retain(|_, grant| grant.expires_at > now);
        while grants.len() >= MAX_GRANTS {
            let oldest = grants
                .iter()
                .min_by_key(|(_, grant)| grant.expires_at)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    grants.remove(&key);
                }
                None => break,
            }
        }
        grants.insert(
            token,
            Grant {
                file,
                expires_at: now + GRANT_TTL,
            },
        );
        Ok(granted)
    }

    /// Resolves a token to a freshly validated file. Unknown or expired tokens return `NotFound`.
    pub fn resolve(&self, token: &str, max_bytes: u64) -> KatiaResult<ValidatedFile> {
        let now = Instant::now();
        let mut grants = self.lock();
        let stored = match grants.get(token) {
            Some(grant) if grant.expires_at > now => grant.file.path.clone(),
            Some(_) => {
                grants.remove(token);
                return Err(KatiaError::NotFound("concesión de archivo caducada".into()));
            }
            None => return Err(KatiaError::NotFound("concesión de archivo".into())),
        };
        drop(grants);
        // Re-validate: the file may have been replaced or grown since it was granted.
        safe_fs::validate_regular_file(&stored, max_bytes)
    }

    /// Revokes a token. Returns whether it existed.
    pub fn revoke(&self, token: &str) -> bool {
        self.lock().remove(token).is_some()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Grant>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
