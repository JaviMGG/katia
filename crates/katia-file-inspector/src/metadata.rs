//! Basic filesystem metadata. Read-only: `stat` only, the file is never opened for writing.

use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use katia_core::{KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};

/// Filesystem metadata. Timestamps and permissions are not always available on every platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadata {
    pub modified_at: Option<DateTime<Utc>>,
    pub created_at: Option<DateTime<Utc>>,
    pub accessed_at: Option<DateTime<Utc>>,
    pub readonly: bool,
    /// Unix permission bits as octal text (e.g. `0644`). `None` on platforms without Unix modes.
    pub unix_mode: Option<String>,
}

/// Reads metadata for an already validated regular file.
pub fn read_metadata(path: &Path) -> KatiaResult<FileMetadata> {
    let meta = fs::metadata(path).map_err(|_| KatiaError::InvalidPath)?;
    Ok(FileMetadata {
        modified_at: meta.modified().ok().map(DateTime::<Utc>::from),
        created_at: meta.created().ok().map(DateTime::<Utc>::from),
        accessed_at: meta.accessed().ok().map(DateTime::<Utc>::from),
        readonly: meta.permissions().readonly(),
        unix_mode: unix_mode_text(&meta),
    })
}

#[cfg(unix)]
fn unix_mode_text(meta: &fs::Metadata) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    Some(format!("{:04o}", meta.permissions().mode() & 0o7777))
}

#[cfg(not(unix))]
fn unix_mode_text(_meta: &fs::Metadata) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_size_independent_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("m.txt");
        fs::write(&path, b"x").expect("write");
        let meta = read_metadata(&path).expect("metadata");
        assert!(meta.modified_at.is_some());
        assert!(!meta.readonly);
    }
}
