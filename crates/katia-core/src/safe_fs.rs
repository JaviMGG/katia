//! Filesystem helpers for files the user explicitly granted.
//!
//! Rules:
//! - Symlinks are rejected (checked on the path as given, before resolution).
//! - Only regular files are accepted.
//! - Size is checked before reading, and reads are bounded.
//! - Errors never expose full paths.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::{KatiaError, KatiaResult};

/// A regular file that passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedFile {
    /// Canonical location. Internal use only; do not send to the frontend.
    pub path: PathBuf,
    pub size_bytes: u64,
}

impl ValidatedFile {
    /// File name only, safe to show in the UI.
    pub fn display_name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// Validates that `path` is an accessible regular file no larger than `max_bytes`.
pub fn validate_regular_file(path: &Path, max_bytes: u64) -> KatiaResult<ValidatedFile> {
    let link_meta = fs::symlink_metadata(path).map_err(|_| KatiaError::InvalidPath)?;
    if link_meta.file_type().is_symlink() {
        return Err(KatiaError::InvalidPath);
    }
    let canonical = fs::canonicalize(path).map_err(|_| KatiaError::InvalidPath)?;
    let meta = fs::metadata(&canonical).map_err(|_| KatiaError::InvalidPath)?;
    if !meta.is_file() {
        return Err(KatiaError::InvalidPath);
    }
    if meta.len() > max_bytes {
        return Err(KatiaError::FileTooLarge { max_bytes });
    }
    Ok(ValidatedFile {
        path: canonical,
        size_bytes: meta.len(),
    })
}

/// Reads at most `max_bytes` from an already validated file.
/// Returns `FileTooLarge` if the file grew beyond the limit since validation.
pub fn read_bounded(file: &ValidatedFile, max_bytes: u64) -> KatiaResult<Vec<u8>> {
    let handle = File::open(&file.path)?;
    let mut buffer = Vec::new();
    handle
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buffer)?;
    if u64::try_from(buffer.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(KatiaError::FileTooLarge { max_bytes });
    }
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_regular_file_and_rejects_directory_and_oversize() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("sample.bin");
        fs::write(&file, vec![1u8; 10]).expect("write");

        let validated = validate_regular_file(&file, 100).expect("regular file");
        assert_eq!(validated.size_bytes, 10);
        assert_eq!(validated.display_name(), "sample.bin");
        assert_eq!(read_bounded(&validated, 100).expect("read").len(), 10);

        assert!(matches!(
            validate_regular_file(&file, 5),
            Err(KatiaError::FileTooLarge { .. })
        ));
        assert!(matches!(
            validate_regular_file(dir.path(), 100),
            Err(KatiaError::InvalidPath)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target.txt");
        fs::write(&target, b"x").expect("write");
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(matches!(
            validate_regular_file(&link, 100),
            Err(KatiaError::InvalidPath)
        ));
    }
}
