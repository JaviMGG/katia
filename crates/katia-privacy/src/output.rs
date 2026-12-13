//! Writing the clean copy to a NEW file. The original is never a valid target.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use katia_core::safe_fs::ValidatedFile;
use katia_core::{KatiaError, KatiaResult};

/// Writes `bytes` to `target`, refusing the original file (by path or by hard link), symlinks
/// and directories. Existing non-original targets are replaced, as the user confirmed in the
/// save dialog. Errors never contain full paths.
pub fn write_new_copy(source: &ValidatedFile, target: &Path, bytes: &[u8]) -> KatiaResult<()> {
    let parent = target.parent().ok_or(KatiaError::InvalidPath)?;
    if !fs::metadata(parent).map(|m| m.is_dir()).unwrap_or(false) {
        return Err(KatiaError::InvalidPath);
    }
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(KatiaError::InvalidPath);
        }
        let same_path = fs::canonicalize(target)
            .map(|c| c == source.path)
            .unwrap_or(false);
        if same_path || is_same_file(&source.path, target) {
            return Err(KatiaError::PermissionDenied(
                "el destino es el archivo original; elige otra ubicación".to_string(),
            ));
        }
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(target)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn is_same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn is_same_file(_a: &Path, _b: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use katia_core::safe_fs::validate_regular_file;

    #[test]
    fn writes_new_copy_and_refuses_original() {
        let dir = tempfile::tempdir().expect("tempdir");
        let original = dir.path().join("foto.jpg");
        fs::write(&original, b"original").expect("write original");
        let source = validate_regular_file(&original, 1024).expect("valid source");

        let copy_path = dir.path().join("foto_limpia.jpg");
        write_new_copy(&source, &copy_path, b"limpio").expect("writes copy");
        assert_eq!(fs::read(&copy_path).expect("read copy"), b"limpio");
        assert_eq!(fs::read(&original).expect("read original"), b"original");

        assert!(write_new_copy(&source, &original, b"x").is_err());
        assert_eq!(fs::read(&original).expect("read original"), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_hard_link_to_original() {
        let dir = tempfile::tempdir().expect("tempdir");
        let original = dir.path().join("foto.png");
        fs::write(&original, b"original").expect("write original");
        let source = validate_regular_file(&original, 1024).expect("valid source");
        let link = dir.path().join("enlace.png");
        fs::hard_link(&original, &link).expect("hard link");
        assert!(write_new_copy(&source, &link, b"x").is_err());
        assert_eq!(fs::read(&original).expect("read original"), b"original");
    }
}
