//! SHA-256, image signature detection, and verified copies into the case vault.
//!
//! The vault only ever receives NEW files (`create_new`), never overwrites, and each copy is
//! read back and compared with the hash computed at import before it is accepted.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use katia_core::{KatiaError, KatiaResult};
use sha2::{Digest, Sha256};

/// Lowercase hexadecimal SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            // Writing to a String cannot fail.
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Recognizes the image formats accepted as screenshots by their signature, not their name.
pub fn detect_image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Writes `bytes` to `dir/file_name` as a new read-only file, then verifies the copy.
///
/// On any mismatch the copy is removed and an error is returned. The original is never touched.
pub fn store_verified_copy(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
    expected_sha256: &str,
) -> KatiaResult<()> {
    if !is_plain_file_name(file_name) {
        return Err(KatiaError::Internal("nombre de copia no válido".into()));
    }
    fs::create_dir_all(dir)?;
    let target = dir.join(file_name);
    {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)?;
        if let Err(error) = out.write_all(bytes).and_then(|()| out.sync_all()) {
            drop(out);
            let _ = fs::remove_file(&target);
            return Err(KatiaError::Io(error));
        }
    }
    let copied = fs::read(&target)?;
    if copied.len() != bytes.len() || sha256_hex(&copied) != expected_sha256 {
        let _ = fs::remove_file(&target);
        return Err(KatiaError::Internal(
            "la copia en la bóveda no coincide con el hash del original".into(),
        ));
    }
    let mut permissions = fs::metadata(&target)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&target, permissions)?;
    Ok(())
}

/// Reads back a vault copy and checks it still matches `expected_sha256`.
pub fn verify_copy(dir: &Path, file_name: &str, expected_sha256: &str) -> KatiaResult<bool> {
    if !is_plain_file_name(file_name) {
        return Ok(false);
    }
    let bytes = fs::read(dir.join(file_name))?;
    Ok(sha256_hex(&bytes) == expected_sha256)
}

fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn image_signatures_are_detected_by_content() {
        assert_eq!(
            detect_image_type(b"\x89PNG\r\n\x1a\nrest"),
            Some("image/png")
        );
        assert_eq!(
            detect_image_type(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some("image/jpeg")
        );
        assert_eq!(detect_image_type(b"GIF89a...."), Some("image/gif"));
        assert_eq!(
            detect_image_type(b"RIFF\0\0\0\0WEBPVP8 "),
            Some("image/webp")
        );
        assert_eq!(detect_image_type(b"MZ\x90\0 not an image"), None);
    }

    #[test]
    fn copy_is_written_verified_and_never_overwritten() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bytes = b"evidence content".to_vec();
        let digest = sha256_hex(&bytes);
        store_verified_copy(dir.path(), "EV-0000000000AA.bin", &bytes, &digest).expect("copy");
        assert!(verify_copy(dir.path(), "EV-0000000000AA.bin", &digest).expect("verify"));
        assert!(store_verified_copy(dir.path(), "EV-0000000000AA.bin", &bytes, &digest).is_err());
    }

    #[test]
    fn copy_with_wrong_expected_hash_is_removed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let result = store_verified_copy(dir.path(), "x.bin", b"data", &"0".repeat(64));
        assert!(result.is_err());
        assert!(!dir.path().join("x.bin").exists());
    }

    #[test]
    fn unsafe_file_names_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(store_verified_copy(dir.path(), "../escape.bin", b"x", "h").is_err());
        assert!(store_verified_copy(dir.path(), "a/b.bin", b"x", "h").is_err());
    }
}
