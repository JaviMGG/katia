//! Cryptographic hashes. SHA-256 is the identifier used for reputation; SHA-1 and MD5 are
//! secondary indicators (many sources still index samples by them).
//!
//! Crates: `sha2`, `sha1`, `md-5` (RustCrypto digest 0.11). These hashes identify content only;
//! they say nothing about whether the content is malicious.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use katia_core::{KatiaError, KatiaResult};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::util::to_hex;

/// Hashes of the file content, lowercase hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHashes {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    /// Number of bytes hashed.
    pub hashed_bytes: u64,
}

/// Hashes an in-memory buffer.
pub fn hash_bytes(bytes: &[u8]) -> FileHashes {
    FileHashes {
        sha256: to_hex(&Sha256::digest(bytes)),
        sha1: to_hex(&Sha1::digest(bytes)),
        md5: to_hex(&Md5::digest(bytes)),
        hashed_bytes: bytes.len() as u64,
    }
}

/// Streams the file in 64 KiB chunks. Reads at most `expected_len + 1` bytes; if the file grew
/// after validation, the call fails instead of hashing unvalidated content.
pub fn hash_file_streaming(path: &Path, expected_len: u64) -> KatiaResult<FileHashes> {
    let file = File::open(path).map_err(|_| KatiaError::InvalidPath)?;
    let mut reader = file.take(expected_len.saturating_add(1));
    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1::new();
    let mut md5 = Md5::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = buffer.get(..read).unwrap_or_default();
        sha256.update(chunk);
        sha1.update(chunk);
        md5.update(chunk);
        total += read as u64;
    }
    if total > expected_len {
        return Err(KatiaError::InvalidInput(
            "el archivo cambió durante el análisis".to_string(),
        ));
    }
    Ok(FileHashes {
        sha256: to_hex(&sha256.finalize()),
        sha1: to_hex(&sha1.finalize()),
        md5: to_hex(&md5.finalize()),
        hashed_bytes: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors_for_abc() {
        let hashes = hash_bytes(b"abc");
        assert_eq!(
            hashes.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hashes.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hashes.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hashes.hashed_bytes, 3);
    }

    #[test]
    fn streaming_matches_buffer_hash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("data.bin");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).expect("write");
        let streamed = hash_file_streaming(&path, data.len() as u64).expect("hash");
        assert_eq!(streamed, hash_bytes(&data));
    }

    #[test]
    fn streaming_fails_when_file_grew() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("grow.bin");
        std::fs::write(&path, vec![1u8; 100]).expect("write");
        assert!(hash_file_streaming(&path, 10).is_err());
    }
}
