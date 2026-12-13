//! Static header structures for PE, ELF and Mach-O binaries.
//!
//! PUBLIC: the malware-analysis module reuses [`PeInfo`], [`ElfInfo`], [`MachOInfo`] and the
//! `parse_*` functions. Parsing is read-only: nothing is loaded, relocated or executed.
//! Parsers never panic on malformed input; they return [`ParseError`].
//!
//! Crate: `goblin` 0.10 (`goblin::pe`, `goblin::elf`, `goblin::mach`).

use std::fmt;

use serde::{Deserialize, Serialize};

pub use crate::elf::parse_elf;
pub use crate::macho::parse_macho;
pub use crate::pe::parse_pe;

/// Upper bound for the number of sections kept in a parsed structure.
pub const MAX_SECTIONS: usize = 256;
/// Upper bound for the number of imported function names kept in a parsed structure.
pub const MAX_IMPORTED_SYMBOLS: usize = 2000;

/// Failure to parse a structure. The message is generic and never contains file content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// Section (PE), section header (ELF) or section of a segment (Mach-O).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub virtual_size: u64,
    /// Shannon entropy of the raw bytes, bits per byte. `0.0` when there is no raw data.
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

/// Imported functions grouped by library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedLibrary {
    pub library: String,
    pub functions: Vec<String>,
}

/// Presence of the Authenticode certificate table in a PE file.
///
/// `verified` is always `false`: KATIA does NOT validate signatures (no chain, hash or timestamp
/// verification). Presence alone is not evidence of a valid or trusted signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub present: bool,
    pub size_bytes: Option<u64>,
    pub verified: bool,
    pub note: String,
}

/// Parsed PE (Windows) header information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeInfo {
    pub machine: String,
    pub is_64bit: bool,
    pub is_dll: bool,
    /// Raw `TimeDateStamp` converted to UTC. The value is written by the build and can be forged.
    pub compile_time: Option<chrono::DateTime<chrono::Utc>>,
    pub entry_point_rva: u64,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportedLibrary>,
    pub imports_truncated: bool,
    pub signature: SignatureInfo,
}

/// Parsed ELF (Linux and other Unix) header information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElfInfo {
    pub class: String,
    pub little_endian: bool,
    pub object_type: String,
    pub machine: String,
    pub entry_point: u64,
    pub interpreter: Option<String>,
    pub sections: Vec<SectionInfo>,
    pub needed_libraries: Vec<String>,
    /// Undefined dynamic symbols (imports).
    pub imported_symbols: Vec<String>,
    pub imports_truncated: bool,
}

/// One architecture slice of a Mach-O file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachOArch {
    pub cpu: String,
    pub offset: u64,
    pub size: u64,
}

/// Parsed Mach-O (macOS) header information. For universal files, the first Mach-O slice is parsed
/// in detail and every slice is listed in `architectures`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MachOInfo {
    pub is_fat: bool,
    pub architectures: Vec<MachOArch>,
    pub cpu: String,
    pub is_64bit: bool,
    pub file_type: String,
    pub sections: Vec<SectionInfo>,
    pub linked_libraries: Vec<String>,
    pub imported_symbols: Vec<String>,
    pub imports_truncated: bool,
    /// Presence of an `LC_CODE_SIGNATURE` load command. Validity is NOT verified.
    pub code_signature_present: bool,
}

/// Shannon entropy of `data` if the byte range is valid, otherwise `None`.
pub(crate) fn section_entropy(data: &[u8], offset: u64, size: u64) -> Option<(u64, f64)> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    let slice = data.get(start..end)?;
    Some((offset, crate::util::shannon_entropy(slice)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_is_rejected_without_panic() {
        let junk = [0x13u8; 64];
        assert!(parse_pe(&junk).is_err());
        assert!(parse_elf(&junk).is_err());
        assert!(parse_macho(&junk).is_err());
        assert!(parse_pe(&[]).is_err());
        assert!(parse_elf(b"\x7FELF").is_err());
        assert!(parse_macho(b"\xCF\xFA\xED\xFE").is_err());
    }
}
