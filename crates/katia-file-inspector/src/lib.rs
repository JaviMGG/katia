//! KATIA File Safety Inspector (spec section 5.3).
//!
//! Examines a user-granted file WITHOUT executing it and WITHOUT modifying or deleting it.
//! No network access is made by this crate: reputation goes through [`HashReputation`], which the
//! threat-intelligence module implements. Optional engines (ClamAV) run only when detected on `PATH`.
//!
//! # Public building blocks (reused by `katia-malware-analysis`)
//! - [`format`]: [`detect_format`] (magic bytes table), [`check_format`] (extension vs content),
//!   [`FileFormat`], [`expected_formats`].
//! - [`binary`]: [`PeInfo`], [`ElfInfo`], [`MachOInfo`], [`SectionInfo`] and the `parse_pe`,
//!   `parse_elf`, `parse_macho` functions. Read-only, never panic on malformed input.
//! - [`archive`]: [`analyze_zip`] with [`ArchiveLimits`] (no extraction).
//! - [`document`]: [`analyze_pdf`], [`analyze_ole`].
//! - `script` module: [`analyze_script`].
//! - [`hash`]: [`hash_bytes`], [`FileHashes`].
//! - `strings` module: [`extract_strings`].
//!
//! # Pipeline entry points
//! - [`inspect_local`]: synchronous, CPU-bound local analysis of a validated file.
//! - [`inspect_file`]: local analysis + reputation + engines + assembly into [`FileInspection`].
//!
//! # Verdicts
//! The shared [`katia_core::result::AnalysisResult`] is produced by [`FileInspection::assemble`].
//! Heuristic findings are always labelled `Heuristic`. Only a hash reputation hit or an engine
//! signature match produces `MaliciousConfirmed`. `NoKnownDetections` never means "safe".

pub mod archive;
pub mod binary;
pub mod document;
pub mod engines;
pub mod format;
pub mod hash;
pub mod inspect;
pub mod metadata;
pub mod report;
pub mod reputation;
pub mod script;
pub mod store;
pub mod strings;

mod elf;
mod macho;
mod pe;
mod util;

use katia_core::permissions::Permission;
use katia_core::tools::{ToolCategory, ToolDescriptor};

pub use archive::{ArchiveFlavor, ArchiveLimits, ArchiveReport, analyze_zip};
pub use binary::{ElfInfo, MachOInfo, PeInfo, SectionInfo, parse_elf, parse_macho, parse_pe};
pub use document::{OleReport, PdfReport, analyze_ole, analyze_pdf};
pub use engines::{EngineResult, EngineState};
pub use format::{FileFormat, FormatCheck, check_format, detect_format, expected_formats};
pub use hash::{FileHashes, hash_bytes};
pub use inspect::{InspectOptions, inspect_file, inspect_local};
pub use report::{FileInspection, FileReport, StructureInfo, TOOL_NAME};
pub use reputation::{
    HashReputation, NoReputationSource, ReputationCheck, ReputationOutcome, check_reputation,
};
pub use script::{ScriptKind, ScriptReport, analyze_script};
pub use strings::{StringsReport, extract_strings};

/// Descriptor of the `file_inspect` tool. The app registers it in `build_registry()`.
///
/// Permissions: reads a granted file, may run an installed external engine, and writes history
/// (`ModifyData`). It does not need the network in its current form.
pub fn tool_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: TOOL_NAME.to_string(),
        description: "Inspecciona un archivo concedido sin ejecutarlo: formato real frente a extensión, hashes, metadatos, cadenas, cabeceras PE/ELF/Mach-O, contenedores ZIP, PDF y macros, y heurísticas de script.".to_string(),
        category: ToolCategory::PersonalSecurity,
        parameters: serde_json::json!({
            "type": "object",
            "properties": {
                "token": {
                    "type": "string",
                    "description": "Token de concesión devuelto por pick_file."
                }
            },
            "required": ["token"],
            "additionalProperties": false
        }),
        permissions: vec![Permission::ReadGrantedFile, Permission::RunExternalEngine],
        needs_internet: false,
        modifies_data: true,
        requires_confirmation: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_name_is_valid_tool_name() {
        let descriptor = tool_descriptor();
        assert_eq!(descriptor.name, "file_inspect");
        assert!(!descriptor.needs_internet);
        assert!(
            descriptor
                .permissions
                .contains(&Permission::ReadGrantedFile)
        );
    }
}
