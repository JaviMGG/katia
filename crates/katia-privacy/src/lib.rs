//! KATIA privacy inspector (spec 5.4).
//!
//! Inspects metadata of user-granted files and produces clean copies:
//! - JPEG: EXIF (APP1), XMP (APP1), IPTC/Photoshop (APP13), COM comments. Read and clean.
//! - PNG: tEXt, zTXt, iTXt (including XMP) and eXIf. Read and clean.
//! - TIFF, HEIF/HEIC/AVIF: EXIF read only (cleaning not offered).
//! - PDF: Info dictionary and catalog XMP. Read only.
//! - OOXML (docx, xlsx, pptx): docProps core and app. Read only.
//!
//! Rules:
//! - Inputs are byte slices read by the caller (the backend resolves grant tokens).
//! - Nothing here writes to disk except [`output::write_new_copy`], which never targets the original.
//! - Nothing is sent outside the process. There is no network code in this crate.
//! - Standard tags give CONFIRMED presence. Pattern matches are HEURISTIC.
//!
//! See `docs/modules/privacy.md` for the list of patterns and limitations.

pub mod analysis;
pub mod clean;
mod exif;
mod extract;
mod format;
mod inspector;
mod jpeg;
mod mask;
pub mod model;
mod ooxml;
mod output;
mod patterns;
mod pdf;
mod png;
pub mod store;
mod util;
mod xml;

#[cfg(test)]
mod fixtures;

use katia_core::permissions::Permission;
use katia_core::tools::{ToolCategory, ToolDescriptor};

pub use analysis::{PrivacyAnalysis, analyze, build_result, group_title};
pub use clean::{CleanCopy, CleanExportReport, build_clean_copy, compare};
pub use inspector::{general_limitations, inspect};
pub use model::{CleanPlan, FileFormat, FindingGroup, PrivacyFinding, PrivacyReport, RemovalItem};
pub use output::write_new_copy;
pub use store::{PrivacyAnalysisSummary, PrivacyStoredAnalysis};
pub use util::sha256_hex;

/// Tool name of the inspection (also the `tool` field of its result).
pub const INSPECT_TOOL: &str = "privacy_inspect";
/// Tool name of the clean copy operation.
pub const CLEAN_TOOL: &str = "privacy_clean_copy";

/// Descriptors to register in `build_registry()`. The owning command layer authorizes calls
/// against these before running them.
pub fn tool_descriptors() -> Vec<ToolDescriptor> {
    vec![
        ToolDescriptor {
            name: INSPECT_TOOL.to_string(),
            description: "Inspecciona metadatos (EXIF, XMP, PNG, PDF, OOXML) de un archivo concedido y busca patrones personales heurísticos. No modifica el archivo.".to_string(),
            category: ToolCategory::PersonalSecurity,
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "token": { "type": "string", "description": "Token de concesión de archivo" }
                },
                "required": ["token"]
            }),
            permissions: vec![Permission::ReadGrantedFile],
            needs_internet: false,
            modifies_data: false,
            requires_confirmation: false,
        },
        ToolDescriptor {
            name: CLEAN_TOOL.to_string(),
            description: "Crea una copia limpia (JPEG y PNG) en una ubicación elegida por el usuario. El original no se modifica.".to_string(),
            category: ToolCategory::PersonalSecurity,
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "token": { "type": "string", "description": "Token de concesión de archivo" },
                    "expected_sha256": { "type": "string", "description": "SHA-256 del original mostrado en la previsualización" }
                },
                "required": ["token", "expected_sha256"]
            }),
            permissions: vec![Permission::ReadGrantedFile, Permission::WriteCopy],
            needs_internet: false,
            modifies_data: false,
            requires_confirmation: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_have_valid_names() {
        for descriptor in tool_descriptors() {
            assert!(
                descriptor
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_')
            );
        }
    }
}
