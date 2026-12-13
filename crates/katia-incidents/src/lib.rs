//! KATIA incident investigation module (`katia-incidents`).
//!
//! A case groups evidence (files, screenshots, indicators, technical notes and imported
//! analysis results), a dated timeline, and relations between entities. It is not a notes
//! manager: every evidence item carries a SHA-256 (for files), an import date, an origin and a
//! unique reference, and every modification is recorded in an append-only change log.
//!
//! Modules:
//! - [`model`]: domain types shared with the frontend (snake_case JSON).
//! - [`validate`]: input normalization (domains, IPs, URLs, hashes, dates, text limits).
//! - [`vault`]: SHA-256, image sniffing, and verified copies into the case vault.
//! - [`service`]: [`IncidentService`], the only entry point for writes, and
//!   [`service::import_analysis_result`] for other modules.
//! - [`export`]: JSON, CSV and printable HTML renderers. All user content is escaped.
//! - [`repo`]: SQLite queries (private).
//!
//! Original files are opened read-only. Vault copies are created with `create_new` (never
//! overwritten), verified by hash after writing, and marked read-only.

pub mod export;
pub mod model;
pub mod service;
pub mod validate;
pub mod vault;

mod repo;

use katia_core::permissions::Permission;
use katia_core::tools::{ToolCategory, ToolDescriptor};

/// Tool name for case and evidence edits (timeline, relations, notes, removals included).
pub const TOOL_CASE_EDIT: &str = "incident_case_edit";
/// Tool name for importing a file or screenshot into a case (optionally copying it to the vault).
pub const TOOL_EVIDENCE_IMPORT: &str = "incident_evidence_import";
/// Tool name for exporting a case to a file chosen by the user.
pub const TOOL_EXPORT: &str = "incident_export";

/// Descriptors to register in `build_registry()`. The registry is the authorization gate.
pub fn tool_descriptors() -> Vec<ToolDescriptor> {
    vec![
        ToolDescriptor {
            name: TOOL_CASE_EDIT.to_string(),
            description: "Crea y edita casos de incidente: evidencias manuales, cronología, relaciones y retiradas registradas.".to_string(),
            category: ToolCategory::SecurityResearch,
            parameters: serde_json::json!({ "type": "object" }),
            permissions: vec![Permission::ModifyData],
            needs_internet: false,
            modifies_data: true,
            requires_confirmation: false,
        },
        ToolDescriptor {
            name: TOOL_EVIDENCE_IMPORT.to_string(),
            description: "Importa un archivo o una captura (por token de concesión) a un caso. El original no se modifica.".to_string(),
            category: ToolCategory::SecurityResearch,
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "grant_token": { "type": "string" },
                    "case_id": { "type": "string" },
                    "kind": { "enum": ["file", "screenshot"] },
                    "store_copy": { "type": "boolean" }
                },
                "required": ["grant_token", "case_id", "kind"]
            }),
            permissions: vec![
                Permission::ReadGrantedFile,
                Permission::WriteCopy,
                Permission::ModifyData,
            ],
            needs_internet: false,
            modifies_data: true,
            requires_confirmation: false,
        },
        ToolDescriptor {
            name: TOOL_EXPORT.to_string(),
            description: "Exporta un caso (JSON, CSV, cronología, inventario o informe HTML) a una ubicación elegida por el usuario.".to_string(),
            category: ToolCategory::SecurityResearch,
            parameters: serde_json::json!({ "type": "object" }),
            permissions: vec![Permission::WriteCopy],
            needs_internet: false,
            modifies_data: false,
            requires_confirmation: false,
        },
    ]
}
