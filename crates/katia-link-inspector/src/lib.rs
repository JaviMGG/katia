//! Link and QR inspector (spec 5.1).
//!
//! - [`normalize`]: parsing and normalization (`url` crate), raw authority, IDN.
//! - [`host`]: IP literal forms, IP classes, registrable domain, scripts, confusables.
//! - [`checks`] and [`brands`]: deterministic heuristics. Never a confirmation of malice.
//! - [`remote`]: SSRF-controlled redirect probe (headers only, pinned DNS, revalidated hops).
//! - [`reputation`]: contract for reputation sources (implemented later by threat-intel).
//! - [`qr`]: local QR reading. Payloads are previewed, never opened.
//! - [`analysis`]: verdict rules. `no_known_detections` requires a consulted source.
//! - [`store`]: `link_analysis` persistence and the investigation history entry.
//!
//! Nothing in this crate opens a URL on its own. Network access happens only through
//! [`remote::probe_redirects`], which the caller enables explicitly.

pub mod analysis;
pub mod brands;
pub mod checks;
pub mod host;
pub mod normalize;
pub mod qr;
pub mod remote;
pub mod reputation;
pub mod store;

use katia_core::permissions::Permission;
use katia_core::tools::{ToolCategory, ToolDescriptor};

/// Descriptor of the local URL analysis. Saving history needs `ModifyData`.
pub fn inspect_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: analysis::TOOL_NAME.to_string(),
        description: "Analiza una URL introducida manualmente: normalización, heurísticas locales y, si se solicita, redirecciones con cliente controlado. Nunca abre el enlace.".to_string(),
        category: ToolCategory::PersonalSecurity,
        parameters: serde_json::json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "maxLength": normalize::MAX_INPUT_CHARS },
                "remote": { "type": "boolean", "default": false }
            },
            "required": ["url"]
        }),
        permissions: vec![],
        needs_internet: false,
        modifies_data: true,
        requires_confirmation: false,
    }
}

/// Descriptor of the remote redirect probe. Requires network permission.
pub fn remote_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: "link_remote_check".to_string(),
        description: "Sigue la cadena de redirecciones de una URL leyendo solo cabeceras, con protecciones SSRF.".to_string(),
        category: ToolCategory::PersonalSecurity,
        parameters: serde_json::json!({
            "type": "object",
            "properties": { "url": { "type": "string" } },
            "required": ["url"]
        }),
        permissions: vec![Permission::NetworkRead],
        needs_internet: true,
        modifies_data: true,
        requires_confirmation: false,
    }
}

/// Descriptor of the QR reader. Reads a granted file; never opens the payload.
pub fn qr_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: "link_qr_read".to_string(),
        description: "Lee códigos QR de una imagen concedida, extrae URLs y las analiza localmente sin abrirlas.".to_string(),
        category: ToolCategory::PersonalSecurity,
        parameters: serde_json::json!({
            "type": "object",
            "properties": { "file_token": { "type": "string" } },
            "required": ["file_token"]
        }),
        permissions: vec![Permission::ReadGrantedFile],
        needs_internet: false,
        modifies_data: true,
        requires_confirmation: false,
    }
}
