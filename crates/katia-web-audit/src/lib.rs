//! KATIA Web Security Auditor (`katia-web-audit`).
//!
//! Passive, low-impact checks of a domain the user has confirmed they control or are authorized
//! to audit. Scope and limits:
//! - Authorization: an active entry in `authorized_domains` (store) and a confirmation per run.
//! - Network: one `GET` per resource (`http://` root, `https://` root with same-host redirects,
//!   `/.well-known/security.txt`) plus one TLS handshake. No crawling, no payloads, no probing.
//! - SSRF guard in [`egress`]: non-public destinations are refused, DNS is validated before connecting.
//! - Results: [`model::WebAuditReport`] wraps the shared `AnalysisResult` plus per-check rows.
//!
//! Modules: [`domain`] (target validation), [`egress`] (network policy), [`transport`] (HTTP/TLS),
//! [`cert`] (X.509), [`dns`] (resolver), [`checks`] (pure rules), [`service`] (orchestration),
//! [`store`] (SQLite repositories).

pub mod cert;
pub mod checks;
pub mod dns;
pub mod domain;
pub mod egress;
pub mod model;
pub mod service;
pub mod store;
pub mod transport;

#[cfg(test)]
mod net_tests;

use katia_core::permissions::Permission;
use katia_core::tools::{ToolCategory, ToolDescriptor};

/// Tool name used in the registry, audit events and history.
pub const TOOL: &str = "web_audit";
/// Version of the authorization statement the user accepts before the first audit.
pub const AUTHORIZATION_VERSION: &str = "web-audit-authorization-v1";

/// Registry descriptor. The owner registers it in `build_registry()`.
pub fn descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: TOOL.to_string(),
        description: "Auditoría pasiva de configuración de seguridad web de un dominio autorizado (TLS, cabeceras, cookies, DNS, security.txt).".to_string(),
        category: ToolCategory::SecurityResearch,
        parameters: serde_json::json!({
            "type": "object",
            "properties": { "domain": { "type": "string", "description": "Dominio público autorizado" } },
            "required": ["domain"],
        }),
        permissions: vec![Permission::NetworkRead],
        needs_internet: true,
        modifies_data: true,
        requires_confirmation: true,
    }
}
