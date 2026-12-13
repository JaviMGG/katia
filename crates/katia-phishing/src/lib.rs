//! KATIA scam and phishing detector (spec section 5.2).
//!
//! Deterministic analysis of pasted text, SMS, conversations, URLs, raw headers and EML messages:
//! - URL and domain extraction; HTML anchors compared with their visible text. HTML is parsed as
//!   text and never rendered or fetched.
//! - Sender consistency (From, Reply-To, Return-Path, DKIM domain, link domains) and display-name
//!   spoofing against a short brand table.
//! - Lexicon of urgency, credential requests, payment and gift-card patterns, fraud narratives and
//!   threats, in Spanish and English.
//! - SPF, DKIM and DMARC read from `Authentication-Results` / `Received-SPF`. Absence is reported as
//!   "no information", never as a pass.
//! - Attachments are described and hashed (SHA-256). They are never opened or executed.
//!
//! Every indicator is heuristic. The verdict never becomes `malicious_confirmed` (no confirmed source
//! is consulted) and "no indicators" is never presented as "safe". Offline: no network access.
//! AI interpretations are not part of this crate.

pub mod analysis;
mod assess;
mod brands;
mod eml;
mod findings;
mod headers;
mod html;
mod lexicon;
mod links;
mod model;
mod sender;
pub mod store;
pub mod text;

use katia_core::permissions::Permission;
use katia_core::tools::{ToolCategory, ToolDescriptor};

pub use analysis::{MAX_MESSAGE_BYTES, MAX_PASTED_BYTES, analyze};
pub use model::{
    AttachmentInfo, AuthCheck, AuthState, DomainCount, ExtractedLink, InputKind, InputSource,
    LinkOrigin, PhishingHistoryItem, PhishingReport, SenderSummary,
};

/// Tool descriptors for the registry: pasted text (no permissions) and granted file (read grant).
/// The owner of `build_registry()` registers them; commands authorize against these descriptors.
pub fn tool_descriptors() -> Vec<ToolDescriptor> {
    vec![
        ToolDescriptor {
            name: "phishing_analyze_text".to_string(),
            description: "Analiza texto, SMS, conversaciones, URLs o cabeceras en busca de señales de estafa o phishing (heurístico, sin red).".to_string(),
            category: ToolCategory::PersonalSecurity,
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["text", "sms", "conversation", "url", "headers"] },
                    "content": { "type": "string", "maxLength": MAX_PASTED_BYTES }
                },
                "required": ["kind", "content"]
            }),
            permissions: Vec::new(),
            needs_internet: false,
            modifies_data: true,
            requires_confirmation: false,
        },
        ToolDescriptor {
            name: "phishing_analyze_file".to_string(),
            description: "Analiza un correo EML concedido por el usuario en busca de señales de estafa o phishing (heurístico, sin red, sin abrir adjuntos).".to_string(),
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
            modifies_data: true,
            requires_confirmation: false,
        },
    ]
}
