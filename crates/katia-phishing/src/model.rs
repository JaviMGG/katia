//! Serialized model of a phishing analysis. Mirrored manually in `frontend/src/types/phishing.ts`.

use katia_core::{AnalysisResult, RiskLevel, Verdict};
use serde::{Deserialize, Serialize};

/// What the user submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    /// Free pasted text.
    Text,
    /// Text of an SMS message.
    Sms,
    /// Text copied from a conversation (chat, messaging app).
    Conversation,
    /// One or more URLs. Only URL checks run.
    Url,
    /// Raw message headers (with or without body).
    Headers,
    /// A complete message in EML / RFC 5322 format, read from a granted file.
    Eml,
}

impl InputKind {
    /// Spanish label for the UI.
    pub fn label(self) -> &'static str {
        match self {
            Self::Text => "Texto pegado",
            Self::Sms => "SMS",
            Self::Conversation => "Conversación",
            Self::Url => "URL",
            Self::Headers => "Cabeceras",
            Self::Eml => "Correo EML",
        }
    }

    /// Kinds parsed as RFC 5322 messages (headers, MIME parts, attachments).
    pub fn is_message(self) -> bool {
        matches!(self, Self::Eml | Self::Headers)
    }
}

/// Where the content came from. Decides the tool name recorded in the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputSource {
    Pasted,
    GrantedFile,
}

/// How a link or domain was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkOrigin {
    /// `http(s)://` or `www.` URL in text.
    Text,
    /// Domain name written without scheme in text (e.g. `banco-seguridad.xyz`).
    BareDomain,
    /// `href` of an HTML anchor. Never followed.
    HtmlAnchor,
    /// Remote resource referenced by HTML (image, script, iframe, stylesheet). Never loaded.
    HtmlResource,
}

/// A URL or domain extracted from the input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedLink {
    /// URL as found (HTML hrefs verbatim), or the bare domain.
    pub url: String,
    pub origin: LinkOrigin,
    /// Normalized host (lowercase), when it could be determined.
    pub host: Option<String>,
    /// Registrable domain (eTLD+1) according to the Public Suffix List, when known.
    pub domain: Option<String>,
    /// Text shown to the reader, for HTML anchors only.
    pub visible_text: Option<String>,
}

/// Registrable domain and how many times it appeared in the input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCount {
    pub domain: String,
    pub occurrences: u32,
}

/// Outcome of one mechanism (SPF, DKIM or DMARC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthState {
    Pass,
    Fail,
    /// The receiving server reported a result that is neither pass nor fail (none, softfail, ...).
    Other,
    /// The message carries no authentication result for this mechanism. This is NOT a pass.
    NoInformation,
}

/// Authentication information read from the headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthCheck {
    /// `spf`, `dkim` or `dmarc`.
    pub mechanism: String,
    pub state: AuthState,
    /// Raw result word reported by the server, when present.
    pub result: Option<String>,
    /// Header where the result was read (`Authentication-Results`, `Received-SPF`).
    pub source: Option<String>,
}

/// Sender data and the consistency inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderSummary {
    pub display_name: Option<String>,
    pub from_address: Option<String>,
    pub from_domain: Option<String>,
    pub reply_to: Option<String>,
    pub return_path: Option<String>,
    pub dkim_domain: Option<String>,
    /// Number of `Received` headers in the chain.
    pub received_hops: u32,
}

/// Attachment metadata. The attachment is never opened or executed; only its hash is computed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentInfo {
    pub name: String,
    pub content_type: Option<String>,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Full output of the phishing analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhishingReport {
    /// Common KATIA result (verdict, risk, indicators, evidence, limitations, recommendations).
    pub result: AnalysisResult,
    pub input_kind: InputKind,
    /// SHA-256 of the analyzed bytes. The content itself is not stored.
    pub input_sha256: String,
    pub input_bytes: u64,
    pub links: Vec<ExtractedLink>,
    pub domains: Vec<DomainCount>,
    pub sender: Option<SenderSummary>,
    pub auth: Vec<AuthCheck>,
    pub attachments: Vec<AttachmentInfo>,
}

/// One row of the phishing history list (without the full report).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhishingHistoryItem {
    pub id: String,
    pub input_kind: InputKind,
    pub verdict: Verdict,
    pub risk: RiskLevel,
    pub indicator_count: u32,
    pub summary: String,
    pub created_at: String,
}
