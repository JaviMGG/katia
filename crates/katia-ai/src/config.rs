//! Provider configuration: kinds, default endpoints and base URL validation (SSRF-aware).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use url::{Host, Url};

use crate::error::AiError;

/// Supported provider families. `OpenAiCompatible` covers any other Chat Completions endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProviderKind {
    #[serde(rename = "qwen")]
    Qwen,
    #[serde(rename = "openai")]
    OpenAi,
    #[serde(rename = "ollama")]
    Ollama,
    #[serde(rename = "openai_compatible")]
    OpenAiCompatible,
}

impl ProviderKind {
    /// Stable text stored in `provider_configs.kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Qwen => "qwen",
            Self::OpenAi => "openai",
            Self::Ollama => "ollama",
            Self::OpenAiCompatible => "openai_compatible",
        }
    }

    pub fn parse(text: &str) -> Result<Self, AiError> {
        match text {
            "qwen" => Ok(Self::Qwen),
            "openai" => Ok(Self::OpenAi),
            "ollama" => Ok(Self::Ollama),
            "openai_compatible" => Ok(Self::OpenAiCompatible),
            _ => Err(AiError::InvalidInput(
                "tipo de proveedor desconocido".into(),
            )),
        }
    }

    /// Default base URL. Qwen uses the international DashScope endpoint; API keys are bound to
    /// a region, so the user must change this if the key belongs to another region.
    pub fn default_base_url(self) -> &'static str {
        match self {
            Self::Qwen => "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Ollama => "http://localhost:11434",
            Self::OpenAiCompatible => "http://localhost:8000/v1",
        }
    }

    /// Whether a remote API key is needed. Ollama runs locally without authentication.
    pub fn requires_api_key(self) -> bool {
        matches!(self, Self::Qwen | Self::OpenAi)
    }
}

/// A stored provider configuration. The API key is NOT part of it; `secret_ref` names the keyring entry.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderConfig {
    pub id: String,
    pub kind: ProviderKind,
    pub label: String,
    pub base_url: String,
    pub model: String,
    pub enabled: bool,
    pub secret_ref: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Keyring entry name for a provider's API key. Never stored in the database.
pub fn secret_ref_for(id: &str) -> String {
    format!("ai/{id}")
}

/// Validates and normalizes a base URL (no trailing slash).
///
/// Rules: no credentials, query or fragment. HTTPS is required, except for loopback hosts
/// (local servers such as Ollama). Non-loopback IP literals in private, link-local or unspecified
/// ranges are rejected (SSRF guard, including cloud metadata addresses).
pub fn validate_base_url(raw: &str) -> Result<String, AiError> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed).map_err(|_| AiError::Config("URL base no válida".into()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AiError::Config(
            "la URL base no puede incluir credenciales".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AiError::Config(
            "la URL base no puede incluir consulta ni fragmento".into(),
        ));
    }
    let host = url
        .host()
        .ok_or_else(|| AiError::Config("la URL base no tiene servidor".into()))?;
    let loopback = is_loopback_url(trimmed);
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => {
            return Err(AiError::Config(
                "la URL base debe usar HTTPS (HTTP solo se permite en localhost)".into(),
            ));
        }
    }
    if !loopback {
        let blocked = match host {
            Host::Ipv4(ip) => is_blocked_ip(IpAddr::V4(ip)),
            Host::Ipv6(ip) => is_blocked_ip(IpAddr::V6(ip)),
            Host::Domain(name) => name.eq_ignore_ascii_case("metadata.google.internal"),
        };
        if blocked {
            return Err(AiError::Config(
                "la URL base apunta a una red privada o de metadatos no permitida".into(),
            ));
        }
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// True when the URL's host is loopback (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    match url.host() {
        Some(Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_remote_is_accepted_and_normalized() {
        assert_eq!(
            validate_base_url("https://api.openai.com/v1/").expect("valid"),
            "https://api.openai.com/v1"
        );
    }

    #[test]
    fn plain_http_remote_is_rejected() {
        assert!(validate_base_url("http://api.example.com/v1").is_err());
    }

    #[test]
    fn http_loopback_is_accepted() {
        assert!(validate_base_url("http://localhost:11434").is_ok());
        assert!(validate_base_url("http://127.0.0.1:8000/v1").is_ok());
    }

    #[test]
    fn metadata_and_private_ips_are_rejected() {
        assert!(validate_base_url("https://169.254.169.254/latest").is_err());
        assert!(validate_base_url("https://10.0.0.5/v1").is_err());
        assert!(validate_base_url("https://[fd00::1]/v1").is_err());
    }

    #[test]
    fn credentials_query_and_fragment_are_rejected() {
        assert!(validate_base_url("https://user:pass@api.example.com").is_err());
        assert!(validate_base_url("https://api.example.com/v1?key=1").is_err());
        assert!(validate_base_url("https://api.example.com/v1#x").is_err());
    }

    #[test]
    fn kind_round_trip() {
        for kind in [
            ProviderKind::Qwen,
            ProviderKind::OpenAi,
            ProviderKind::Ollama,
            ProviderKind::OpenAiCompatible,
        ] {
            assert_eq!(ProviderKind::parse(kind.as_str()).expect("known"), kind);
        }
        assert!(ProviderKind::parse("otro").is_err());
    }
}
