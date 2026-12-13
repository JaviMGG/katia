//! Generic configurable HTTP source (shell). The user supplies an HTTPS URL template that
//! contains `{value}`, an optional header that carries an API key (the key lives in the keyring),
//! and an RFC 6901 JSON pointer to a boolean that says whether the indicator is listed.
//!
//! Interpretation is deliberately narrow: `true` = listed (unconfirmed association),
//! `false` or `null` = not listed, anything else or a missing field = provider failure.

use katia_core::result::Evidence;
use katia_core::{KatiaError, KatiaResult};
use url::{Url, form_urlencoded};

use crate::adapter::{BoxFuture, Lookup, LookupCtx, SourceAdapter, SourceKind, SourceMeta};
use crate::ioc::{Indicator, IndicatorKind};
use crate::net::{self, Request};

const PLACEHOLDER: &str = "{value}";
const MAX_POINTER_LEN: usize = 200;
/// Headers that the shell never lets the user set.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "accept",
    "connection",
    "transfer-encoding",
    "user-agent",
];

/// Validates a user configuration before it is saved. Never performs network access.
pub fn validate_config(
    base_url: Option<&str>,
    auth_header: Option<&str>,
    listed_pointer: Option<&str>,
) -> KatiaResult<()> {
    if let Some(template) = base_url {
        if template.matches(PLACEHOLDER).count() != 1 {
            return Err(KatiaError::InvalidInput(
                "la URL debe contener exactamente un marcador {value}".into(),
            ));
        }
        if template.len() > 2048 || template.contains("{key}") {
            return Err(KatiaError::InvalidInput(
                "la URL configurada no es válida".into(),
            ));
        }
        let sample = template.replace(PLACEHOLDER, "example");
        let url = Url::parse(&sample)
            .map_err(|_| KatiaError::InvalidInput("la URL configurada no es válida".into()))?;
        net::validate_endpoint(&url)?;
    }
    if let Some(header) = auth_header.map(str::trim).filter(|h| !h.is_empty()) {
        let token_chars = header
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !token_chars
            || header.len() > 64
            || RESERVED_HEADERS.contains(&header.to_ascii_lowercase().as_str())
        {
            return Err(KatiaError::InvalidInput(
                "el nombre de la cabecera de autenticación no es válido".into(),
            ));
        }
    }
    if let Some(pointer) = listed_pointer.map(str::trim).filter(|p| !p.is_empty())
        && (!pointer.starts_with('/') || pointer.len() > MAX_POINTER_LEN)
    {
        return Err(KatiaError::InvalidInput(
            "el campo de resultado debe ser un puntero JSON (empieza por /)".into(),
        ));
    }
    Ok(())
}

/// The configured URL for one value, with the value percent-encoded.
fn request_url(template: &str, value: &str) -> KatiaResult<Url> {
    let encoded: String = form_urlencoded::byte_serialize(value.as_bytes()).collect();
    Url::parse(&template.replace(PLACEHOLDER, &encoded))
        .map_err(|_| KatiaError::Unavailable("URL configurada no válida".into()))
}

/// Interprets the JSON pointer value.
fn interpret(json: &serde_json::Value, pointer: &str) -> KatiaResult<Lookup> {
    match json.pointer(pointer) {
        Some(serde_json::Value::Bool(true)) => Ok(Lookup::Listed {
            confirmed: false,
            summary: "La fuente HTTP configurada marca el indicador como listado".to_string(),
            evidence: vec![Evidence {
                label: "campo de resultado".to_string(),
                value: pointer.chars().take(MAX_POINTER_LEN).collect(),
                source: "source:generic_http".to_string(),
            }],
        }),
        Some(serde_json::Value::Bool(false)) | Some(serde_json::Value::Null) => {
            Ok(Lookup::NotListed)
        }
        _ => Err(KatiaError::Unavailable(
            "respuesta no interpretable: el campo de resultado no es booleano".into(),
        )),
    }
}

/// Generic HTTP adapter. Its configuration is read from the source row via [`LookupCtx`].
#[derive(Debug, Default)]
pub struct GenericHttpAdapter;

impl GenericHttpAdapter {
    pub fn new() -> Self {
        Self
    }
}

impl SourceAdapter for GenericHttpAdapter {
    fn meta(&self) -> SourceMeta {
        SourceMeta {
            id: "generic_http",
            label: "HTTP genérico (configurable)",
            kind: SourceKind::Remote,
            auth: "Opcional. Clave en la cabecera que usted indique; se guarda en el almacén del sistema.",
            requires_key: false,
            limits: "Definidos por el servicio que configure. KATIA no los conoce.",
            terms: "Definidos por el servicio que configure. Usted es responsable de cumplirlos.",
            availability: "Depende del servicio configurado. Un fallo no afecta a las demás fuentes.",
        }
    }

    fn supports(&self, _kind: IndicatorKind) -> bool {
        true
    }

    fn lookup<'a>(
        &'a self,
        indicator: &'a Indicator,
        ctx: LookupCtx<'a>,
    ) -> BoxFuture<'a, KatiaResult<Lookup>> {
        Box::pin(async move {
            let template = ctx.row.base_url.as_deref().ok_or_else(|| {
                KatiaError::Unavailable("la fuente HTTP no tiene URL configurada".into())
            })?;
            let pointer = ctx.row.settings.listed_pointer.as_deref().ok_or_else(|| {
                KatiaError::Unavailable("falta el campo de resultado configurado".into())
            })?;
            let url = request_url(template, &indicator.value)?;
            let headers = header_for(ctx)?;
            let json = net::request_json(&url, Request::Get, &headers).await?;
            interpret(&json, pointer)
        })
    }

    fn test<'a>(&'a self, ctx: LookupCtx<'a>) -> BoxFuture<'a, KatiaResult<()>> {
        Box::pin(async move {
            let template = ctx.row.base_url.as_deref().ok_or_else(|| {
                KatiaError::Unavailable("la fuente HTTP no tiene URL configurada".into())
            })?;
            // Probe with a documentation-free, non-sensitive placeholder value, not user data.
            let url = request_url(template, "example.com")?;
            let headers = header_for(ctx)?;
            net::request_json(&url, Request::Get, &headers).await?;
            Ok(())
        })
    }
}

fn header_for(ctx: LookupCtx<'_>) -> KatiaResult<Vec<(String, String)>> {
    match (ctx.row.settings.auth_header.as_deref(), ctx.api_key) {
        (Some(name), Some(key)) => Ok(vec![(name.to_string(), key.expose().to_string())]),
        _ => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn template_needs_exactly_one_placeholder_and_https() {
        assert!(validate_config(Some("https://api.example.com/v1/{value}"), None, None).is_ok());
        assert!(validate_config(Some("https://api.example.com/v1/"), None, None).is_err());
        assert!(
            validate_config(Some("https://a.example.com/{value}/{value}"), None, None).is_err()
        );
        assert!(validate_config(Some("http://api.example.com/{value}"), None, None).is_err());
        assert!(validate_config(Some("https://127.0.0.1/{value}"), None, None).is_ok());
        assert!(
            validate_config(Some("https://x.example.com/{value}?k={key}"), None, None).is_err()
        );
    }

    #[test]
    fn header_and_pointer_rules() {
        assert!(validate_config(None, Some("X-Api-Key"), Some("/listed")).is_ok());
        assert!(validate_config(None, Some("Host"), None).is_err());
        assert!(validate_config(None, Some("bad header"), None).is_err());
        assert!(validate_config(None, None, Some("listed")).is_err());
    }

    #[test]
    fn value_is_percent_encoded_in_url() {
        let url =
            request_url("https://api.example.com/q?v={value}", "http://a.b/c?d=e").expect("url");
        assert!(!url.as_str().contains("http://a.b"));
        assert!(url.as_str().starts_with("https://api.example.com/q?v="));
    }

    #[test]
    fn pointer_interpretation() {
        assert!(matches!(
            interpret(&json!({"listed": true}), "/listed").expect("ok"),
            Lookup::Listed {
                confirmed: false,
                ..
            }
        ));
        assert_eq!(
            interpret(&json!({"listed": false}), "/listed").expect("ok"),
            Lookup::NotListed
        );
        assert!(interpret(&json!({"other": 1}), "/listed").is_err());
        assert!(interpret(&json!({"listed": "yes"}), "/listed").is_err());
    }
}
