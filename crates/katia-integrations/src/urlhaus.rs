//! URLhaus (abuse.ch) adapter. Implements only the endpoints documented at
//! <https://urlhaus-api.abuse.ch/> (checked when this module was written):
//!
//! - `POST /v1/url/` (`url`), `POST /v1/host/` (`host`, IPv4 or domain),
//!   `POST /v1/payload/` (`md5_hash` or `sha256_hash`), `GET /v1/urls/recent/limit/1/` (connection test).
//! - Authentication: header `Auth-Key`, required for every call. The key is kept in the OS keyring.
//! - Not implemented: IPv6 host lookups and SHA-1 (not listed in the documented parameters).
//! - Rate limits and terms are NOT stated on the documentation page; this is reported as such.

use katia_core::result::Evidence;
use katia_core::{KatiaError, KatiaResult};
use url::Url;

use crate::adapter::{BoxFuture, Lookup, LookupCtx, SourceAdapter, SourceKind, SourceMeta};
use crate::ioc::{Indicator, IndicatorKind};
use crate::net::{self, Request};

const API_BASE: &str = "https://urlhaus-api.abuse.ch/v1/";
const AUTH_HEADER: &str = "Auth-Key";

/// URLhaus source. Stateless; the key arrives through [`LookupCtx`].
#[derive(Debug, Default)]
pub struct UrlhausAdapter;

impl UrlhausAdapter {
    pub fn new() -> Self {
        Self
    }
}

fn endpoint(path: &str) -> KatiaResult<Url> {
    Url::parse(API_BASE)
        .and_then(|base| base.join(path))
        .map_err(|_| KatiaError::Internal("URL fija de URLhaus no válida".into()))
}

/// Form field and endpoint for each supported kind. `None` means "not covered by the API".
fn route(kind: IndicatorKind) -> Option<(&'static str, &'static str)> {
    match kind {
        IndicatorKind::Url => Some(("url/", "url")),
        IndicatorKind::Domain | IndicatorKind::Ipv4 => Some(("host/", "host")),
        IndicatorKind::Sha256 => Some(("payload/", "sha256_hash")),
        IndicatorKind::Md5 => Some(("payload/", "md5_hash")),
        IndicatorKind::Ipv6 | IndicatorKind::Sha1 => None,
    }
}

/// Keeps only short, safe characters of a provider status for display.
fn safe_status(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(32)
        .collect()
}

fn evidence(label: &str, value: String) -> Evidence {
    Evidence {
        label: label.to_string(),
        value,
        source: "source:urlhaus".to_string(),
    }
}

fn text_field(json: &serde_json::Value, name: &str) -> Option<String> {
    json.get(name).and_then(|v| match v {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}

/// Interprets a documented response. `ok` means listed; `no_results` is a negative answer;
/// any other status is a provider failure.
pub(crate) fn interpret(kind: IndicatorKind, json: &serde_json::Value) -> KatiaResult<Lookup> {
    let status = json
        .get("query_status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    match status {
        "no_results" => Ok(Lookup::NotListed),
        "ok" => match kind {
            IndicatorKind::Url => {
                let mut items = vec![];
                if let Some(v) = text_field(json, "url_status") {
                    items.push(evidence("estado de la URL", v));
                }
                if let Some(v) = text_field(json, "threat") {
                    items.push(evidence("amenaza", v));
                }
                if let Some(v) = text_field(json, "date_added") {
                    items.push(evidence("añadida", v));
                }
                if let Some(v) = text_field(json, "urlhaus_reference") {
                    items.push(evidence("referencia URLhaus", v));
                }
                let state = text_field(json, "url_status").unwrap_or_else(|| "desconocido".into());
                Ok(Lookup::Listed {
                    confirmed: true,
                    summary: format!(
                        "URLhaus tiene esta URL registrada como distribución de malware (estado: {state})"
                    ),
                    evidence: items,
                })
            }
            IndicatorKind::Domain | IndicatorKind::Ipv4 => {
                let count = text_field(json, "url_count").unwrap_or_else(|| "0".into());
                if count == "0" {
                    return Ok(Lookup::NotListed);
                }
                let mut items = vec![evidence("URL asociadas", count.clone())];
                if let Some(v) = text_field(json, "firstseen") {
                    items.push(evidence("primera vez visto", v));
                }
                Ok(Lookup::Listed {
                    // An association with malware-distribution URLs, not a per-indicator verdict.
                    confirmed: false,
                    summary: format!(
                        "URLhaus asocia este host con {count} URL de distribución de malware"
                    ),
                    evidence: items,
                })
            }
            IndicatorKind::Sha256 | IndicatorKind::Md5 => {
                let mut items = vec![];
                for (label, name) in [
                    ("firma", "signature"),
                    ("tipo de fichero", "file_type"),
                    ("primera vez visto", "firstseen"),
                    ("URL asociadas", "url_count"),
                ] {
                    if let Some(v) = text_field(json, name) {
                        items.push(evidence(label, v));
                    }
                }
                Ok(Lookup::Listed {
                    confirmed: true,
                    summary: "URLhaus registra este fichero como carga útil de malware".to_string(),
                    evidence: items,
                })
            }
            IndicatorKind::Ipv6 | IndicatorKind::Sha1 => Err(KatiaError::InvalidInput(
                "tipo de indicador no soportado por URLhaus".into(),
            )),
        },
        other => Err(KatiaError::Unavailable(format!(
            "respuesta no reconocida del proveedor (estado: {})",
            safe_status(other)
        ))),
    }
}

impl SourceAdapter for UrlhausAdapter {
    fn meta(&self) -> SourceMeta {
        SourceMeta {
            id: "urlhaus",
            label: "URLhaus (abuse.ch)",
            kind: SourceKind::Remote,
            auth: "Clave de API en la cabecera HTTP Auth-Key. Gratuita en el portal de autenticación de abuse.ch; se guarda en el almacén del sistema.",
            requires_key: true,
            limits: "La documentación oficial no publica límites de uso. KATIA guarda los resultados en caché local con caducidad.",
            terms: "Términos de uso de abuse.ch, enlazados desde la documentación (no resumidos aquí). Revise las condiciones antes de un uso masivo o comercial.",
            availability: "Servicio externo. Puede no estar disponible; un fallo no afecta a las demás fuentes.",
        }
    }

    fn supports(&self, kind: IndicatorKind) -> bool {
        route(kind).is_some()
    }

    fn lookup<'a>(
        &'a self,
        indicator: &'a Indicator,
        ctx: LookupCtx<'a>,
    ) -> BoxFuture<'a, KatiaResult<Lookup>> {
        Box::pin(async move {
            let Some((path, field)) = route(indicator.kind) else {
                return Err(KatiaError::InvalidInput(
                    "tipo de indicador no soportado por URLhaus".into(),
                ));
            };
            let key = ctx.api_key.ok_or_else(|| {
                KatiaError::Unavailable("falta la clave de API de URLhaus".into())
            })?;
            let form = [(field, indicator.value.clone())];
            let headers = [(AUTH_HEADER.to_string(), key.expose().to_string())];
            let json =
                net::request_json(&endpoint(path)?, Request::PostForm(&form), &headers).await?;
            interpret(indicator.kind, &json)
        })
    }

    fn test<'a>(&'a self, ctx: LookupCtx<'a>) -> BoxFuture<'a, KatiaResult<()>> {
        Box::pin(async move {
            let key = ctx.api_key.ok_or_else(|| {
                KatiaError::Unavailable("falta la clave de API de URLhaus".into())
            })?;
            let headers = [(AUTH_HEADER.to_string(), key.expose().to_string())];
            let json =
                net::request_json(&endpoint("urls/recent/limit/1/")?, Request::Get, &headers)
                    .await?;
            match json.get("query_status").and_then(serde_json::Value::as_str) {
                Some("ok") => Ok(()),
                _ => Err(KatiaError::Unavailable(
                    "respuesta de prueba no reconocida del proveedor".into(),
                )),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn supports_only_documented_kinds() {
        let adapter = UrlhausAdapter::new();
        assert!(adapter.supports(IndicatorKind::Url));
        assert!(adapter.supports(IndicatorKind::Domain));
        assert!(adapter.supports(IndicatorKind::Sha256));
        assert!(adapter.supports(IndicatorKind::Md5));
        assert!(!adapter.supports(IndicatorKind::Sha1));
        assert!(!adapter.supports(IndicatorKind::Ipv6));
    }

    #[test]
    fn no_results_is_a_negative_answer() {
        let json = json!({"query_status": "no_results"});
        assert_eq!(
            interpret(IndicatorKind::Url, &json).expect("ok"),
            Lookup::NotListed
        );
    }

    #[test]
    fn url_listing_is_confirmed_by_source() {
        let json =
            json!({"query_status": "ok", "url_status": "online", "threat": "malware_download"});
        match interpret(IndicatorKind::Url, &json).expect("ok") {
            Lookup::Listed {
                confirmed,
                evidence,
                ..
            } => {
                assert!(confirmed);
                assert!(evidence.iter().any(|e| e.value == "online"));
            }
            other => panic!("expected listing, got {other:?}"),
        }
    }

    #[test]
    fn host_association_is_not_confirmed_and_zero_count_is_negative() {
        let listed = json!({"query_status": "ok", "url_count": "3"});
        match interpret(IndicatorKind::Domain, &listed).expect("ok") {
            Lookup::Listed { confirmed, .. } => assert!(!confirmed),
            other => panic!("expected listing, got {other:?}"),
        }
        let empty = json!({"query_status": "ok", "url_count": "0"});
        assert_eq!(
            interpret(IndicatorKind::Domain, &empty).expect("ok"),
            Lookup::NotListed
        );
    }

    #[test]
    fn unknown_status_is_a_provider_failure_not_a_negative() {
        let json = json!({"query_status": "invalid_url"});
        assert!(matches!(
            interpret(IndicatorKind::Url, &json),
            Err(KatiaError::Unavailable(_))
        ));
        assert!(interpret(IndicatorKind::Url, &json!({})).is_err());
    }
}
