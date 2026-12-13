//! Have I Been Pwned API v3 adapter (email breach listings).
//!
//! Verified 2026-12 against https://haveibeenpwned.com/API/v3:
//! - `GET https://haveibeenpwned.com/api/v3/breachedaccount/{account}` with the email URL-encoded.
//! - Authenticated: header `hibp-api-key` (32 hex characters). A missing or invalid key returns 401.
//! - An authenticated request must send a User-Agent identifying the application (403 otherwise).
//! - `truncateResponse=false` returns the full breach model (DataClasses, IsVerified).
//! - 404 means the account is not in any listed breach.
//! - Rate limits depend on the purchased key (RPM).
//! - Breach data is CC BY 4.0: results must cite Have I Been Pwned as the source.
//! - Pwned Passwords is NOT used: KATIA never handles passwords.
//! - Domain search is NOT implemented: it requires the domain to be verified in HIBP itself.
//!
//! The endpoint is fixed; the user cannot redirect the key or the email elsewhere.

use katia_core::secrets::Secret;
use katia_core::{KatiaError, KatiaResult};
use serde::Deserialize;

use crate::http;
use crate::normalize::percent_encode;
use crate::provider::{BreachRecord, ExposureProvider, ProviderDescriptor};

pub const HIBP_HOST: &str = "haveibeenpwned.com";
const BASE_URL: &str = "https://haveibeenpwned.com/api/v3";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct HibpBreach {
    name: String,
    #[serde(default)]
    breach_date: Option<String>,
    #[serde(default)]
    data_classes: Vec<String>,
    #[serde(default)]
    is_verified: bool,
}

/// Parses a `breachedaccount` 200 response body.
pub fn parse_breached_account(body: &[u8]) -> KatiaResult<Vec<BreachRecord>> {
    let breaches: Vec<HibpBreach> = serde_json::from_slice(body)
        .map_err(|_| KatiaError::Unavailable("respuesta de HIBP no reconocida".into()))?;
    Ok(breaches
        .into_iter()
        .map(|b| BreachRecord {
            name: b.name,
            breach_date: b.breach_date,
            data_classes: b.data_classes,
            is_verified: b.is_verified,
        })
        .collect())
}

/// Maps an HTTP status of `breachedaccount` to a lookup result.
pub fn interpret_status(status: u16, body: &[u8]) -> KatiaResult<Vec<BreachRecord>> {
    match status {
        200 => parse_breached_account(body),
        404 => Ok(Vec::new()),
        401 => Err(KatiaError::Config("clave de API de HIBP no válida".into())),
        403 => Err(KatiaError::Config(
            "HIBP rechazó la petición: clave sin permiso o cabecera User-Agent ausente".into(),
        )),
        429 => Err(KatiaError::Unavailable(
            "límite de peticiones de HIBP alcanzado".into(),
        )),
        _ => Err(KatiaError::Unavailable(format!(
            "respuesta inesperada de HIBP (código {status})"
        ))),
    }
}

/// Adapter for Have I Been Pwned API v3.
#[derive(Debug, Clone, Default)]
pub struct HibpAdapter;

impl ExposureProvider for HibpAdapter {
    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            label: "Have I Been Pwned (API v3)".into(),
            host: HIBP_HOST.into(),
            terms: "Requiere clave de API. Datos bajo CC BY 4.0: citar a Have I Been Pwned. \
                    El uso comercial depende de la suscripción."
                .into(),
            limits: "Límite de peticiones por minuto según la clave.".into(),
            slug: "hibp",
        }
    }

    async fn lookup_email(
        &self,
        email: &str,
        api_key: Option<&Secret>,
    ) -> KatiaResult<Vec<BreachRecord>> {
        let key =
            api_key.ok_or_else(|| KatiaError::Config("falta la clave de API de HIBP".into()))?;
        let url = format!(
            "{BASE_URL}/breachedaccount/{}?truncateResponse=false",
            percent_encode(email)
        );
        let response = http::get(&url, &[("hibp-api-key", key.expose().to_string())]).await?;
        interpret_status(response.status, &response.body)
    }

    fn requires_api_key(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[
        {"Name":"ExampleForum","BreachDate":"2019-03-02","DataClasses":["Email addresses","Usernames"],"IsVerified":true},
        {"Name":"ShopLeak","DataClasses":["Passwords"],"IsVerified":false}
    ]"#;

    #[test]
    fn parses_full_model_fixture() {
        let parsed = parse_breached_account(FIXTURE.as_bytes()).expect("parses");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "ExampleForum");
        assert_eq!(parsed[0].breach_date.as_deref(), Some("2019-03-02"));
        assert!(parsed[0].is_verified);
        assert_eq!(parsed[1].breach_date, None);
        assert!(!parsed[1].is_verified);
        assert_eq!(parsed[1].data_classes, vec!["Passwords".to_string()]);
    }

    #[test]
    fn not_found_means_no_listing_not_an_error() {
        assert!(interpret_status(404, b"").expect("ok").is_empty());
    }

    #[test]
    fn auth_and_rate_errors_are_not_reported_as_clean() {
        assert!(matches!(
            interpret_status(401, b""),
            Err(KatiaError::Config(_))
        ));
        assert!(matches!(
            interpret_status(403, b""),
            Err(KatiaError::Config(_))
        ));
        assert!(matches!(
            interpret_status(429, b""),
            Err(KatiaError::Unavailable(_))
        ));
        assert!(matches!(
            interpret_status(500, b""),
            Err(KatiaError::Unavailable(_))
        ));
    }

    #[test]
    fn malformed_body_is_an_error() {
        assert!(parse_breached_account(b"<html>").is_err());
    }

    #[tokio::test]
    async fn lookup_without_key_fails_before_any_network_call() {
        let adapter = HibpAdapter;
        let result = adapter.lookup_email("a@example.com", None).await;
        assert!(matches!(result, Err(KatiaError::Config(_))));
    }

    /// Live call. Requires a valid HIBP key in env `KATIA_TEST_HIBP_KEY`.
    /// Run with: cargo test -p katia-exposure -- --ignored hibp_live
    #[tokio::test]
    #[ignore = "requires network access and a HIBP API key"]
    async fn hibp_live() {
        let key = std::env::var("KATIA_TEST_HIBP_KEY").expect("key in env");
        let secret = Secret::new(key).expect("valid key");
        let result = HibpAdapter
            .lookup_email("test@example.com", Some(&secret))
            .await;
        assert!(result.is_ok());
    }
}
