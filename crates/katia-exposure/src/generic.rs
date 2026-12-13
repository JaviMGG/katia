//! Generic HTTPS adapter for providers the user configures and is authorized to use.
//!
//! The user supplies the endpoint, the path template and how to read the response. KATIA does not
//! know the provider's terms: the user must confirm authorization (`authorization_confirmed`)
//! before the provider can be enabled. Results from this adapter are treated as provider
//! listings (confirmed for that provider only).
//!
//! Template rules:
//! - `email_path` must contain `{value}` (replaced by the percent-encoded email).
//! - `domain_path` (optional) must contain `{value}` (the domain). Used only with verified ownership.
//! - `results_pointer` is a JSON pointer (RFC 6901) to an array of objects; "" means the root.
//! - `name_field` is the field of each object holding the breach name.
//! - `auth_header` (optional) is the header that carries the API key.

use katia_core::secrets::Secret;
use katia_core::{KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};

use crate::http;
use crate::normalize::percent_encode;
use crate::provider::{BreachRecord, ExposureProvider, ProviderDescriptor};

const PLACEHOLDER: &str = "{value}";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GenericHttpConfig {
    pub base_url: String,
    pub email_path: String,
    pub domain_path: Option<String>,
    pub auth_header: Option<String>,
    pub results_pointer: String,
    pub name_field: String,
}

impl Default for GenericHttpConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            email_path: String::new(),
            domain_path: None,
            auth_header: None,
            results_pointer: String::new(),
            name_field: "name".into(),
        }
    }
}

impl GenericHttpConfig {
    /// Validates the configuration. Rejects non-HTTPS endpoints, credentials in the URL and
    /// templates without the placeholder.
    pub fn validated(self) -> KatiaResult<Self> {
        let parsed = reqwest::Url::parse(&self.base_url)
            .map_err(|_| KatiaError::InvalidInput("URL base del proveedor no válida".into()))?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(KatiaError::InvalidInput(
                "la URL base debe ser HTTPS, sin credenciales, parámetros ni fragmento".into(),
            ));
        }
        if !self.email_path.starts_with('/') || !self.email_path.contains(PLACEHOLDER) {
            return Err(KatiaError::InvalidInput(
                "la ruta de correo debe empezar por / y contener {value}".into(),
            ));
        }
        if let Some(path) = &self.domain_path
            && (!path.starts_with('/') || !path.contains(PLACEHOLDER))
        {
            return Err(KatiaError::InvalidInput(
                "la ruta de dominio debe empezar por / y contener {value}".into(),
            ));
        }
        if !self.results_pointer.is_empty() && !self.results_pointer.starts_with('/') {
            return Err(KatiaError::InvalidInput(
                "results_pointer debe ser un puntero JSON".into(),
            ));
        }
        if self.name_field.trim().is_empty() {
            return Err(KatiaError::InvalidInput(
                "name_field no puede estar vacío".into(),
            ));
        }
        if let Some(header) = &self.auth_header {
            let valid = !header.is_empty()
                && header
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !valid {
                return Err(KatiaError::InvalidInput(
                    "nombre de cabecera no válido".into(),
                ));
            }
        }
        Ok(self)
    }

    /// Host that receives the data.
    pub fn host(&self) -> KatiaResult<String> {
        reqwest::Url::parse(&self.base_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .ok_or_else(|| KatiaError::Config("URL base del proveedor no válida".into()))
    }
}

/// Parses the response of a generic endpoint with the configured pointer and name field.
pub fn parse_listing(body: &[u8], config: &GenericHttpConfig) -> KatiaResult<Vec<BreachRecord>> {
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| KatiaError::Unavailable("respuesta del proveedor no es JSON válido".into()))?;
    let array = if config.results_pointer.is_empty() {
        Some(&value)
    } else {
        value.pointer(&config.results_pointer)
    }
    .and_then(serde_json::Value::as_array)
    .ok_or_else(|| {
        KatiaError::Unavailable("el puntero de resultados no apunta a una lista".into())
    })?;

    let mut records = Vec::with_capacity(array.len());
    for item in array {
        let name = item
            .get(&config.name_field)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| KatiaError::Unavailable("elemento de resultado sin nombre".into()))?;
        records.push(BreachRecord {
            name: name.to_string(),
            breach_date: None,
            data_classes: Vec::new(),
            is_verified: true,
        });
    }
    Ok(records)
}

/// Generic adapter bound to one validated configuration and a display label.
#[derive(Debug, Clone)]
pub struct GenericHttpAdapter {
    pub label: String,
    pub config: GenericHttpConfig,
}

impl GenericHttpAdapter {
    fn build_url(&self, template: &str, value: &str) -> KatiaResult<String> {
        let base = self.config.base_url.trim_end_matches('/');
        Ok(format!(
            "{base}{}",
            template.replace(PLACEHOLDER, &percent_encode(value))
        ))
    }

    async fn fetch(&self, url: &str, api_key: Option<&Secret>) -> KatiaResult<Vec<BreachRecord>> {
        let mut headers: Vec<(&str, String)> = Vec::new();
        if let Some(header) = &self.config.auth_header {
            let key = api_key
                .ok_or_else(|| KatiaError::Config("falta la clave de API del proveedor".into()))?;
            headers.push((header.as_str(), key.expose().to_string()));
        }
        let response = http::get(url, &headers).await?;
        match response.status {
            200 => parse_listing(&response.body, &self.config),
            404 => Ok(Vec::new()),
            401 | 403 => Err(KatiaError::Config(
                "el proveedor rechazó la autorización".into(),
            )),
            429 => Err(KatiaError::Unavailable(
                "límite de peticiones del proveedor alcanzado".into(),
            )),
            code => Err(KatiaError::Unavailable(format!(
                "respuesta inesperada del proveedor (código {code})"
            ))),
        }
    }
}

impl ExposureProvider for GenericHttpAdapter {
    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            label: self.label.clone(),
            host: self.config.host().unwrap_or_default(),
            terms:
                "Proveedor configurado por el usuario, que declara tener autorización para usarlo."
                    .into(),
            limits: "Según el proveedor configurado.".into(),
            slug: "generic_http",
        }
    }

    async fn lookup_email(
        &self,
        email: &str,
        api_key: Option<&Secret>,
    ) -> KatiaResult<Vec<BreachRecord>> {
        let url = self.build_url(&self.config.email_path, email)?;
        self.fetch(&url, api_key).await
    }

    async fn lookup_domain(
        &self,
        domain: &str,
        api_key: Option<&Secret>,
    ) -> KatiaResult<Vec<BreachRecord>> {
        let template = self.config.domain_path.as_deref().ok_or_else(|| {
            KatiaError::Unavailable("el proveedor no admite comprobaciones de dominio".into())
        })?;
        let url = self.build_url(template, domain)?;
        self.fetch(&url, api_key).await
    }

    fn requires_api_key(&self) -> bool {
        self.config.auth_header.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> GenericHttpConfig {
        GenericHttpConfig {
            base_url: "https://breaches.example.org".into(),
            email_path: "/v1/accounts/{value}".into(),
            domain_path: Some("/v1/domains/{value}".into()),
            auth_header: Some("x-api-key".into()),
            results_pointer: "/data/breaches".into(),
            name_field: "name".into(),
        }
    }

    #[test]
    fn validation_requires_https_and_placeholders() {
        assert!(config().validated().is_ok());
        let mut plain = config();
        plain.base_url = "http://breaches.example.org".into();
        assert!(plain.validated().is_err());
        let mut no_placeholder = config();
        no_placeholder.email_path = "/v1/accounts".into();
        assert!(no_placeholder.validated().is_err());
        let mut with_query = config();
        with_query.base_url = "https://breaches.example.org/?k=1".into();
        assert!(with_query.validated().is_err());
        let mut bad_header = config();
        bad_header.auth_header = Some("x api".into());
        assert!(bad_header.validated().is_err());
    }

    #[test]
    fn parses_nested_listing_with_pointer() {
        let body = br#"{"data":{"breaches":[{"name":"Alpha"},{"name":"Beta"}]}}"#;
        let records = parse_listing(body, &config()).expect("parses");
        assert_eq!(
            records.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["Alpha", "Beta"]
        );
    }

    #[test]
    fn root_array_and_missing_name_are_handled() {
        let mut root = config();
        root.results_pointer = String::new();
        assert_eq!(
            parse_listing(br#"[{"name":"Gamma"}]"#, &root)
                .expect("parses")
                .len(),
            1
        );
        assert!(parse_listing(br#"[{"title":"x"}]"#, &root).is_err());
        assert!(parse_listing(br#"{"not":"array"}"#, &config()).is_err());
    }

    #[test]
    fn url_building_encodes_the_value() {
        let adapter = GenericHttpAdapter {
            label: "t".into(),
            config: config(),
        };
        let url = adapter
            .build_url("/v1/accounts/{value}", "a+b@example.com")
            .expect("url");
        assert_eq!(
            url,
            "https://breaches.example.org/v1/accounts/a%2Bb%40example.com"
        );
    }
}
