//! Shared HTTP client and error mapping for provider adapters.
//!
//! The client never follows redirects (an API key must not be forwarded to another host) and
//! has no global request timeout: the runner applies the per-call timeout so streams are not cut
//! in the middle. Response bodies are size-capped.

use std::time::Duration;

use reqwest::StatusCode;

use crate::error::AiError;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum accepted size of a complete (non-streaming) response body.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accumulated text of a streamed response.
pub const MAX_STREAM_BYTES: usize = 4 * 1024 * 1024;

pub fn build_client() -> Result<reqwest::Client, AiError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .map_err(|_| AiError::Config("no se pudo crear el cliente HTTP".into()))
}

/// Maps a transport error. Messages never include the URL or the request.
pub fn map_transport(error: reqwest::Error) -> AiError {
    if error.is_timeout() {
        AiError::Timeout {
            millis: CONNECT_TIMEOUT.as_millis() as u64,
        }
    } else if error.is_connect() {
        AiError::Disconnected("no se pudo conectar con el servidor".into())
    } else if error.is_decode() || error.is_body() {
        AiError::InvalidResponse
    } else {
        AiError::Provider("fallo de red al hablar con el proveedor".into())
    }
}

/// Maps a non-success HTTP status. The response body is intentionally not included.
pub fn map_status(status: StatusCode) -> AiError {
    match status.as_u16() {
        401 | 403 => AiError::Disconnected("clave de API rechazada o sin permiso".into()),
        404 => AiError::Provider("endpoint o modelo no encontrado (HTTP 404)".into()),
        429 => AiError::Provider("límite de uso alcanzado (HTTP 429)".into()),
        code if code >= 500 => AiError::Provider(format!("error del servidor (HTTP {code})")),
        code => AiError::Provider(format!("respuesta HTTP {code}")),
    }
}

/// Reads a complete body with a size cap.
pub async fn read_limited(response: reqwest::Response) -> Result<Vec<u8>, AiError> {
    if let Some(length) = response.content_length()
        && length as usize > MAX_BODY_BYTES
    {
        return Err(AiError::InvalidResponse);
    }
    let bytes = response.bytes().await.map_err(map_transport)?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(AiError::InvalidResponse);
    }
    Ok(bytes.to_vec())
}

/// Parses a JSON body, mapping any failure to `InvalidResponse`.
pub fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, AiError> {
    serde_json::from_slice(bytes).map_err(|_| AiError::InvalidResponse)
}
