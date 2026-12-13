//! Errors of the AI layer and the connection states shown to the user.
//!
//! Messages never contain API keys, prompts, responses or raw HTTP bodies.

use katia_core::KatiaError;
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum AiError {
    #[error("la IA está desactivada en los ajustes")]
    Disabled,
    #[error("no hay ningún proveedor de IA configurado")]
    NoProvider,
    #[error("el proveedor de IA no existe")]
    ProviderNotFound,
    /// Unreachable, unauthorized or misconfigured (e.g. missing key).
    #[error("proveedor de IA desconectado: {0}")]
    Disconnected(String),
    /// The provider answered, but the payload did not match the expected protocol.
    #[error("respuesta no válida del proveedor de IA")]
    InvalidResponse,
    #[error("tiempo de espera agotado tras {millis} ms")]
    Timeout { millis: u64 },
    /// Provider-side failure (HTTP error status, model error, rate limit).
    #[error("error del proveedor de IA: {0}")]
    Provider(String),
    #[error("petición de IA cancelada")]
    Cancelled,
    #[error("el presupuesto de tokens de la sesión está agotado")]
    BudgetExceeded,
    #[error("se ha alcanzado el límite de iteraciones")]
    IterationLimit,
    #[error("configuración de IA no válida: {0}")]
    Config(String),
    #[error("entrada de IA no válida: {0}")]
    InvalidInput(String),
    #[error("se requiere confirmación explícita antes de enviar datos a un proveedor externo")]
    ConfirmationRequired,
}

/// Connection status reported to the UI. Each state is distinct; none is collapsed into another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    /// Global AI switch is off.
    Disabled,
    /// No provider is configured or selected.
    NoProvider,
    /// The provider cannot be reached, or its credentials are rejected.
    Disconnected,
    /// The provider answered with an unexpected payload.
    InvalidResponse,
    /// The provider did not answer in time.
    Timeout,
    /// The provider returned an error (status, model, rate limit).
    Error,
    /// The last check succeeded.
    Connected,
}

impl AiError {
    /// Maps an error to the connection state it represents.
    pub fn connection_state(&self) -> ConnectionState {
        match self {
            Self::Disabled => ConnectionState::Disabled,
            Self::NoProvider | Self::ProviderNotFound => ConnectionState::NoProvider,
            Self::Disconnected(_) => ConnectionState::Disconnected,
            Self::InvalidResponse => ConnectionState::InvalidResponse,
            Self::Timeout { .. } => ConnectionState::Timeout,
            _ => ConnectionState::Error,
        }
    }
}

impl From<AiError> for KatiaError {
    fn from(error: AiError) -> Self {
        match error {
            AiError::Disabled => KatiaError::PermissionDenied(error.to_string()),
            AiError::NoProvider | AiError::ProviderNotFound => {
                KatiaError::NotFound(error.to_string())
            }
            AiError::Disconnected(_) | AiError::InvalidResponse | AiError::Provider(_) => {
                KatiaError::Unavailable(error.to_string())
            }
            AiError::Timeout { millis } => KatiaError::Timeout { millis },
            AiError::Cancelled => KatiaError::Cancelled,
            AiError::BudgetExceeded | AiError::IterationLimit => {
                KatiaError::PermissionDenied(error.to_string())
            }
            AiError::Config(message) => KatiaError::Config(message),
            AiError::InvalidInput(message) => KatiaError::InvalidInput(message),
            AiError::ConfirmationRequired => {
                KatiaError::ConfirmationRequired("envío a proveedor de IA".to_string())
            }
        }
    }
}
