//! Error model shared by every KATIA crate.
//!
//! Safety rules for messages:
//! - Never include secret values, API keys, tokens or file contents.
//! - Do not include full filesystem paths; use file names only when strictly needed.
//! - Messages are user-facing (Spanish). The `code` is stable and machine readable.

use serde::Serialize;
use thiserror::Error;

/// Error type used across KATIA.
#[derive(Debug, Error)]
pub enum KatiaError {
    /// The input supplied by the user or a caller is malformed.
    #[error("entrada no válida: {0}")]
    InvalidInput(String),

    /// The operation is not allowed by the permission model or the grants.
    #[error("operación no permitida: {0}")]
    PermissionDenied(String),

    /// The tool requires an explicit confirmation that was not given.
    #[error("la herramienta `{0}` requiere confirmación explícita")]
    ConfirmationRequired(String),

    /// A referenced item does not exist (or the token is unknown/expired).
    #[error("no encontrado: {0}")]
    NotFound(String),

    /// The path is not a regular file, is a symlink, or cannot be validated.
    #[error("la ruta no corresponde a un archivo regular accesible")]
    InvalidPath,

    /// A file exceeds the configured size limit.
    #[error("el archivo supera el tamaño máximo permitido de {max_bytes} bytes")]
    FileTooLarge { max_bytes: u64 },

    /// Persistence failure. The message never contains row values.
    #[error("error de almacenamiento: {0}")]
    Storage(String),

    /// Invalid or inconsistent configuration.
    #[error("error de configuración: {0}")]
    Config(String),

    /// The system secret store is unavailable or failed.
    #[error("error del almacén de secretos del sistema")]
    Secret,

    /// The operation was cancelled by the user or the system.
    #[error("operación cancelada")]
    Cancelled,

    /// The operation exceeded its time budget.
    #[error("tiempo de espera agotado tras {millis} ms")]
    Timeout { millis: u64 },

    /// The external source or engine is unavailable or misconfigured.
    #[error("fuente o motor no disponible: {0}")]
    Unavailable(String),

    /// Filesystem I/O failure. The message is intentionally generic.
    #[error("error de entrada/salida")]
    Io(#[source] std::io::Error),

    /// Unexpected internal failure.
    #[error("error interno: {0}")]
    Internal(String),
}

impl KatiaError {
    /// Stable machine-readable code, used by the frontend to pick a message.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_input",
            Self::PermissionDenied(_) => "permission_denied",
            Self::ConfirmationRequired(_) => "confirmation_required",
            Self::NotFound(_) => "not_found",
            Self::InvalidPath => "invalid_path",
            Self::FileTooLarge { .. } => "file_too_large",
            Self::Storage(_) => "storage",
            Self::Config(_) => "config",
            Self::Secret => "secret",
            Self::Cancelled => "cancelled",
            Self::Timeout { .. } => "timeout",
            Self::Unavailable(_) => "unavailable",
            Self::Io(_) => "io",
            Self::Internal(_) => "internal",
        }
    }
}

impl From<std::io::Error> for KatiaError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Serialized form sent to the frontend when a command fails.
#[derive(Serialize)]
struct ErrorPayload<'a> {
    code: &'a str,
    message: String,
}

impl Serialize for KatiaError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ErrorPayload {
            code: self.code(),
            message: self.to_string(),
        }
        .serialize(serializer)
    }
}

/// Convenience result alias.
pub type KatiaResult<T> = Result<T, KatiaError>;
