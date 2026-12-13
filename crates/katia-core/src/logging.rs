//! Structured logging with `tracing`.
//!
//! Filter: `RUST_LOG` if set, otherwise the default passed to [`init_logging`].
//!
//! RULES FOR LOG CALLS (enforced by review, not by the compiler):
//! - Never log file contents, request/response bodies, API keys, tokens or passwords.
//! - Never log full filesystem paths; log stable identifiers or file names only.
//! - Never log raw user input from emails, URLs with query strings, or documents.

use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::error::{KatiaError, KatiaResult};

/// Installs the global subscriber. Fails if one is already installed.
pub fn init_logging(default_filter: &str) -> KatiaResult<()> {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(default_filter))
        .map_err(|_| KatiaError::Config("filtro de logs no válido".to_string()))?;
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().with_target(true))
        .try_init()
        .map_err(|_| KatiaError::Internal("el sistema de logs ya estaba inicializado".to_string()))
}
