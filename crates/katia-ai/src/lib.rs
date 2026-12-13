//! KATIA AI provider layer (owned by the ai module).
//!
//! - [`provider`]: `AiProvider` trait, capabilities, request/response model and `build_provider`.
//! - [`ollama`], [`openai_compat`]: adapters (Ollama native API; Chat Completions for Qwen, OpenAI
//!   and compatible servers).
//! - [`runner`] and [`limits`]: timeouts, cancellation, token budget and iteration limits.
//! - [`redaction`] and [`request`]: redaction and the exact transmission preview.
//! - [`store`]: persistence of provider configs, usage and conversation metadata.
//!
//! AI output is interpretation only (`katia_core::Confidence::AiInterpretation`). It never replaces
//! technical checks. API keys are read from `katia_core::secrets` and never persisted here.

pub mod config;
pub mod error;
pub mod http;
pub mod limits;
pub mod ollama;
pub mod openai_compat;
pub mod provider;
pub mod redaction;
pub mod request;
pub mod runner;
pub mod store;

#[cfg(test)]
mod adapter_tests;
#[cfg(test)]
mod test_server;

pub use config::{ProviderConfig, ProviderKind};
pub use error::{AiError, ConnectionState};
pub use limits::{AiPolicy, IterationBudget, RunLimits, TokenBudget};
pub use provider::{
    AiProvider, ChatMessage, ChatRequest, ChatResponse, ChatRole, ProviderCapabilities,
};
