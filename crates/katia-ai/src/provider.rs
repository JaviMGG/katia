//! Provider abstraction. Every provider declares its capabilities explicitly; callers must check
//! them instead of assuming that all providers support tool calling, streaming or JSON output.

use serde::Serialize;
use tokio::sync::mpsc;

use crate::config::{ProviderConfig, ProviderKind, is_loopback_url};
use crate::error::AiError;
use crate::http::build_client;
use katia_core::secrets::Secret;

/// What a provider/model combination supports. Verified against the official docs for the
/// built-in kinds; `openai_compatible` is unverified and declares only what is safe to assume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProviderCapabilities {
    /// Text streaming through `stream_text`.
    pub streaming: bool,
    /// Tool/function calling through `chat` (non-streaming path).
    pub tool_calling: bool,
    /// Tool calls delivered while streaming. Not implemented by any built-in provider yet.
    pub tool_calling_while_streaming: bool,
    /// Structured JSON output requested through `ChatRequest::json_output`.
    pub json_output: bool,
    /// The endpoint is on this machine (loopback).
    pub local: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
}

/// A tool the model may call. Execution is never done by the provider layer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    /// JSON Schema of the arguments.
    pub parameters: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChatRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    pub tools: Vec<ToolSpec>,
    pub json_output: bool,
    pub max_output_tokens: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ToolCall {
    /// Provider call id. Ollama does not send one, so the adapter generates a stable one.
    pub id: String,
    pub name: String,
    pub arguments: serde_json::Value,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TokenUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

impl TokenUsage {
    /// Input plus output when both are known; `None` otherwise.
    pub fn total(&self) -> Option<u64> {
        match (self.input_tokens, self.output_tokens) {
            (Some(input), Some(output)) => Some(input.saturating_add(output)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChatResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: TokenUsage,
}

/// Contract implemented by every provider adapter.
#[async_trait::async_trait]
pub trait AiProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;

    fn capabilities(&self) -> ProviderCapabilities;

    /// One complete (non-streaming) completion. Supports tools and JSON output when declared.
    async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, AiError>;

    /// Streams text deltas into `sink` and returns the complete response. Fails with `Config`
    /// when the provider does not declare streaming, or when tools are requested.
    /// Dropping the returned future cancels the HTTP request.
    async fn stream_text(
        &self,
        request: &ChatRequest,
        sink: &mpsc::Sender<String>,
    ) -> Result<ChatResponse, AiError>;

    /// Connectivity check. Uses the cheapest call the provider offers.
    async fn ping(&self) -> Result<(), AiError>;
}

/// Declared capabilities for a provider kind. Used by the UI before a provider is built.
pub fn capabilities_for(kind: ProviderKind, local: bool) -> ProviderCapabilities {
    match kind {
        ProviderKind::Ollama => ProviderCapabilities {
            streaming: true,
            tool_calling: true,
            tool_calling_while_streaming: false,
            json_output: true,
            local,
        },
        ProviderKind::Qwen => ProviderCapabilities {
            streaming: true,
            tool_calling: true,
            tool_calling_while_streaming: false,
            json_output: false,
            local,
        },
        ProviderKind::OpenAi => ProviderCapabilities {
            streaming: true,
            tool_calling: true,
            tool_calling_while_streaming: false,
            json_output: true,
            local,
        },
        // Unverified endpoint: only the common protocol is assumed.
        ProviderKind::OpenAiCompatible => ProviderCapabilities {
            streaming: true,
            tool_calling: false,
            tool_calling_while_streaming: false,
            json_output: false,
            local,
        },
    }
}

/// Builds the adapter for a stored configuration. `api_key` is `None` when the secret is absent.
pub fn build_provider(
    config: &ProviderConfig,
    api_key: Option<Secret>,
) -> Result<Box<dyn AiProvider>, AiError> {
    let client = build_client()?;
    let local = is_loopback_url(&config.base_url);
    match config.kind {
        ProviderKind::Ollama => Ok(Box::new(crate::ollama::OllamaProvider::new(
            client,
            config.base_url.clone(),
            config.model.clone(),
            local,
        ))),
        kind => {
            if kind.requires_api_key() && api_key.is_none() {
                return Err(AiError::Disconnected(
                    "falta la clave de API del proveedor".to_string(),
                ));
            }
            Ok(Box::new(crate::openai_compat::OpenAiCompatProvider::new(
                client,
                kind,
                config.base_url.clone(),
                config.model.clone(),
                api_key,
                local,
            )))
        }
    }
}
