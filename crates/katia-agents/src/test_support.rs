//! Test doubles. They exist only in unit tests and are NOT product features:
//! - [`ScriptedProvider`] implements the real `AiProvider` trait and replays scripted replies.
//! - [`ScriptedExecutor`] implements `ToolExecutor` and returns canned outputs, counting calls.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use katia_ai::config::ProviderKind;
use katia_ai::error::AiError;
use katia_ai::provider::{
    AiProvider, ChatRequest, ChatResponse, ProviderCapabilities, TokenUsage, ToolCall,
};
use katia_core::KatiaError;
use katia_core::KatiaResult;
use katia_core::tools::ToolDescriptor;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::executor::ToolExecutor;

/// One scripted reply: text, native tool calls and token usage.
#[derive(Debug, Clone)]
pub enum Reply {
    Text(String),
    Call {
        name: String,
        arguments: Value,
    },
    /// Provider-side failure with this message (retried by the orchestrator).
    ProviderError(String),
    /// Never answers. Used to exercise timeouts and cancellation.
    Hang,
}

pub struct ScriptedProvider {
    capabilities: ProviderCapabilities,
    replies: Mutex<VecDeque<Reply>>,
    /// Every request received, in order. Used to inspect what would leave the machine.
    pub requests: Arc<Mutex<Vec<ChatRequest>>>,
}

impl ScriptedProvider {
    pub fn new(tool_calling: bool, replies: Vec<Reply>) -> Self {
        Self {
            capabilities: ProviderCapabilities {
                streaming: false,
                tool_calling,
                tool_calling_while_streaming: false,
                json_output: false,
                local: true,
            },
            replies: Mutex::new(replies.into()),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait]
impl AiProvider for ScriptedProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Ollama
    }

    fn capabilities(&self) -> ProviderCapabilities {
        self.capabilities
    }

    async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, AiError> {
        if let Ok(mut requests) = self.requests.lock() {
            requests.push(request.clone());
        }
        let reply = self
            .replies
            .lock()
            .map_err(|_| AiError::Provider("guion bloqueado".into()))?
            .pop_front();
        match reply {
            None => Err(AiError::Provider("el guion de pruebas se agotó".into())),
            Some(Reply::ProviderError(message)) => Err(AiError::Provider(message)),
            Some(Reply::Hang) => std::future::pending().await,
            Some(Reply::Text(content)) => Ok(ChatResponse {
                content,
                tool_calls: Vec::new(),
                usage: TokenUsage {
                    input_tokens: Some(10),
                    output_tokens: Some(5),
                },
            }),
            Some(Reply::Call { name, arguments }) => Ok(ChatResponse {
                content: String::new(),
                tool_calls: vec![ToolCall {
                    id: "call_0".into(),
                    name,
                    arguments,
                }],
                usage: TokenUsage {
                    input_tokens: None,
                    output_tokens: None,
                },
            }),
        }
    }

    async fn stream_text(
        &self,
        _request: &ChatRequest,
        _sink: &mpsc::Sender<String>,
    ) -> Result<ChatResponse, AiError> {
        Err(AiError::Config("doble de pruebas sin streaming".into()))
    }

    async fn ping(&self) -> Result<(), AiError> {
        Ok(())
    }
}

/// Executor double: returns `output` for every call and records the tool names it ran.
pub struct ScriptedExecutor {
    pub output: Value,
    pub executed: Mutex<Vec<String>>,
}

impl ScriptedExecutor {
    pub fn new(output: Value) -> Self {
        Self {
            output,
            executed: Mutex::new(Vec::new()),
        }
    }
}

impl ToolExecutor for ScriptedExecutor {
    fn execute(
        &self,
        tool: &ToolDescriptor,
        _arguments: &Value,
        _cancel: &CancellationToken,
    ) -> impl std::future::Future<Output = KatiaResult<Value>> + Send {
        if let Ok(mut executed) = self.executed.lock() {
            executed.push(tool.name.clone());
        }
        let output = self.output.clone();
        async move { Ok::<Value, KatiaError>(output) }
    }
}
