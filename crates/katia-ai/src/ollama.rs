//! Adapter for Ollama's native API (local by default, `http://localhost:11434`).
//!
//! Verified against the Ollama API reference (`docs/api.md`):
//! - `POST /api/chat`: `model`, `messages`, `tools`, `format` (`"json"` or a schema), `options`,
//!   `stream` (defaults to true; NDJSON, one JSON object per line, last one has `done: true` with
//!   `prompt_eval_count` and `eval_count`).
//!
//! - `GET /api/tags`: `{ "models": [{ "name": ... }] }`, used as the connectivity check.
//! - Tool calls arrive in `message.tool_calls[].function` with `arguments` as a JSON object and no id.
//!
//! Tool calls while streaming are not parsed here, so `tool_calling_while_streaming` is false.

use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::config::ProviderKind;
use crate::error::AiError;
use crate::http::{MAX_STREAM_BYTES, map_status, map_transport, parse_json, read_limited};
use crate::provider::{
    AiProvider, ChatMessage, ChatRequest, ChatResponse, ChatRole, ProviderCapabilities, TokenUsage,
    ToolCall,
};

pub struct OllamaProvider {
    client: reqwest::Client,
    base_url: String,
    model: String,
    local: bool,
}

impl OllamaProvider {
    pub fn new(client: reqwest::Client, base_url: String, model: String, local: bool) -> Self {
        Self {
            client,
            base_url,
            model,
            local,
        }
    }

    fn body(&self, request: &ChatRequest, stream: bool) -> Value {
        let model = if request.model.is_empty() {
            self.model.as_str()
        } else {
            request.model.as_str()
        };
        let messages: Vec<Value> = request.messages.iter().map(message_json).collect();
        let mut body = json!({
            "model": model,
            "messages": messages,
            "stream": stream,
        });
        if !request.tools.is_empty() {
            body["tools"] = Value::Array(
                request
                    .tools
                    .iter()
                    .map(|tool| {
                        json!({
                            "type": "function",
                            "function": {
                                "name": tool.name,
                                "description": tool.description,
                                "parameters": tool.parameters,
                            }
                        })
                    })
                    .collect(),
            );
        }
        if request.json_output {
            body["format"] = json!("json");
        }
        if let Some(max) = request.max_output_tokens {
            body["options"] = json!({ "num_predict": max });
        }
        body
    }
}

fn message_json(message: &ChatMessage) -> Value {
    let role = match message.role {
        ChatRole::System => "system",
        ChatRole::User => "user",
        ChatRole::Assistant => "assistant",
        ChatRole::Tool => "tool",
    };
    json!({ "role": role, "content": message.content })
}

#[derive(Deserialize)]
struct ChatBody {
    message: Option<WireMessage>,
    done: Option<bool>,
    error: Option<String>,
    prompt_eval_count: Option<u64>,
    eval_count: Option<u64>,
}

#[derive(Deserialize)]
struct WireMessage {
    content: Option<String>,
    tool_calls: Option<Vec<WireToolCall>>,
}

#[derive(Deserialize)]
struct WireToolCall {
    function: WireFunction,
}

#[derive(Deserialize)]
struct WireFunction {
    name: String,
    arguments: Value,
}

#[derive(Deserialize)]
struct TagsBody {
    models: Vec<TagModel>,
}

#[derive(Deserialize)]
struct TagModel {
    name: String,
    model: Option<String>,
}

/// Ollama reports names with a tag; a configured name without tag means `:latest`.
fn model_matches(installed: &str, configured: &str) -> bool {
    installed == configured || installed == format!("{configured}:latest")
}

fn usage_of(body: &ChatBody) -> TokenUsage {
    TokenUsage {
        input_tokens: body.prompt_eval_count,
        output_tokens: body.eval_count,
    }
}

fn parse_chat(bytes: &[u8]) -> Result<ChatResponse, AiError> {
    let body: ChatBody = parse_json(bytes)?;
    if body.error.is_some() {
        return Err(AiError::Provider(
            "el servidor local devolvió un error".into(),
        ));
    }
    let usage = usage_of(&body);
    let message = body.message.ok_or(AiError::InvalidResponse)?;
    let tool_calls: Vec<ToolCall> = message
        .tool_calls
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .map(|(index, call)| ToolCall {
            id: format!("call_{index}"),
            name: call.function.name,
            arguments: call.function.arguments,
        })
        .collect();
    let content = message.content.unwrap_or_default();
    if content.is_empty() && tool_calls.is_empty() {
        return Err(AiError::InvalidResponse);
    }
    Ok(ChatResponse {
        content,
        tool_calls,
        usage,
    })
}

#[async_trait::async_trait]
impl AiProvider for OllamaProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Ollama
    }

    fn capabilities(&self) -> ProviderCapabilities {
        crate::provider::capabilities_for(ProviderKind::Ollama, self.local)
    }

    async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, AiError> {
        let response = self
            .client
            .post(format!("{}/api/chat", self.base_url))
            .json(&self.body(request, false))
            .send()
            .await
            .map_err(map_transport)?;
        if !response.status().is_success() {
            return Err(map_status(response.status()));
        }
        let bytes = read_limited(response).await?;
        parse_chat(&bytes)
    }

    async fn stream_text(
        &self,
        request: &ChatRequest,
        sink: &mpsc::Sender<String>,
    ) -> Result<ChatResponse, AiError> {
        if !request.tools.is_empty() {
            return Err(AiError::Config(
                "las herramientas no se usan en modo streaming con este proveedor".into(),
            ));
        }
        let response = self
            .client
            .post(format!("{}/api/chat", self.base_url))
            .json(&self.body(request, true))
            .send()
            .await
            .map_err(map_transport)?;
        if !response.status().is_success() {
            return Err(map_status(response.status()));
        }

        let mut content = String::new();
        let mut usage = TokenUsage::default();
        let mut pending: Vec<u8> = Vec::new();
        let mut done = false;
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(map_transport)?;
            pending.extend_from_slice(&chunk);
            while let Some(position) = pending.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = pending.drain(..=position).collect();
                let line = line.trim_ascii();
                if line.is_empty() {
                    continue;
                }
                let parsed: ChatBody = parse_json(line)?;
                if parsed.error.is_some() {
                    return Err(AiError::Provider(
                        "el servidor local devolvió un error".into(),
                    ));
                }
                if let Some(text) = parsed
                    .message
                    .as_ref()
                    .and_then(|message| message.content.clone())
                    .filter(|text| !text.is_empty())
                {
                    if content.len() + text.len() > MAX_STREAM_BYTES {
                        return Err(AiError::InvalidResponse);
                    }
                    content.push_str(&text);
                    if sink.send(text).await.is_err() {
                        return Err(AiError::Cancelled);
                    }
                }
                if parsed.eval_count.is_some() || parsed.prompt_eval_count.is_some() {
                    usage = usage_of(&parsed);
                }
                if parsed.done == Some(true) {
                    done = true;
                }
            }
        }
        if !done || content.is_empty() {
            return Err(AiError::InvalidResponse);
        }
        Ok(ChatResponse {
            content,
            tool_calls: Vec::new(),
            usage,
        })
    }

    async fn ping(&self) -> Result<(), AiError> {
        let response = self
            .client
            .get(format!("{}/api/tags", self.base_url))
            .send()
            .await
            .map_err(map_transport)?;
        if !response.status().is_success() {
            return Err(map_status(response.status()));
        }
        let bytes = read_limited(response).await?;
        let tags: TagsBody = parse_json(&bytes)?;
        let installed = tags.models.iter().any(|model| {
            model_matches(&model.name, &self.model)
                || model
                    .model
                    .as_deref()
                    .is_some_and(|name| model_matches(name, &self.model))
        });
        if installed {
            Ok(())
        } else {
            Err(AiError::Provider(
                "el modelo configurado no está descargado en Ollama".into(),
            ))
        }
    }
}
