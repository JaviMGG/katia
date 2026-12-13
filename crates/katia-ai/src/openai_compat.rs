//! Adapter for Chat Completions endpoints: Qwen (Alibaba Cloud DashScope compatible mode),
//! OpenAI and other OpenAI-compatible servers.
//!
//! Endpoint: `POST {base}/chat/completions`, `Authorization: Bearer <key>`.
//! Verified against:
//! - OpenAI Chat Completions reference: `tools`, `tool_choice`, `stream`, `stream_options.include_usage`
//!   (usage chunk before `[DONE]`), `response_format` (`json_object`, `json_schema`), usage fields.
//! - Alibaba Cloud Model Studio, OpenAI compatibility page: same endpoint and bearer auth,
//!   `tools` (function only), `stream`, `stream_options.include_usage`. Tools cannot be combined
//!   with `stream=true`. `response_format` is not documented, so Qwen declares no JSON output.

use futures_util::StreamExt;
use katia_core::secrets::Secret;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::config::ProviderKind;
use crate::error::AiError;
use crate::http::{MAX_STREAM_BYTES, map_status, map_transport, parse_json, read_limited};
use crate::provider::{
    AiProvider, ChatMessage, ChatRequest, ChatResponse, ProviderCapabilities, TokenUsage, ToolCall,
};

pub struct OpenAiCompatProvider {
    client: reqwest::Client,
    kind: ProviderKind,
    base_url: String,
    model: String,
    api_key: Option<Secret>,
    local: bool,
}

impl OpenAiCompatProvider {
    pub fn new(
        client: reqwest::Client,
        kind: ProviderKind,
        base_url: String,
        model: String,
        api_key: Option<Secret>,
        local: bool,
    ) -> Self {
        Self {
            client,
            kind,
            base_url,
            model,
            api_key,
            local,
        }
    }

    fn endpoint(&self) -> String {
        format!("{}/chat/completions", self.base_url)
    }

    fn request_builder(&self, body: &Value) -> reqwest::RequestBuilder {
        let builder = self.client.post(self.endpoint()).json(body);
        match &self.api_key {
            Some(key) => builder.bearer_auth(key.expose()),
            None => builder,
        }
    }

    /// Builds the JSON body. `model` in the request overrides the configured model when non-empty.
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
        if stream {
            body["stream_options"] = json!({ "include_usage": true });
        }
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
            body["tool_choice"] = json!("auto");
        }
        if request.json_output && self.capabilities().json_output {
            body["response_format"] = json!({ "type": "json_object" });
        }
        if let Some(max) = request.max_output_tokens {
            // OpenAI's newer models reject `max_tokens`; other compatible servers use it.
            let key = if self.kind == ProviderKind::OpenAi {
                "max_completion_tokens"
            } else {
                "max_tokens"
            };
            body[key] = json!(max);
        }
        body
    }
}

fn message_json(message: &ChatMessage) -> Value {
    let role = match message.role {
        crate::provider::ChatRole::System => "system",
        crate::provider::ChatRole::User => "user",
        crate::provider::ChatRole::Assistant => "assistant",
        crate::provider::ChatRole::Tool => "tool",
    };
    json!({ "role": role, "content": message.content })
}

#[derive(Deserialize)]
struct CompletionBody {
    choices: Vec<CompletionChoice>,
    usage: Option<UsageBody>,
}

#[derive(Deserialize)]
struct CompletionChoice {
    message: CompletionMessage,
}

#[derive(Deserialize)]
struct CompletionMessage {
    content: Option<String>,
    tool_calls: Option<Vec<WireToolCall>>,
}

#[derive(Deserialize)]
struct WireToolCall {
    id: Option<String>,
    function: WireFunction,
}

#[derive(Deserialize)]
struct WireFunction {
    name: String,
    /// JSON text produced by the model.
    arguments: String,
}

#[derive(Deserialize)]
struct UsageBody {
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
}

#[derive(Deserialize)]
struct StreamChunk {
    choices: Option<Vec<StreamChoice>>,
    usage: Option<UsageBody>,
}

#[derive(Deserialize)]
struct StreamChoice {
    delta: Option<StreamDelta>,
}

#[derive(Deserialize)]
struct StreamDelta {
    content: Option<String>,
}

fn parse_completion(bytes: &[u8]) -> Result<ChatResponse, AiError> {
    let body: CompletionBody = parse_json(bytes)?;
    let choice = body
        .choices
        .into_iter()
        .next()
        .ok_or(AiError::InvalidResponse)?;
    let mut tool_calls = Vec::new();
    for (index, call) in choice
        .message
        .tool_calls
        .unwrap_or_default()
        .into_iter()
        .enumerate()
    {
        let arguments: Value =
            serde_json::from_str(&call.function.arguments).map_err(|_| AiError::InvalidResponse)?;
        tool_calls.push(ToolCall {
            id: call.id.unwrap_or_else(|| format!("call_{index}")),
            name: call.function.name,
            arguments,
        });
    }
    let content = choice.message.content.unwrap_or_default();
    if content.is_empty() && tool_calls.is_empty() {
        return Err(AiError::InvalidResponse);
    }
    Ok(ChatResponse {
        content,
        tool_calls,
        usage: usage_from(body.usage),
    })
}

fn usage_from(usage: Option<UsageBody>) -> TokenUsage {
    match usage {
        Some(u) => TokenUsage {
            input_tokens: u.prompt_tokens,
            output_tokens: u.completion_tokens,
        },
        None => TokenUsage::default(),
    }
}

#[async_trait::async_trait]
impl AiProvider for OpenAiCompatProvider {
    fn kind(&self) -> ProviderKind {
        self.kind
    }

    fn capabilities(&self) -> ProviderCapabilities {
        crate::provider::capabilities_for(self.kind, self.local)
    }

    async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, AiError> {
        let response = self
            .request_builder(&self.body(request, false))
            .send()
            .await
            .map_err(map_transport)?;
        if !response.status().is_success() {
            return Err(map_status(response.status()));
        }
        let bytes = read_limited(response).await?;
        parse_completion(&bytes)
    }

    async fn stream_text(
        &self,
        request: &ChatRequest,
        sink: &mpsc::Sender<String>,
    ) -> Result<ChatResponse, AiError> {
        if !self.capabilities().streaming {
            return Err(AiError::Config("el proveedor no admite streaming".into()));
        }
        if !request.tools.is_empty() {
            return Err(AiError::Config(
                "las herramientas no se pueden usar en modo streaming con este proveedor".into(),
            ));
        }
        let response = self
            .request_builder(&self.body(request, true))
            .send()
            .await
            .map_err(map_transport)?;
        if !response.status().is_success() {
            return Err(map_status(response.status()));
        }

        let mut content = String::new();
        let mut usage = TokenUsage::default();
        let mut pending: Vec<u8> = Vec::new();
        let mut stream = response.bytes_stream();
        'outer: while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(map_transport)?;
            pending.extend_from_slice(&chunk);
            while let Some(position) = pending.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = pending.drain(..=position).collect();
                let line = String::from_utf8_lossy(&line);
                let line = line.trim();
                let Some(data) = line.strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data == "[DONE]" {
                    break 'outer;
                }
                let parsed: StreamChunk =
                    serde_json::from_str(data).map_err(|_| AiError::InvalidResponse)?;
                if let Some(text) = parsed
                    .choices
                    .and_then(|choices| choices.into_iter().next())
                    .and_then(|choice| choice.delta)
                    .and_then(|delta| delta.content)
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
                if parsed.usage.is_some() {
                    usage = usage_from(parsed.usage);
                }
            }
        }
        // A stream that ends without [DONE] is accepted only if it produced text.
        if content.is_empty() {
            return Err(AiError::InvalidResponse);
        }
        Ok(ChatResponse {
            content,
            tool_calls: Vec::new(),
            usage,
        })
    }

    async fn ping(&self) -> Result<(), AiError> {
        let request = ChatRequest {
            model: self.model.clone(),
            messages: vec![ChatMessage {
                role: crate::provider::ChatRole::User,
                content: "Responde solo con la palabra: ok".to_string(),
            }],
            tools: Vec::new(),
            json_output: false,
            max_output_tokens: None,
        };
        self.chat(&request).await.map(|_| ())
    }
}
