//! Provider mapping, invalid responses, timeouts, cancellation and missing-provider behaviour,
//! run against the local HTTP test double.

use std::time::{Duration, Instant};

use katia_core::secrets::Secret;
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::ProviderKind;
use crate::error::{AiError, ConnectionState};
use crate::http::build_client;
use crate::limits::RunLimits;
use crate::ollama::OllamaProvider;
use crate::openai_compat::OpenAiCompatProvider;
use crate::provider::{AiProvider, ChatMessage, ChatRequest, ChatRole, ToolSpec};
use crate::runner::{chat_with_limits, ping_with_limits, stream_with_limits};
use crate::test_server::{Reply, serve};

fn openai_compat(base: &str, kind: ProviderKind, key: Option<&str>) -> OpenAiCompatProvider {
    OpenAiCompatProvider::new(
        build_client().expect("client"),
        kind,
        base.to_string(),
        "model-test".to_string(),
        key.map(|value| Secret::new(value).expect("valid key")),
        true,
    )
}

fn ollama(base: &str) -> OllamaProvider {
    OllamaProvider::new(
        build_client().expect("client"),
        base.to_string(),
        "llama-test".to_string(),
        true,
    )
}

fn request(json_output: bool) -> ChatRequest {
    ChatRequest {
        model: String::new(),
        messages: vec![
            ChatMessage {
                role: ChatRole::System,
                content: "sistema".into(),
            },
            ChatMessage {
                role: ChatRole::User,
                content: "pregunta".into(),
            },
        ],
        tools: Vec::new(),
        json_output,
        max_output_tokens: Some(256),
    }
}

fn limits(timeout_secs: u64) -> RunLimits {
    RunLimits {
        timeout_secs,
        ..RunLimits::default()
    }
}

const COMPLETION: &str = r#"{"id":"x","choices":[{"index":0,"message":{"role":"assistant","content":"Interpretación: enlace sospechoso."},"finish_reason":"stop"}],"usage":{"prompt_tokens":120,"completion_tokens":18,"total_tokens":138}}"#;

#[tokio::test]
async fn openai_chat_maps_request_and_response() {
    let server = serve(vec![Reply::json(COMPLETION)]).await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::OpenAi,
        Some("sk-test-clave-123"),
    );
    let mut req = request(true);
    req.tools = vec![ToolSpec {
        name: "lookup".into(),
        description: "consulta".into(),
        parameters: json!({"type": "object"}),
    }];
    let response = provider.chat(&req).await.expect("chat succeeds");

    assert_eq!(response.content, "Interpretación: enlace sospechoso.");
    assert_eq!(response.usage.input_tokens, Some(120));
    assert_eq!(response.usage.output_tokens, Some(18));
    assert_eq!(response.usage.total(), Some(138));

    let recorded = server.recorded();
    let sent = &recorded[0];
    assert_eq!(sent.method, "POST");
    assert_eq!(sent.path, "/chat/completions");
    assert_eq!(
        sent.header("authorization"),
        Some("Bearer sk-test-clave-123")
    );
    let body: serde_json::Value = serde_json::from_str(&sent.body).expect("json body");
    assert_eq!(body["model"], "model-test");
    assert_eq!(body["stream"], false);
    assert_eq!(body["response_format"]["type"], "json_object");
    assert_eq!(body["tools"][0]["type"], "function");
    assert_eq!(body["tools"][0]["function"]["name"], "lookup");
    assert_eq!(body["tool_choice"], "auto");
    assert_eq!(body["max_completion_tokens"], 256);
}

#[tokio::test]
async fn qwen_does_not_send_json_mode_it_does_not_declare() {
    let server = serve(vec![Reply::json(COMPLETION)]).await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::Qwen,
        Some("sk-qwen-clave-123"),
    );
    provider.chat(&request(true)).await.expect("chat succeeds");
    let body: serde_json::Value = serde_json::from_str(&server.recorded()[0].body).expect("json");
    assert!(body.get("response_format").is_none());
    assert!(body.get("max_completion_tokens").is_none());
    assert_eq!(body["max_tokens"], 256);
    assert!(!provider.capabilities().json_output);
    assert!(provider.capabilities().tool_calling);
    assert!(!provider.capabilities().tool_calling_while_streaming);
}

#[tokio::test]
async fn tool_call_arguments_are_parsed_from_json_text() {
    let body = r#"{"choices":[{"message":{"content":null,"tool_calls":[{"id":"call_9","type":"function","function":{"name":"lookup","arguments":"{\"domain\":\"example.com\"}"}}]}}]}"#;
    let server = serve(vec![Reply::json(body)]).await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::Qwen,
        Some("sk-qwen-clave-123"),
    );
    let response = provider.chat(&request(false)).await.expect("chat succeeds");
    assert_eq!(response.tool_calls.len(), 1);
    assert_eq!(response.tool_calls[0].id, "call_9");
    assert_eq!(response.tool_calls[0].name, "lookup");
    assert_eq!(
        response.tool_calls[0].arguments,
        json!({"domain": "example.com"})
    );
}

#[tokio::test]
async fn invalid_responses_are_reported_as_invalid() {
    let cases = vec![
        Reply::json("esto no es json"),
        Reply::json(r#"{"choices":[]}"#),
        Reply::json(r#"{"choices":[{"message":{"content":""}}]}"#),
        Reply::json(
            r#"{"choices":[{"message":{"content":null,"tool_calls":[{"function":{"name":"x","arguments":"no-json"}}]}}]}"#,
        ),
    ];
    for reply in cases {
        let server = serve(vec![reply]).await;
        let provider = openai_compat(
            &server.base_url,
            ProviderKind::OpenAi,
            Some("sk-test-clave-123"),
        );
        let error = provider.chat(&request(false)).await.expect_err("must fail");
        assert!(matches!(error, AiError::InvalidResponse), "got {error:?}");
        assert_eq!(error.connection_state(), ConnectionState::InvalidResponse);
    }
}

#[tokio::test]
async fn http_errors_map_to_states_without_echoing_the_body() {
    let secret_echo = "sk-test-clave-123 eco-del-servidor";
    let cases = [
        (401, ConnectionState::Disconnected),
        (429, ConnectionState::Error),
        (500, ConnectionState::Error),
    ];
    for (status, expected) in cases {
        let server = serve(vec![Reply::status(status, secret_echo)]).await;
        let provider = openai_compat(
            &server.base_url,
            ProviderKind::OpenAi,
            Some("sk-test-clave-123"),
        );
        let error = provider.chat(&request(false)).await.expect_err("must fail");
        assert_eq!(error.connection_state(), expected, "status {status}");
        let text = error.to_string();
        assert!(!text.contains("sk-test"), "key leaked in error: {text}");
        assert!(
            !text.contains("eco-del-servidor"),
            "body leaked in error: {text}"
        );
    }
}

#[tokio::test]
async fn remote_provider_without_key_is_disconnected_at_build_time() {
    let config = crate::config::ProviderConfig {
        id: "p".into(),
        kind: ProviderKind::Qwen,
        label: "Qwen".into(),
        base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1".into(),
        model: "qwen-plus".into(),
        enabled: true,
        secret_ref: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    let error = crate::provider::build_provider(&config, None)
        .err()
        .expect("missing key");
    assert_eq!(error.connection_state(), ConnectionState::Disconnected);
}

#[tokio::test]
async fn openai_streaming_delivers_deltas_and_usage() {
    let sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"Hola \"}}],\"usage\":null}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"mundo\"}}],\"usage\":null}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2,\"total_tokens\":12}}\n\n",
        "data: [DONE]\n\n",
    );
    let server = serve(vec![Reply::sse(sse)]).await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::OpenAi,
        Some("sk-test-clave-123"),
    );
    let (tx, mut rx) = mpsc::channel(16);
    let collector = tokio::spawn(async move {
        let mut parts = Vec::new();
        while let Some(part) = rx.recv().await {
            parts.push(part);
        }
        parts
    });
    let response = provider
        .stream_text(&request(false), &tx)
        .await
        .expect("stream succeeds");
    drop(tx);
    let parts = collector.await.expect("collector");

    assert_eq!(parts, vec!["Hola ".to_string(), "mundo".to_string()]);
    assert_eq!(response.content, "Hola mundo");
    assert_eq!(response.usage.total(), Some(12));
    let body: serde_json::Value = serde_json::from_str(&server.recorded()[0].body).expect("json");
    assert_eq!(body["stream"], true);
    assert_eq!(body["stream_options"]["include_usage"], true);
}

#[tokio::test]
async fn streaming_with_tools_is_refused_before_any_request() {
    let server = serve(vec![Reply::sse("data: [DONE]\n\n")]).await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::OpenAi,
        Some("sk-test-clave-123"),
    );
    let mut req = request(false);
    req.tools = vec![ToolSpec {
        name: "t".into(),
        description: "d".into(),
        parameters: json!({}),
    }];
    let (tx, _rx) = mpsc::channel(4);
    let error = provider.stream_text(&req, &tx).await.expect_err("refused");
    assert!(matches!(error, AiError::Config(_)));
    assert!(server.recorded().is_empty());
}

#[tokio::test]
async fn empty_stream_is_invalid() {
    let server = serve(vec![Reply::sse("data: [DONE]\n\n")]).await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::OpenAi,
        Some("sk-test-clave-123"),
    );
    let (tx, _rx) = mpsc::channel(4);
    let error = provider
        .stream_text(&request(false), &tx)
        .await
        .expect_err("empty");
    assert!(matches!(error, AiError::InvalidResponse));
}

#[tokio::test]
async fn ollama_chat_maps_format_tools_and_counts() {
    let body = r#"{"model":"llama-test","message":{"role":"assistant","content":"{\"ok\":true}","tool_calls":[{"function":{"name":"lookup","arguments":{"domain":"example.com"}}}]},"done":true,"prompt_eval_count":40,"eval_count":7}"#;
    let server = serve(vec![Reply::json(body)]).await;
    let provider = ollama(&server.base_url);
    let response = provider.chat(&request(true)).await.expect("chat succeeds");

    assert_eq!(response.content, "{\"ok\":true}");
    assert_eq!(
        response.tool_calls[0].arguments,
        json!({"domain": "example.com"})
    );
    assert_eq!(response.tool_calls[0].id, "call_0");
    assert_eq!(response.usage.input_tokens, Some(40));
    assert_eq!(response.usage.output_tokens, Some(7));

    let sent = &server.recorded()[0];
    assert_eq!(sent.path, "/api/chat");
    assert!(
        sent.header("authorization").is_none(),
        "local provider sends no key"
    );
    let parsed: serde_json::Value = serde_json::from_str(&sent.body).expect("json");
    assert_eq!(parsed["stream"], false);
    assert_eq!(parsed["format"], "json");
    assert_eq!(parsed["model"], "llama-test");
}

#[tokio::test]
async fn ollama_streaming_reads_ndjson_until_done() {
    let ndjson = concat!(
        "{\"model\":\"llama-test\",\"message\":{\"role\":\"assistant\",\"content\":\"Hola\"},\"done\":false}\n",
        "{\"model\":\"llama-test\",\"message\":{\"role\":\"assistant\",\"content\":\" equipo\"},\"done\":false}\n",
        "{\"model\":\"llama-test\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"prompt_eval_count\":5,\"eval_count\":3}\n",
    );
    let server = serve(vec![Reply::ndjson(ndjson)]).await;
    let provider = ollama(&server.base_url);
    let (tx, mut rx) = mpsc::channel(16);
    let collector = tokio::spawn(async move {
        let mut parts = Vec::new();
        while let Some(part) = rx.recv().await {
            parts.push(part);
        }
        parts
    });
    let response = provider
        .stream_text(&request(false), &tx)
        .await
        .expect("stream succeeds");
    drop(tx);
    assert_eq!(
        collector.await.expect("collector"),
        vec!["Hola".to_string(), " equipo".to_string()]
    );
    assert_eq!(response.content, "Hola equipo");
    assert_eq!(response.usage.total(), Some(8));
}

#[tokio::test]
async fn ollama_stream_without_done_is_invalid() {
    let ndjson = "{\"message\":{\"content\":\"parcial\"},\"done\":false}\n";
    let server = serve(vec![Reply::ndjson(ndjson)]).await;
    let provider = ollama(&server.base_url);
    let (tx, _rx) = mpsc::channel(4);
    let error = provider
        .stream_text(&request(false), &tx)
        .await
        .expect_err("truncated");
    assert!(matches!(error, AiError::InvalidResponse));
}

#[tokio::test]
async fn ollama_error_line_is_a_provider_error() {
    let server = serve(vec![Reply::ndjson("{\"error\":\"model not found\"}\n")]).await;
    let provider = ollama(&server.base_url);
    let (tx, _rx) = mpsc::channel(4);
    let error = provider
        .stream_text(&request(false), &tx)
        .await
        .expect_err("error line");
    assert!(matches!(error, AiError::Provider(_)));
    assert!(!error.to_string().contains("model not found"));
}

#[tokio::test]
async fn ollama_ping_checks_the_model_is_installed() {
    let tags = r#"{"models":[{"name":"llama-test:latest","model":"llama-test:latest"}]}"#;
    let server = serve(vec![Reply::json(tags)]).await;
    ollama(&server.base_url)
        .ping()
        .await
        .expect("installed model");
    assert_eq!(server.recorded()[0].path, "/api/tags");

    let missing = serve(vec![Reply::json(r#"{"models":[{"name":"otro:1b"}]}"#)]).await;
    let error = ollama(&missing.base_url)
        .ping()
        .await
        .expect_err("missing model");
    assert!(matches!(error, AiError::Provider(_)));

    let broken = serve(vec![Reply::json("no json")]).await;
    let error = ollama(&broken.base_url).ping().await.expect_err("invalid");
    assert_eq!(error.connection_state(), ConnectionState::InvalidResponse);
}

#[tokio::test]
async fn unreachable_server_is_disconnected() {
    // Port 9 (discard) on loopback is normally closed; the connection is refused.
    let provider = ollama("http://127.0.0.1:9");
    let error = provider.ping().await.expect_err("refused");
    assert_eq!(error.connection_state(), ConnectionState::Disconnected);
}

#[tokio::test]
async fn timeout_is_reported_as_timeout_state() {
    let server = serve(vec![
        Reply::json(COMPLETION).delayed(Duration::from_secs(3)),
    ])
    .await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::OpenAi,
        Some("sk-test-clave-123"),
    );
    let token = CancellationToken::new();
    let error = chat_with_limits(&provider, &request(false), &limits(1), &token)
        .await
        .expect_err("must time out");
    assert!(matches!(error, AiError::Timeout { millis: 1000 }));
    assert_eq!(error.connection_state(), ConnectionState::Timeout);
}

#[tokio::test]
async fn cancellation_stops_a_pending_request() {
    let server = serve(vec![
        Reply::json(COMPLETION).delayed(Duration::from_secs(30)),
    ])
    .await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::OpenAi,
        Some("sk-test-clave-123"),
    );
    let token = CancellationToken::new();
    let canceller = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        canceller.cancel();
    });
    let started = Instant::now();
    let error = chat_with_limits(&provider, &request(false), &limits(60), &token)
        .await
        .expect_err("cancelled");
    assert!(matches!(error, AiError::Cancelled));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn cancelled_before_start_never_calls_the_provider() {
    let server = serve(vec![Reply::json(COMPLETION)]).await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::OpenAi,
        Some("sk-test-clave-123"),
    );
    let token = CancellationToken::new();
    token.cancel();
    let (tx, _rx) = mpsc::channel(4);
    let error = stream_with_limits(&provider, &request(false), &limits(60), &token, tx)
        .await
        .expect_err("cancelled");
    assert!(matches!(error, AiError::Cancelled));
}

#[tokio::test]
async fn runner_streams_through_limits() {
    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n";
    let server = serve(vec![Reply::sse(sse)]).await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::OpenAi,
        Some("sk-test-clave-123"),
    );
    let (tx, mut rx) = mpsc::channel(4);
    let token = CancellationToken::new();
    let result = stream_with_limits(&provider, &request(false), &limits(30), &token, tx).await;
    assert_eq!(result.expect("ok").content, "ok");
    assert_eq!(rx.recv().await.as_deref(), Some("ok"));
    assert!(rx.recv().await.is_none(), "sender dropped after completion");
}

#[tokio::test]
async fn ping_with_limits_reports_provider_failure() {
    let server = serve(vec![Reply::status(404, "{}")]).await;
    let provider = openai_compat(
        &server.base_url,
        ProviderKind::Qwen,
        Some("sk-qwen-clave-123"),
    );
    let token = CancellationToken::new();
    let error = ping_with_limits(&provider, &limits(30), &token)
        .await
        .expect_err("404");
    assert_eq!(error.connection_state(), ConnectionState::Error);
}

#[test]
fn no_provider_state_is_distinct() {
    assert_eq!(
        AiError::NoProvider.connection_state(),
        ConnectionState::NoProvider
    );
    assert_eq!(
        AiError::Disabled.connection_state(),
        ConnectionState::Disabled
    );
}
