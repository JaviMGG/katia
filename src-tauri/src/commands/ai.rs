//! AI commands (owned by the ai module). Thin orchestration over `katia-ai`.
//!
//! - API keys go to the OS keyring through `katia_core::secrets` and never reach the frontend.
//! - Nothing is sent to a provider unless AI is enabled, the provider is enabled and, for remote
//!   providers, the user confirmed the transmission preview when required.
//! - Prompts and responses are not persisted; only usage and session metadata are.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use chrono::{DateTime, Utc};
use katia_ai::config::{ProviderConfig, ProviderKind, secret_ref_for, validate_base_url};
use katia_ai::error::{AiError, ConnectionState};
use katia_ai::limits::RunLimits;
use katia_ai::limits::{AiPolicy, TokenBudget};
use katia_ai::provider::TokenUsage;
use katia_ai::provider::{
    AiProvider, ChatRequest, ChatResponse, ProviderCapabilities, build_provider, capabilities_for,
};
use katia_ai::request::{AiRequestInput, TransmissionPreview, ensure_enabled, prepare};
use katia_ai::runner::{chat_with_limits, ping_with_limits, stream_with_limits};
use katia_ai::store::{self, ConversationMeta, UsageEntry, UsageOperation, UsageOutcome};
use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::config::AppSettings;
use katia_core::result::Confidence;
use katia_core::secrets::{OsKeyringStore, Secret, SecretKey, SecretStore};
use katia_core::{KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};
use tauri::State;
use tauri::ipc::Channel;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::state::AppState;

/// Namespace of KATIA entries in the OS keyring (matches the bundle identifier).
const KEYRING_SERVICE: &str = "dev.katia.desktop";
const MAX_LABEL_CHARS: usize = 80;
const MAX_MODEL_CHARS: usize = 128;
const MAX_API_KEY_CHARS: usize = 4096;
const STREAM_BUFFER: usize = 32;

/// Provider configuration as shown to the UI. The key itself is never included.
#[derive(Debug, Serialize)]
pub struct ProviderView {
    pub id: String,
    pub kind: ProviderKind,
    pub label: String,
    pub base_url: String,
    pub model: String,
    pub enabled: bool,
    pub has_api_key: bool,
    pub is_default: bool,
    pub capabilities: ProviderCapabilities,
    pub created_at: DateTime<Utc>,
}

/// Input of the provider form. `api_key` is write-only.
#[derive(Debug, Deserialize)]
pub struct ProviderInput {
    pub id: Option<String>,
    pub kind: ProviderKind,
    pub label: String,
    pub base_url: Option<String>,
    pub model: String,
    pub enabled: bool,
    pub api_key: Option<String>,
    #[serde(default)]
    pub clear_api_key: bool,
}

/// Result of a connectivity check. `usage_limits` is `None` when the provider exposes no usage
/// limits through its API; the UI then shows "no disponible".
#[derive(Debug, Serialize)]
pub struct ConnectionStatus {
    pub provider_id: Option<String>,
    pub state: ConnectionState,
    pub message: String,
    pub checked_at: DateTime<Utc>,
    pub latency_ms: Option<u64>,
    pub usage_limits: Option<String>,
}

/// Answer to a question. Always an interpretation, never a verified detection.
#[derive(Debug, Serialize)]
pub struct AiAnswer {
    pub request_id: String,
    pub provider_id: String,
    pub model: String,
    pub content: String,
    pub confidence: Confidence,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
}

/// Events streamed to the chat while an answer is produced.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AiStreamEvent {
    Started { request_id: String },
    Delta { text: String },
}

type ActiveMap = HashMap<String, CancellationToken>;

/// Cancellation handles of requests in flight. Kept here so `AppState` stays unchanged.
fn active_requests() -> MutexGuard<'static, ActiveMap> {
    static ACTIVE: OnceLock<Mutex<ActiveMap>> = OnceLock::new();
    ACTIVE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn keyring() -> OsKeyringStore {
    OsKeyringStore::new(KEYRING_SERVICE)
}

fn secret_unavailable() -> AiError {
    AiError::Disconnected("el almacén de secretos del sistema no está disponible".into())
}

/// Reads the API key of a configuration. `Ok(None)` when no key is stored.
async fn read_key(config: &ProviderConfig) -> Result<Option<Secret>, AiError> {
    let Some(reference) = config.secret_ref.clone() else {
        return Ok(None);
    };
    tokio::task::spawn_blocking(move || {
        let key = SecretKey::new(&reference)?;
        keyring().load(&key)
    })
    .await
    .map_err(|_| secret_unavailable())?
    .map_err(|_| secret_unavailable())
}

async fn store_key(id: &str, value: String) -> Result<String, AiError> {
    let reference = secret_ref_for(id);
    let stored_ref = reference.clone();
    tokio::task::spawn_blocking(move || {
        let key = SecretKey::new(&stored_ref)?;
        let secret = Secret::new(value)?;
        keyring().store(&key, &secret)
    })
    .await
    .map_err(|_| secret_unavailable())?
    .map_err(|_| secret_unavailable())?;
    Ok(reference)
}

async fn delete_key(reference: String) -> Result<(), AiError> {
    tokio::task::spawn_blocking(move || {
        let key = SecretKey::new(&reference)?;
        keyring().delete(&key)
    })
    .await
    .map_err(|_| secret_unavailable())?
    .map_err(|_| secret_unavailable())
}

fn resolve_provider_id(
    settings: &AppSettings,
    requested: Option<String>,
) -> Result<String, AiError> {
    requested
        .map(|id| id.trim().to_string())
        .filter(|id| !id.is_empty())
        .or_else(|| settings.default_ai_provider.clone())
        .ok_or(AiError::NoProvider)
}

async fn load_enabled_config(state: &AppState, id: &str) -> Result<ProviderConfig, AiError> {
    let config = store::get_provider(state.database.pool(), id)
        .await?
        .ok_or(AiError::ProviderNotFound)?;
    if !config.enabled {
        return Err(AiError::Config("el proveedor está deshabilitado".into()));
    }
    Ok(config)
}

/// Remote providers are network requests: refused while offline mode is on. Local endpoints
/// (loopback, e.g. Ollama) stay available.
fn ensure_network_allowed(settings: &AppSettings, config: &ProviderConfig) -> KatiaResult<()> {
    let local = katia_ai::config::is_loopback_url(&config.base_url);
    if settings.offline_mode && !local {
        return Err(KatiaError::PermissionDenied(
            "el modo sin conexión está activo: los proveedores remotos de IA están bloqueados"
                .into(),
        ));
    }
    Ok(())
}

async fn audit(
    state: &AppState,
    action: &str,
    outcome: AuditOutcome,
    provider_id: &str,
) -> KatiaResult<()> {
    state
        .audit
        .record(
            AuditEvent::new(AuditActor::User, action, outcome)
                .with_target("ai_provider", provider_id),
        )
        .await
}

fn provider_view(config: &ProviderConfig, has_key: bool, default_id: Option<&str>) -> ProviderView {
    let local = katia_ai::config::is_loopback_url(&config.base_url);
    ProviderView {
        id: config.id.clone(),
        kind: config.kind,
        label: config.label.clone(),
        base_url: config.base_url.clone(),
        model: config.model.clone(),
        enabled: config.enabled,
        has_api_key: has_key,
        is_default: default_id == Some(config.id.as_str()),
        capabilities: capabilities_for(config.kind, local),
        created_at: config.created_at,
    }
}

/// Lists configured providers. Only reports whether a key exists.
#[tauri::command]
pub async fn ai_list_providers(state: State<'_, AppState>) -> KatiaResult<Vec<ProviderView>> {
    let configs = store::list_providers(state.database.pool()).await?;
    let default_id = state.settings.read().await.default_ai_provider.clone();
    let mut views = Vec::with_capacity(configs.len());
    for config in &configs {
        // A keyring failure is reported as "no key" rather than failing the whole list.
        let has_key = read_key(config)
            .await
            .map(|key| key.is_some())
            .unwrap_or(false);
        views.push(provider_view(config, has_key, default_id.as_deref()));
    }
    Ok(views)
}

/// Creates or updates a provider. The key is written to the OS keyring only.
#[tauri::command]
pub async fn ai_save_provider(
    state: State<'_, AppState>,
    provider: ProviderInput,
) -> KatiaResult<ProviderView> {
    let pool = state.database.pool();
    let label = provider.label.trim().to_string();
    if label.is_empty() || label.chars().count() > MAX_LABEL_CHARS {
        return Err(KatiaError::InvalidInput(
            "el nombre del proveedor no es válido".into(),
        ));
    }
    let model = provider.model.trim().to_string();
    if model.is_empty() || model.chars().count() > MAX_MODEL_CHARS {
        return Err(KatiaError::InvalidInput("el modelo no es válido".into()));
    }
    let raw_url = provider
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| provider.kind.default_base_url());
    let base_url = validate_base_url(raw_url)?;

    let id = provider
        .id
        .clone()
        .filter(|id| !id.trim().is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let existing = store::get_provider(pool, &id).await?;
    let now = Utc::now();
    let mut secret_ref = existing
        .as_ref()
        .and_then(|config| config.secret_ref.clone());

    if provider.clear_api_key
        && let Some(reference) = secret_ref.take()
    {
        delete_key(reference).await?;
    }
    if let Some(value) = provider
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        if value.chars().count() > MAX_API_KEY_CHARS {
            return Err(KatiaError::InvalidInput(
                "la clave de API es demasiado larga".into(),
            ));
        }
        secret_ref = Some(store_key(&id, value.to_string()).await?);
    }

    let config = ProviderConfig {
        id: id.clone(),
        kind: provider.kind,
        label,
        base_url,
        model,
        enabled: provider.enabled,
        secret_ref,
        created_at: existing.as_ref().map_or(now, |config| config.created_at),
        updated_at: now,
    };
    store::upsert_provider(pool, &config).await?;
    audit(&state, "ai.provider.saved", AuditOutcome::Success, &id).await?;

    let has_key = config.secret_ref.is_some();
    let default_id = state.settings.read().await.default_ai_provider.clone();
    Ok(provider_view(&config, has_key, default_id.as_deref()))
}

/// Deletes a provider, its keyring entry and its default selection.
#[tauri::command]
pub async fn ai_delete_provider(state: State<'_, AppState>, id: String) -> KatiaResult<()> {
    let pool = state.database.pool();
    let config = store::get_provider(pool, &id)
        .await?
        .ok_or(AiError::ProviderNotFound)?;
    if let Some(reference) = config.secret_ref {
        delete_key(reference).await?;
    }
    store::delete_provider(pool, &id).await?;

    let current = state.settings.read().await.clone();
    if current.default_ai_provider.as_deref() == Some(id.as_str()) {
        let mut updated = current;
        updated.default_ai_provider = None;
        let saved = katia_database::settings::save(pool, updated).await?;
        *state.settings.write().await = saved;
    }
    audit(&state, "ai.provider.deleted", AuditOutcome::Success, &id).await
}

/// Selects the default provider, or clears it with `null`.
#[tauri::command]
pub async fn ai_set_default_provider(
    state: State<'_, AppState>,
    id: Option<String>,
) -> KatiaResult<()> {
    let pool = state.database.pool();
    if let Some(provider_id) = id.as_deref() {
        let config = store::get_provider(pool, provider_id)
            .await?
            .ok_or(AiError::ProviderNotFound)?;
        if !config.enabled {
            return Err(KatiaError::Config(
                "un proveedor deshabilitado no puede ser el predeterminado".into(),
            ));
        }
    }
    let mut updated = state.settings.read().await.clone();
    updated.default_ai_provider = id;
    let saved = katia_database::settings::save(pool, updated).await?;
    *state.settings.write().await = saved;
    Ok(())
}

/// Connectivity check. Sends one short fixed message to the provider (remote providers receive it).
#[tauri::command]
pub async fn ai_test_provider(
    state: State<'_, AppState>,
    id: String,
) -> KatiaResult<ConnectionStatus> {
    let settings = state.settings.read().await.clone();
    let checked_at = Utc::now();
    let status =
        |state: ConnectionState, message: String, latency_ms: Option<u64>| ConnectionStatus {
            provider_id: Some(id.clone()),
            state,
            message,
            checked_at,
            latency_ms,
            usage_limits: None,
        };
    if let Err(error) = ensure_enabled(settings.ai_enabled) {
        return Ok(status(error.connection_state(), error.to_string(), None));
    }
    let pool = state.database.pool();
    let config = match store::get_provider(pool, &id).await? {
        Some(config) => config,
        None => {
            return Ok(status(
                ConnectionState::NoProvider,
                AiError::ProviderNotFound.to_string(),
                None,
            ));
        }
    };
    if let Err(error) = ensure_network_allowed(&settings, &config) {
        return Ok(status(
            ConnectionState::Disconnected,
            error.to_string(),
            None,
        ));
    }
    let policy = store::load_policy(pool).await?;
    let started = Instant::now();
    let outcome = async {
        let key = read_key(&config).await?;
        let provider = build_provider(&config, key)?;
        let cancel = CancellationToken::new();
        ping_with_limits(provider.as_ref(), &policy.run_limits(), &cancel).await
    }
    .await;
    let latency = started.elapsed().as_millis() as u64;
    let usage_outcome = outcome_of(&outcome);
    store::record_usage(
        pool,
        &usage_entry(
            &config,
            None,
            UsageOperation::Test,
            usage_outcome,
            TokenUsage::default(),
        ),
    )
    .await?;
    audit(
        &state,
        "ai.provider.tested",
        audit_outcome(usage_outcome),
        &id,
    )
    .await?;
    Ok(match outcome {
        Ok(()) => status(
            ConnectionState::Connected,
            "Conexión correcta".into(),
            Some(latency),
        ),
        Err(error) => status(error.connection_state(), error.to_string(), Some(latency)),
    })
}

#[tauri::command]
pub async fn ai_get_policy(state: State<'_, AppState>) -> KatiaResult<AiPolicy> {
    Ok(store::load_policy(state.database.pool()).await?)
}

#[tauri::command]
pub async fn ai_save_policy(state: State<'_, AppState>, policy: AiPolicy) -> KatiaResult<AiPolicy> {
    let policy = policy.validated()?;
    store::save_policy(state.database.pool(), &policy).await?;
    Ok(policy)
}

/// Builds the exact transmission preview for a question. Sends nothing.
#[tauri::command]
pub async fn ai_preview_request(
    state: State<'_, AppState>,
    input: AiRequestInput,
) -> KatiaResult<TransmissionPreview> {
    let settings = state.settings.read().await.clone();
    ensure_enabled(settings.ai_enabled)?;
    let pool = state.database.pool();
    let provider_id = resolve_provider_id(&settings, input.provider_id.clone())?;
    let config = load_enabled_config(&state, &provider_id).await?;
    let policy = store::load_policy(pool).await?;
    let used = store::conversation_tokens_used(pool, &input.conversation_id).await?;
    let prepared = prepare(
        &input,
        &config,
        &policy,
        settings.confirm_external_transmission,
        settings.redaction_enabled,
        used,
    )?;
    Ok(prepared.preview)
}

/// Sends a question with the chosen results attached. Streams deltas through `on_event`.
#[tauri::command]
pub async fn ai_send_message(
    state: State<'_, AppState>,
    input: AiRequestInput,
    confirmed: bool,
    on_event: Channel<AiStreamEvent>,
) -> KatiaResult<AiAnswer> {
    let settings = state.settings.read().await.clone();
    ensure_enabled(settings.ai_enabled)?;
    let pool = state.database.pool();
    let provider_id = resolve_provider_id(&settings, input.provider_id.clone())?;
    let config = load_enabled_config(&state, &provider_id).await?;
    ensure_network_allowed(&settings, &config)?;
    let policy = store::load_policy(pool).await?;
    let used = store::conversation_tokens_used(pool, &input.conversation_id).await?;
    let prepared = prepare(
        &input,
        &config,
        &policy,
        settings.confirm_external_transmission,
        settings.redaction_enabled,
        used,
    )?;
    if prepared.preview.requires_confirmation && !confirmed {
        return Err(AiError::ConfirmationRequired.into());
    }
    TokenBudget::new(policy.session_token_budget)
        .check(used, prepared.preview.estimated_input_tokens)?;

    let key = read_key(&config).await?;
    let provider = build_provider(&config, key)?;
    let streaming = provider.capabilities().streaming;
    store::touch_conversation(
        pool,
        &input.conversation_id,
        Some(&config.id),
        &config.model,
        input.attachments.len() as u32,
    )
    .await?;

    let request_id = Uuid::new_v4().to_string();
    let token = CancellationToken::new();
    active_requests().insert(request_id.clone(), token.clone());
    let _ = on_event.send(AiStreamEvent::Started {
        request_id: request_id.clone(),
    });

    let limits: RunLimits = policy.run_limits();
    let result = run_request(
        provider.as_ref(),
        &prepared.request,
        &limits,
        &token,
        &on_event,
        streaming,
    )
    .await;
    active_requests().remove(&request_id);

    let operation = if streaming {
        UsageOperation::Stream
    } else {
        UsageOperation::Chat
    };
    let usage_outcome = outcome_of(&result);
    let tokens = result
        .as_ref()
        .map(|response| response.usage)
        .unwrap_or_default();
    store::record_usage(
        pool,
        &usage_entry(
            &config,
            Some(&input.conversation_id),
            operation,
            usage_outcome,
            tokens,
        ),
    )
    .await?;
    audit(
        &state,
        "ai.request",
        audit_outcome(usage_outcome),
        &config.id,
    )
    .await?;

    let response = result?;
    Ok(AiAnswer {
        request_id,
        provider_id: config.id.clone(),
        model: config.model.clone(),
        content: response.content,
        confidence: Confidence::AiInterpretation,
        input_tokens: response.usage.input_tokens,
        output_tokens: response.usage.output_tokens,
        total_tokens: response.usage.total(),
    })
}

/// Cancels a request in flight. Returns false when the id is unknown or already finished.
#[tauri::command]
pub fn ai_cancel_request(request_id: String) -> bool {
    match active_requests().get(&request_id) {
        Some(token) => {
            token.cancel();
            true
        }
        None => false,
    }
}

#[tauri::command]
pub async fn ai_list_usage(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<UsageEntry>> {
    Ok(store::list_usage(state.database.pool(), limit.unwrap_or(100)).await?)
}

#[tauri::command]
pub async fn ai_list_conversations(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<ConversationMeta>> {
    Ok(store::list_conversations(state.database.pool(), limit.unwrap_or(50)).await?)
}

async fn run_request(
    provider: &dyn AiProvider,
    request: &ChatRequest,
    limits: &RunLimits,
    token: &CancellationToken,
    on_event: &Channel<AiStreamEvent>,
    streaming: bool,
) -> Result<ChatResponse, AiError> {
    if !streaming {
        let response = chat_with_limits(provider, request, limits, token).await?;
        let _ = on_event.send(AiStreamEvent::Delta {
            text: response.content.clone(),
        });
        return Ok(response);
    }
    let (sender, mut receiver) = mpsc::channel::<String>(STREAM_BUFFER);
    let forward = async {
        while let Some(text) = receiver.recv().await {
            let _ = on_event.send(AiStreamEvent::Delta { text });
        }
    };
    let call = stream_with_limits(provider, request, limits, token, sender);
    let (result, ()) = tokio::join!(call, forward);
    result
}

fn outcome_of<T>(result: &Result<T, AiError>) -> UsageOutcome {
    match result {
        Ok(_) => UsageOutcome::Success,
        Err(error) => UsageOutcome::from_error(error),
    }
}

fn audit_outcome(outcome: UsageOutcome) -> AuditOutcome {
    match outcome {
        UsageOutcome::Success => AuditOutcome::Success,
        UsageOutcome::Cancelled => AuditOutcome::Cancelled,
        UsageOutcome::Failed | UsageOutcome::Timeout => AuditOutcome::Failed,
    }
}

fn usage_entry(
    config: &ProviderConfig,
    conversation_id: Option<&str>,
    operation: UsageOperation,
    outcome: UsageOutcome,
    tokens: TokenUsage,
) -> UsageEntry {
    UsageEntry {
        id: Uuid::new_v4().to_string(),
        occurred_at: Utc::now(),
        conversation_id: conversation_id.map(str::to_string),
        provider_config_id: Some(config.id.clone()),
        provider_kind: config.kind.as_str().to_string(),
        model: config.model.clone(),
        operation,
        outcome,
        remote: !katia_ai::config::is_loopback_url(&config.base_url),
        input_tokens: tokens.input_tokens,
        output_tokens: tokens.output_tokens,
        total_tokens: tokens.total().unwrap_or(0),
    }
}
