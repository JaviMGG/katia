//! Agent commands (owned by the agents module). Thin orchestration over `katia-agents`.
//!
//! - A run needs AI enabled, a configured provider, and (for remote providers) the explicit consent
//!   carried in the input. Offline mode blocks remote providers, as in `commands/ai.rs`.
//! - API keys are read from the OS keyring off the async runtime and never reach the frontend.
//! - Tools run only through `RegistryExecutor` (`src-tauri/src/integration/executor.rs`): it maps
//!   each registry tool to its command and refuses anything outside the registry.
//! - The frontend receives live steps through a `Channel`, and can cancel a run by id.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use katia_agents::model::{
    AgentEvent, ExecutionMode, MAX_REQUEST_CHARS, RunReport, RunRequest, RunSummary,
};
use katia_agents::orchestrator::{Orchestrator, ProviderRef, RunConfig};
use katia_agents::roles::{ALL_ROLES, AgentRole, RUN_GRANTABLE_PERMISSIONS, role_config};
use katia_agents::store;
use katia_ai::config::{ProviderConfig, ProviderKind, is_loopback_url};
use katia_ai::error::AiError;
use katia_ai::limits::{AiPolicy, RunLimits};
use katia_ai::provider::{build_provider, capabilities_for};
use katia_ai::store as ai_store;
use katia_core::config::AppSettings;
use katia_core::permissions::Permission;
use katia_core::secrets::{OsKeyringStore, Secret, SecretKey, SecretStore};
use katia_core::tools::ToolDescriptor;
use katia_core::{KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};
use tauri::ipc::Channel;
use tauri::{AppHandle, State};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::integration::executor::RegistryExecutor;
use crate::state::AppState;

const KEYRING_SERVICE: &str = "dev.katia.desktop";
/// Runs that may execute at the same time.
const MAX_ACTIVE_RUNS: usize = 2;
const DEFAULT_MAX_ITERATIONS: u32 = 8;
const TOTAL_RUN_TIMEOUT: Duration = Duration::from_secs(600);
const TOOL_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RUN_LIMIT: u32 = 200;

/// Input of `agents_start_run`. Field names match the TypeScript type in `types/agents.ts`.
#[derive(Debug, Clone, Deserialize)]
pub struct AgentRunInput {
    pub request: String,
    #[serde(default)]
    pub roles: Vec<AgentRole>,
    #[serde(default)]
    pub file_tokens: Vec<String>,
    #[serde(default)]
    pub granted_permissions: Vec<Permission>,
    #[serde(default)]
    pub confirmed_tools: Vec<String>,
    #[serde(default)]
    pub allow_remote_provider: bool,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub max_iterations: Option<u32>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub token_budget: Option<u64>,
}

/// One tool as seen by the agents UI. Flags come from the registry, never from the model.
#[derive(Debug, Clone, Serialize)]
pub struct ToolInfo {
    pub name: String,
    /// False when the role lists the tool but it is not registered in this build.
    pub registered: bool,
    pub permissions: Vec<Permission>,
    pub needs_internet: bool,
    pub modifies_data: bool,
    pub requires_confirmation: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoleInfo {
    pub id: AgentRole,
    pub label: &'static str,
    pub description: &'static str,
    pub tools: Vec<ToolInfo>,
    pub permission_ceiling: Vec<Permission>,
}

/// Whether a run can start, and with which provider and mode. Reads no key.
#[derive(Debug, Clone, Serialize)]
pub struct AgentsStatus {
    pub ai_enabled: bool,
    pub provider_id: Option<String>,
    pub provider_label: Option<String>,
    pub model: Option<String>,
    pub remote: bool,
    /// Expected mode from the provider kind's declared capabilities.
    pub mode: Option<ExecutionMode>,
    pub runnable: bool,
    pub reason: Option<String>,
    pub run_permissions: Vec<Permission>,
    pub max_file_tokens: usize,
    pub max_request_chars: usize,
}

type ActiveMap = HashMap<String, CancellationToken>;

/// Cancellation handles of runs in flight. Kept here so `AppState` stays unchanged.
fn active_runs() -> MutexGuard<'static, ActiveMap> {
    static ACTIVE: OnceLock<Mutex<ActiveMap>> = OnceLock::new();
    ACTIVE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Removes a run's cancellation handle when the command returns, on every path.
struct RunGuard(String);

impl Drop for RunGuard {
    fn drop(&mut self) {
        active_runs().remove(&self.0);
    }
}

fn keyring() -> OsKeyringStore {
    OsKeyringStore::new(KEYRING_SERVICE)
}

async fn read_key(config: &ProviderConfig) -> KatiaResult<Option<Secret>> {
    let Some(reference) = config.secret_ref.clone() else {
        return Ok(None);
    };
    tokio::task::spawn_blocking(move || {
        let key = SecretKey::new(&reference)?;
        keyring().load(&key)
    })
    .await
    .map_err(|_| KatiaError::Secret)?
}

fn tool_info(name: &str, descriptor: Option<&ToolDescriptor>) -> ToolInfo {
    match descriptor {
        Some(tool) => ToolInfo {
            name: name.to_string(),
            registered: true,
            permissions: tool.permissions.clone(),
            needs_internet: tool.needs_internet,
            modifies_data: tool.modifies_data,
            requires_confirmation: tool.requires_confirmation || tool.transmits_externally(),
        },
        None => ToolInfo {
            name: name.to_string(),
            registered: false,
            permissions: Vec::new(),
            needs_internet: false,
            modifies_data: false,
            requires_confirmation: false,
        },
    }
}

/// The eight roles with their tools and the registry flags of each tool.
#[tauri::command]
pub fn agents_list_roles(state: State<'_, AppState>) -> Vec<RoleInfo> {
    ALL_ROLES
        .iter()
        .map(|role| {
            let config = role_config(*role);
            RoleInfo {
                id: config.role,
                label: config.label,
                description: config.description,
                tools: config
                    .tools
                    .iter()
                    .map(|name| tool_info(name, state.registry.get(name)))
                    .collect(),
                permission_ceiling: config.permission_ceiling.to_vec(),
            }
        })
        .collect()
}

/// Whether a run can start now, and why not. Does not contact any provider or read any key.
#[tauri::command]
pub async fn agents_status(state: State<'_, AppState>) -> KatiaResult<AgentsStatus> {
    let settings = state.settings.read().await.clone();
    let pool = state.database.pool();
    let mut status = AgentsStatus {
        ai_enabled: settings.ai_enabled,
        provider_id: None,
        provider_label: None,
        model: None,
        remote: false,
        mode: None,
        runnable: false,
        reason: None,
        run_permissions: RUN_GRANTABLE_PERMISSIONS.to_vec(),
        max_file_tokens: katia_agents::model::MAX_FILE_TOKENS,
        max_request_chars: MAX_REQUEST_CHARS,
    };
    if !settings.ai_enabled {
        status.reason = Some("La IA está desactivada en los ajustes.".into());
        return Ok(status);
    }
    let Some(id) = settings.default_ai_provider.clone() else {
        status.reason = Some("No hay un proveedor de IA predeterminado.".into());
        return Ok(status);
    };
    let Some(config) = ai_store::get_provider(pool, &id).await? else {
        status.reason = Some("El proveedor predeterminado no existe.".into());
        return Ok(status);
    };
    let remote = !is_loopback_url(&config.base_url);
    status.provider_id = Some(config.id.clone());
    status.provider_label = Some(config.label.clone());
    status.model = Some(config.model.clone());
    status.remote = remote;
    status.mode = Some(mode_for(config.kind, remote));
    if !config.enabled {
        status.reason = Some("El proveedor está deshabilitado.".into());
    } else if settings.offline_mode && remote {
        status.reason = Some("El modo sin conexión bloquea los proveedores remotos.".into());
    } else {
        status.runnable = true;
    }
    Ok(status)
}

fn mode_for(kind: ProviderKind, remote: bool) -> ExecutionMode {
    if capabilities_for(kind, !remote).tool_calling {
        ExecutionMode::ToolCalling
    } else {
        ExecutionMode::JsonPlan
    }
}

/// Starts a run and streams its steps through `on_event` until it ends. Returns the full report.
#[tauri::command]
pub async fn agents_start_run(
    app: AppHandle,
    state: State<'_, AppState>,
    input: AgentRunInput,
    on_event: Channel<AgentEvent>,
) -> KatiaResult<RunReport> {
    let settings: AppSettings = state.settings.read().await.clone();
    if !settings.ai_enabled {
        return Err(KatiaError::PermissionDenied(
            "la IA está desactivada en los ajustes".into(),
        ));
    }
    let pool = state.database.pool();
    let provider_id = input
        .provider_id
        .clone()
        .or_else(|| settings.default_ai_provider.clone())
        .ok_or(AiError::NoProvider)?;
    let config = ai_store::get_provider(pool, &provider_id)
        .await?
        .ok_or(AiError::ProviderNotFound)?;
    if !config.enabled {
        return Err(KatiaError::Config("el proveedor está deshabilitado".into()));
    }
    let remote = !is_loopback_url(&config.base_url);
    if settings.offline_mode && remote {
        return Err(KatiaError::PermissionDenied(
            "el modo sin conexión está activo: los proveedores remotos de IA están bloqueados"
                .into(),
        ));
    }
    let policy: AiPolicy = ai_store::load_policy(pool).await?;
    let limits = RunLimits {
        timeout_secs: input.timeout_secs.unwrap_or(policy.timeout_secs),
        max_iterations: input.max_iterations.unwrap_or(DEFAULT_MAX_ITERATIONS),
        max_output_tokens: None,
    }
    .validated()?;

    let key = read_key(&config).await?;
    let provider = build_provider(&config, key).map_err(KatiaError::from)?;

    let run_id = Uuid::new_v4();
    let token = CancellationToken::new();
    {
        let mut active = active_runs();
        if active.len() >= MAX_ACTIVE_RUNS {
            return Err(KatiaError::Unavailable(
                "ya hay ejecuciones de agentes en curso".into(),
            ));
        }
        active.insert(run_id.to_string(), token.clone());
    }
    let _guard = RunGuard(run_id.to_string());

    let run_config = RunConfig {
        limits,
        total_timeout: TOTAL_RUN_TIMEOUT,
        tool_timeout: TOOL_TIMEOUT,
        token_budget: policy.session_token_budget,
        ..RunConfig::default()
    };
    let provider_ref = ProviderRef {
        config_id: Some(config.id.clone()),
        model: config.model.clone(),
        remote,
        redaction: (remote && settings.redaction_enabled).then_some(policy.redaction),
    };
    let executor = RegistryExecutor::new(app);
    let orchestrator = Orchestrator {
        registry: &state.registry,
        executor: &executor,
        audit: &state.audit,
        pool,
        provider: provider.as_ref(),
        provider_ref,
        config: run_config,
    };
    let request = RunRequest {
        request: input.request,
        roles: input.roles,
        file_tokens: input.file_tokens,
        granted_permissions: input.granted_permissions,
        confirmed_tools: input.confirmed_tools,
        allow_remote_provider: input.allow_remote_provider,
        token_budget: input.token_budget,
    };

    let (sender, mut receiver) = mpsc::unbounded_channel::<AgentEvent>();
    let forward = async {
        while let Some(event) = receiver.recv().await {
            // A closed channel means the window is gone; the run still completes and is logged.
            let _ = on_event.send(event);
        }
    };
    let (outcome, ()) = tokio::join!(
        orchestrator.run(run_id, request, token, Some(sender)),
        forward
    );
    outcome
}

/// Requests cancellation of a run. Returns false when the id is unknown or already finished.
#[tauri::command]
pub fn agents_cancel_run(run_id: String) -> bool {
    match active_runs().get(&run_id) {
        Some(token) => {
            token.cancel();
            true
        }
        None => false,
    }
}

/// Recent runs, newest first.
#[tauri::command]
pub async fn agents_list_runs(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> KatiaResult<Vec<RunSummary>> {
    store::list_runs(
        state.database.pool(),
        limit.unwrap_or(50).min(MAX_RUN_LIMIT),
    )
    .await
}

/// One run with its steps and final result.
#[tauri::command]
pub async fn agents_get_run(state: State<'_, AppState>, run_id: String) -> KatiaResult<RunReport> {
    let id = Uuid::parse_str(&run_id)
        .map_err(|_| KatiaError::InvalidInput("identificador de ejecución no válido".into()))?;
    store::get_run(state.database.pool(), id)
        .await?
        .ok_or_else(|| KatiaError::NotFound("ejecución de agentes".into()))
}
