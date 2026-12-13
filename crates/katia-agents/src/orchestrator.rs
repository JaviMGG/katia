//! KATIA CORE: the orchestrator and the execution loop of spec section 7.
//!
//! Per role, the loop is: send the request and context (data blocks) to the model, receive one
//! decision, validate it in Rust, execute the authorized tool through [`ToolExecutor`], feed the
//! structured result back as data, and repeat until the role finishes, delegates, or a control
//! limit stops the run. Roles run one after another, never in parallel.
//!
//! Controls: iteration limit (shared by the whole run), per-model-call timeout, per-tool timeout,
//! total run timeout, cancellation, bounded retries of model calls, token budget, bounded refusals,
//! delegation depth, identical-call loop detection, run log and audit events.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use chrono::{DateTime, Utc};
use katia_ai::error::AiError;
use katia_ai::limits::{IterationBudget, RunLimits, TokenBudget, estimate_tokens};
use katia_ai::provider::{AiProvider, ChatMessage, ChatRequest, ChatResponse, ChatRole, ToolSpec};
use katia_ai::redaction::{RedactionOptions, redact};
use katia_ai::runner::chat_with_limits;
use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::jobs::with_timeout;
use katia_core::permissions::{Permission, PermissionSet};
use katia_core::result::Verdict;
use katia_core::tools::ToolRegistry;
use katia_core::{KatiaError, KatiaResult};
use katia_database::executions::{self, ExecutionStatus, ToolExecution};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::executor::ToolExecutor;
use crate::model::{
    AgentEvent, AgentStep, ExecutionMode, MAX_CONFIRMED_TOOLS, MAX_FILE_TOKENS, MAX_REQUEST_CHARS,
    MAX_ROLES, RunReport, RunRequest, RunStatus, StepKind, StepStatus,
};
use crate::prompt;
use crate::protocol::{
    AgentAction, Finish, ProtocolError, action_from_native, action_from_plan, control_tool_specs,
    truncate_chars,
};
use crate::result::{MergeInput, ToolOutcome, build_result, role_label};
use crate::roles::{AgentRole, RUN_GRANTABLE_PERMISSIONS, RoleConfig, parse_role, select_roles};
use crate::store::{self, NewRun, RunEnd};
use crate::validate::{LoopGuard, RunGrants, args_hash, validate_call};

/// Largest tool output accepted from an executor, in bytes of JSON.
pub const MAX_TOOL_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
/// Characters of a finished role's notes passed to the next role or to the parent agent.
const MAX_NOTE_CHARS: usize = 2000;
/// Output tokens assumed when the run sets no cap.
const DEFAULT_OUTPUT_TOKENS: u32 = 1024;

/// Control parameters of a run. Defaults follow spec section 7.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RunConfig {
    /// Per model call: timeout, shared iteration limit and output cap.
    pub limits: RunLimits,
    /// Whole run.
    pub total_timeout: Duration,
    /// Single tool execution.
    pub tool_timeout: Duration,
    /// Token budget of the run (already capped by the caller's policy).
    pub token_budget: u64,
    /// Retries per model call (transient provider errors) and consecutive invalid outputs.
    pub max_retries: u32,
    /// Refused calls and delegations allowed before the run fails.
    pub max_refusals: u32,
    /// Maximum delegation depth below the root role.
    pub max_delegation_depth: u32,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            limits: RunLimits::default(),
            total_timeout: Duration::from_secs(600),
            tool_timeout: Duration::from_secs(120),
            token_budget: katia_ai::limits::DEFAULT_SESSION_TOKEN_BUDGET,
            max_retries: 2,
            max_refusals: 6,
            max_delegation_depth: 2,
        }
    }
}

/// Provider facts for one run. `remote` drives consent, redaction and the log.
#[derive(Debug, Clone)]
pub struct ProviderRef {
    pub config_id: Option<String>,
    pub model: String,
    pub remote: bool,
    /// Applied to every outbound message when the provider is remote.
    pub redaction: Option<RedactionOptions>,
}

/// Runs agents against one provider and one tool registry.
pub struct Orchestrator<'a, E: ToolExecutor, S: AuditSink> {
    pub registry: &'a ToolRegistry,
    pub executor: &'a E,
    pub audit: &'a S,
    pub pool: &'a SqlitePool,
    pub provider: &'a dyn AiProvider,
    pub provider_ref: ProviderRef,
    pub config: RunConfig,
}

/// Why the run (or the current role) stopped early.
#[derive(Debug)]
enum Halt {
    Cancelled,
    Timeout,
    IterationLimit,
    BudgetExceeded,
    RefusalLimit,
    InvalidOutput,
    Failed(KatiaError),
}

impl From<KatiaError> for Halt {
    fn from(error: KatiaError) -> Self {
        match error {
            KatiaError::Cancelled => Self::Cancelled,
            other => Self::Failed(other),
        }
    }
}

impl Halt {
    fn status(&self) -> (RunStatus, String) {
        match self {
            Self::Cancelled => (RunStatus::Cancelled, "cancelled".into()),
            Self::Timeout => (RunStatus::Timeout, "timeout".into()),
            Self::IterationLimit => (RunStatus::IterationLimit, "iteration_limit".into()),
            Self::BudgetExceeded => (RunStatus::BudgetExceeded, "budget_exceeded".into()),
            Self::RefusalLimit => (RunStatus::Failed, "too_many_refusals".into()),
            Self::InvalidOutput => (RunStatus::Failed, "invalid_model_output".into()),
            Self::Failed(error) => (RunStatus::Failed, error.code().to_string()),
        }
    }
}

fn ai_halt(error: AiError) -> Halt {
    match error {
        AiError::Cancelled => Halt::Cancelled,
        AiError::Timeout { .. } => Halt::Timeout,
        AiError::BudgetExceeded => Halt::BudgetExceeded,
        AiError::IterationLimit => Halt::IterationLimit,
        other => Halt::Failed(KatiaError::from(other)),
    }
}

/// Mutable state of one run, shared by the root role and any delegated roles.
struct RunState {
    run_id: Uuid,
    mode: ExecutionMode,
    roles: Vec<AgentRole>,
    grants: RunGrants,
    budget: TokenBudget,
    tokens_used: u64,
    iterations: IterationBudget,
    iterations_used: u32,
    loop_guard: LoopGuard,
    refusals: u32,
    seq: u32,
    cancel: CancellationToken,
    events: Option<UnboundedSender<AgentEvent>>,
    steps: Vec<AgentStep>,
    tool_outcomes: Vec<ToolOutcome>,
    finishes: Vec<(AgentRole, Finish)>,
    notes: Vec<String>,
}

type RoleFuture<'b> = Pin<Box<dyn Future<Output = Result<Finish, Halt>> + Send + 'b>>;

impl<E: ToolExecutor, S: AuditSink> Orchestrator<'_, E, S> {
    /// Executes one request end to end and returns its report. Input errors return `Err` before
    /// any run row is written. Once the run starts, every outcome (including failures) is a report.
    pub async fn run(
        &self,
        run_id: Uuid,
        request: RunRequest,
        cancel: CancellationToken,
        events: Option<UnboundedSender<AgentEvent>>,
    ) -> KatiaResult<RunReport> {
        let text = request.request.trim().to_string();
        validate_input(&request, &text, self.provider_ref.remote)?;

        let roles = if request.roles.is_empty() {
            select_roles(&text, !request.file_tokens.is_empty())
        } else {
            let mut unique = request.roles.clone();
            unique.sort();
            unique.dedup();
            unique
        };
        if roles.is_empty() {
            return Err(KatiaError::InvalidInput(
                "no se pudo elegir un agente para esta solicitud: selecciona uno".to_string(),
            ));
        }

        let mode = if self.provider.capabilities().tool_calling {
            ExecutionMode::ToolCalling
        } else {
            ExecutionMode::JsonPlan
        };
        let mut granted = PermissionSet::agent_read_only();
        for permission in &request.granted_permissions {
            granted.grant(*permission);
        }
        let grants = RunGrants {
            granted,
            file_tokens: request.file_tokens.iter().cloned().collect::<BTreeSet<_>>(),
            confirmed_tools: request
                .confirmed_tools
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>(),
        };
        let budget_limit = request.token_budget.map_or(self.config.token_budget, |b| {
            b.min(self.config.token_budget)
        });

        let started_at = Utc::now();
        let request_sha256 = sha256_text(&text);
        store::insert_run(
            self.pool,
            &NewRun {
                id: run_id,
                mode,
                roles: roles.clone(),
                request_label: format!(
                    "{} caracteres, {} archivos concedidos",
                    text.chars().count(),
                    request.file_tokens.len()
                ),
                request_sha256,
                provider_config_id: self.provider_ref.config_id.clone(),
                model: Some(self.provider_ref.model.clone()),
                remote_provider: self.provider_ref.remote,
                granted_permissions: granted_list(&grants.granted),
                confirmed_tools: request.confirmed_tools.clone(),
                started_at,
            },
        )
        .await?;
        emit(
            &events,
            AgentEvent::RunStarted {
                run_id: run_id.to_string(),
                mode,
                roles: roles.clone(),
            },
        );
        self.audit_run(run_id, "agent.run_started", AuditOutcome::Success, None)
            .await;

        let mut state = RunState {
            run_id,
            mode,
            roles: roles.clone(),
            grants,
            budget: TokenBudget::new(budget_limit),
            tokens_used: 0,
            iterations: IterationBudget::new(self.config.limits.max_iterations),
            iterations_used: 0,
            loop_guard: LoopGuard::new(),
            refusals: 0,
            seq: 0,
            cancel,
            events,
            steps: Vec::new(),
            tool_outcomes: Vec::new(),
            finishes: Vec::new(),
            notes: Vec::new(),
        };

        let outcome =
            tokio::time::timeout(self.config.total_timeout, self.run_all(&mut state, &text)).await;
        let (status, error_code) = match outcome {
            Err(_elapsed) => (RunStatus::Timeout, Some("timeout".to_string())),
            Ok(Ok(())) => (RunStatus::Completed, None),
            Ok(Err(halt)) => {
                let (status, code) = halt.status();
                (status, Some(code))
            }
        };

        let limitations: Vec<String> = error_code
            .iter()
            .map(|code| format!("Código de finalización: {code}."))
            .collect();
        let result = build_result(&MergeInput {
            status,
            requested_roles: &roles,
            finishes: &state.finishes,
            tools: &state.tool_outcomes,
            extra_limitations: &limitations,
        });
        let verdict: Option<Verdict> = Some(result.verdict);
        let risk = Some(result.risk);
        let finished_at = Utc::now();
        store::finish_run(
            self.pool,
            run_id,
            &RunEnd {
                status,
                iterations: state.iterations_used,
                tokens_used: state.tokens_used,
                error_code: error_code.clone(),
                verdict,
                risk,
                result: Some(result.clone()),
                finished_at,
            },
        )
        .await?;
        let audit_outcome = match status {
            RunStatus::Completed => AuditOutcome::Success,
            RunStatus::Cancelled => AuditOutcome::Cancelled,
            _ => AuditOutcome::Failed,
        };
        self.audit_run(
            run_id,
            "agent.run_finished",
            audit_outcome,
            error_code.as_deref(),
        )
        .await;
        emit(
            &state.events,
            AgentEvent::RunFinished {
                run_id: run_id.to_string(),
                status,
            },
        );

        Ok(RunReport {
            run_id: run_id.to_string(),
            status,
            mode,
            roles,
            iterations: state.iterations_used,
            tokens_used: state.tokens_used,
            provider_config_id: self.provider_ref.config_id.clone(),
            model: Some(self.provider_ref.model.clone()),
            remote_provider: self.provider_ref.remote,
            error_code,
            started_at,
            finished_at: Some(finished_at),
            steps: state.steps,
            result: Some(result),
        })
    }

    /// Runs the selected roles one after another. Stops at the first `Halt`.
    async fn run_all(&self, state: &mut RunState, text: &str) -> Result<(), Halt> {
        for role in state.roles.clone() {
            let finish = self
                .role_loop(state, role, text.to_string(), None, 0)
                .await?;
            state.notes.push(note_for(role, &finish));
            state.finishes.push((role, finish));
        }
        Ok(())
    }

    /// The execution loop of one role (spec section 7, steps 1 to 8). Boxed for delegation recursion.
    fn role_loop<'b>(
        &'b self,
        state: &'b mut RunState,
        role: AgentRole,
        request: String,
        delegated: Option<String>,
        depth: u32,
    ) -> RoleFuture<'b> {
        Box::pin(async move {
            let config = role.config();
            let catalog = self.catalog_for(&config);
            let tools: Vec<ToolSpec> = match state.mode {
                ExecutionMode::ToolCalling => {
                    let mut specs = catalog.clone();
                    specs.extend(control_tool_specs());
                    specs
                }
                ExecutionMode::JsonPlan => Vec::new(),
            };
            let system = prompt::system_prompt(&config, state.mode, &catalog);
            let mut messages = vec![
                ChatMessage {
                    role: ChatRole::System,
                    content: system,
                },
                ChatMessage {
                    role: ChatRole::User,
                    content: prompt::initial_message(&request, delegated.as_deref(), &state.notes),
                },
            ];
            let json_output =
                state.mode == ExecutionMode::JsonPlan && self.provider.capabilities().json_output;
            let mut invalid_streak = 0u32;

            loop {
                if state.cancel.is_cancelled() {
                    return Err(Halt::Cancelled);
                }
                state.iterations_used = state.iterations.start_iteration().map_err(ai_halt)?;

                let request_body = ChatRequest {
                    model: self.provider_ref.model.clone(),
                    messages: self.outbound(&messages),
                    tools: tools.clone(),
                    json_output,
                    max_output_tokens: self.config.limits.max_output_tokens,
                };
                let planned = estimate_request(&request_body)
                    + u64::from(
                        self.config
                            .limits
                            .max_output_tokens
                            .unwrap_or(DEFAULT_OUTPUT_TOKENS),
                    );
                state
                    .budget
                    .check(state.tokens_used, planned)
                    .map_err(ai_halt)?;

                let started_at = Utc::now();
                let parsed = match self.call_model(&request_body, &state.cancel).await {
                    Ok(response) => {
                        state.tokens_used = state
                            .tokens_used
                            .saturating_add(response.usage.total().unwrap_or(planned));
                        parse_response(state.mode, &response)
                    }
                    Err(AiError::InvalidResponse) => {
                        state.tokens_used = state.tokens_used.saturating_add(planned);
                        Err(ProtocolError::NotJson)
                    }
                    Err(error) => return Err(ai_halt(error)),
                };

                let action = match parsed {
                    Ok(action) => {
                        invalid_streak = 0;
                        action
                    }
                    Err(error) => {
                        invalid_streak += 1;
                        self.push_step(
                            state,
                            AgentStep {
                                seq: 0,
                                depth,
                                role,
                                kind: StepKind::Error,
                                tool: None,
                                status: StepStatus::Failed,
                                error_code: Some(error.code().to_string()),
                                args_sha256: None,
                                detail: error.hint().to_string(),
                                tool_execution_id: None,
                                started_at,
                                finished_at: Utc::now(),
                            },
                        )
                        .await?;
                        if invalid_streak > self.config.max_retries {
                            return Err(Halt::InvalidOutput);
                        }
                        messages.push(ChatMessage {
                            role: ChatRole::User,
                            content: format!(
                                "KATIA no pudo interpretar tu última respuesta ({}). Responde de nuevo en el formato indicado.",
                                error.hint()
                            ),
                        });
                        continue;
                    }
                };

                match action {
                    AgentAction::Finish(finish) => {
                        self.push_step(
                            state,
                            AgentStep {
                                seq: 0,
                                depth,
                                role,
                                kind: StepKind::Finish,
                                tool: None,
                                status: StepStatus::Ok,
                                error_code: None,
                                args_sha256: None,
                                detail: format!(
                                    "{} hallazgos interpretados",
                                    finish.findings.len()
                                ),
                                tool_execution_id: None,
                                started_at,
                                finished_at: Utc::now(),
                            },
                        )
                        .await?;
                        return Ok(finish);
                    }
                    AgentAction::CallTool { name, arguments } => {
                        messages.push(ChatMessage {
                            role: ChatRole::Assistant,
                            content: format!("Solicité la herramienta `{}`.", short_name(&name)),
                        });
                        let feedback = self
                            .handle_tool_call(state, role, &config, depth, &name, &arguments)
                            .await?;
                        messages.push(ChatMessage {
                            role: ChatRole::User,
                            content: feedback,
                        });
                    }
                    AgentAction::Delegate { role: target, task } => {
                        let feedback = self
                            .handle_delegation(state, role, depth, &target, task, &request)
                            .await?;
                        messages.push(ChatMessage {
                            role: ChatRole::User,
                            content: feedback,
                        });
                    }
                }
            }
        })
    }

    /// Validates and executes one registry tool call. Returns the feedback for the model.
    async fn handle_tool_call(
        &self,
        state: &mut RunState,
        role: AgentRole,
        config: &RoleConfig,
        depth: u32,
        name: &str,
        arguments: &Value,
    ) -> Result<String, Halt> {
        let started_at = Utc::now();
        let hash = args_hash(arguments);
        let tool = short_name(name);
        let registered = self.registry.get(name).is_some();

        // Loop prevention first: repeated identical attempts are refused without validation.
        if !state.loop_guard.allow(name, &hash) {
            return self
                .refuse(
                    state,
                    role,
                    depth,
                    StepKind::ToolCall,
                    Some(&tool),
                    &hash,
                    started_at,
                    "loop_detected",
                    "la misma llamada se repitió demasiadas veces",
                    None,
                )
                .await;
        }

        let call = match validate_call(self.registry, config, &state.grants, name, arguments) {
            Ok(call) => call,
            Err(error) => {
                let execution = if registered {
                    Some(
                        self.record_denied_execution(state, name, error.code())
                            .await?,
                    )
                } else {
                    None
                };
                let detail = error.to_string();
                return self
                    .refuse(
                        state,
                        role,
                        depth,
                        StepKind::ToolCall,
                        Some(&tool),
                        &hash,
                        started_at,
                        error.code(),
                        &detail,
                        execution,
                    )
                    .await;
            }
        };

        let confirmed = state.grants.confirmed_tools.contains(&call.descriptor.name);
        let execution_id = Uuid::new_v4();
        executions::start(
            self.pool,
            &ToolExecution {
                id: execution_id,
                tool: call.descriptor.name.clone(),
                actor: AuditActor::Agent {
                    run_id: state.run_id.to_string(),
                },
                job_id: None,
                confirmed,
                status: ExecutionStatus::Running,
                started_at,
                finished_at: None,
                error_code: None,
            },
        )
        .await?;
        // Mandatory: if the audit trail cannot record the authorization, the tool does not run.
        self.audit_event(
            state.run_id,
            "agent.tool_authorized",
            Some(&call.descriptor.name),
            AuditOutcome::Success,
            Some(&hash),
        )
        .await?;

        let outcome = tokio::select! {
            biased;
            _ = state.cancel.cancelled() => Err(KatiaError::Cancelled),
            result = with_timeout(
                self.config.tool_timeout,
                self.executor.execute(&call.descriptor, &call.arguments, &state.cancel),
            ) => result,
        };
        let finished_at = Utc::now();
        let execution_ref = Some(execution_id.to_string());

        match outcome {
            Ok(value) => {
                let text = serde_json::to_string(&value).unwrap_or_default();
                if text.len() > MAX_TOOL_OUTPUT_BYTES {
                    self.finish_execution(
                        execution_id,
                        ExecutionStatus::Failed,
                        Some("output_too_large"),
                    )
                    .await?;
                    self.push_step(
                        state,
                        tool_step(
                            role,
                            depth,
                            &tool,
                            StepStatus::Failed,
                            Some("output_too_large"),
                            &hash,
                            execution_ref,
                            started_at,
                            finished_at,
                            "salida demasiado grande",
                        ),
                    )
                    .await?;
                    self.audit_event(
                        state.run_id,
                        "agent.tool_executed",
                        Some(&call.descriptor.name),
                        AuditOutcome::Failed,
                        Some("output_too_large"),
                    )
                    .await?;
                    return Ok(prompt::failure_message(&tool, "salida demasiado grande"));
                }
                let summary = value
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(|s| truncate_chars(s, 300))
                    .unwrap_or_else(|| "resultado recibido".to_string());
                self.finish_execution(execution_id, ExecutionStatus::Success, None)
                    .await?;
                self.push_step(
                    state,
                    tool_step(
                        role,
                        depth,
                        &tool,
                        StepStatus::Ok,
                        None,
                        &hash,
                        execution_ref,
                        started_at,
                        finished_at,
                        &summary,
                    ),
                )
                .await?;
                self.audit_event(
                    state.run_id,
                    "agent.tool_executed",
                    Some(&call.descriptor.name),
                    AuditOutcome::Success,
                    None,
                )
                .await?;
                let wrapped = prompt::wrap_tool_result(&tool, &text);
                state.tool_outcomes.push(ToolOutcome {
                    tool: call.descriptor.name.clone(),
                    role,
                    value,
                });
                Ok(wrapped)
            }
            Err(KatiaError::Cancelled) => {
                self.finish_execution(execution_id, ExecutionStatus::Cancelled, Some("cancelled"))
                    .await?;
                self.push_step(
                    state,
                    tool_step(
                        role,
                        depth,
                        &tool,
                        StepStatus::Cancelled,
                        Some("cancelled"),
                        &hash,
                        execution_ref,
                        started_at,
                        finished_at,
                        "cancelada",
                    ),
                )
                .await?;
                self.audit_event(
                    state.run_id,
                    "agent.tool_executed",
                    Some(&call.descriptor.name),
                    AuditOutcome::Cancelled,
                    Some("cancelled"),
                )
                .await?;
                Err(Halt::Cancelled)
            }
            Err(error) => {
                let (step_status, code) = match error {
                    KatiaError::Timeout { .. } => (StepStatus::Timeout, "timeout"),
                    ref other => (StepStatus::Failed, other.code()),
                };
                self.finish_execution(execution_id, ExecutionStatus::Failed, Some(code))
                    .await?;
                self.push_step(
                    state,
                    tool_step(
                        role,
                        depth,
                        &tool,
                        step_status,
                        Some(code),
                        &hash,
                        execution_ref,
                        started_at,
                        finished_at,
                        "sin resultado",
                    ),
                )
                .await?;
                self.audit_event(
                    state.run_id,
                    "agent.tool_executed",
                    Some(&call.descriptor.name),
                    AuditOutcome::Failed,
                    Some(code),
                )
                .await?;
                Ok(prompt::failure_message(&tool, code))
            }
        }
    }

    /// Handles a delegation request. Refusals count toward the refusal limit.
    async fn handle_delegation(
        &self,
        state: &mut RunState,
        role: AgentRole,
        depth: u32,
        target_text: &str,
        task: String,
        request: &str,
    ) -> Result<String, Halt> {
        let started_at = Utc::now();
        let hash = sha256_text(&task);
        let target = parse_role(target_text);
        let refusal = match target {
            None => Some(("unknown_role", "rol desconocido")),
            Some(t) if t == role => {
                Some(("self_delegation", "un agente no puede delegar en sí mismo"))
            }
            Some(_) if depth + 1 > self.config.max_delegation_depth => {
                Some(("delegation_depth", "profundidad de delegación excedida"))
            }
            Some(_) => None,
        };
        if let Some((code, detail)) = refusal {
            return self
                .refuse(
                    state,
                    role,
                    depth,
                    StepKind::Delegation,
                    None,
                    &hash,
                    started_at,
                    code,
                    detail,
                    None,
                )
                .await;
        }
        let Some(target) = target else {
            return Err(Halt::InvalidOutput);
        };

        self.push_step(
            state,
            AgentStep {
                seq: 0,
                depth,
                role,
                kind: StepKind::Delegation,
                tool: None,
                status: StepStatus::Ok,
                error_code: None,
                args_sha256: Some(hash),
                detail: format!("delegando en {}", role_label(target)),
                tool_execution_id: None,
                started_at,
                finished_at: Utc::now(),
            },
        )
        .await?;

        match self
            .role_loop(state, target, request.to_string(), Some(task), depth + 1)
            .await
        {
            Ok(finish) => {
                let note = note_for(target, &finish);
                state.finishes.push((target, finish));
                Ok(note)
            }
            Err(Halt::InvalidOutput) => Ok(prompt::failure_message(
                "katia_delegate",
                "el agente delegado no produjo una respuesta válida",
            )),
            Err(other) => Err(other),
        }
    }

    /// Records a refusal (step, audit, counter) and returns the feedback for the model.
    #[allow(clippy::too_many_arguments)]
    async fn refuse(
        &self,
        state: &mut RunState,
        role: AgentRole,
        depth: u32,
        kind: StepKind,
        tool: Option<&str>,
        hash: &str,
        started_at: DateTime<Utc>,
        code: &str,
        detail: &str,
        execution_id: Option<Uuid>,
    ) -> Result<String, Halt> {
        self.push_step(
            state,
            AgentStep {
                seq: 0,
                depth,
                role,
                kind,
                tool: tool.map(str::to_string),
                status: StepStatus::Refused,
                error_code: Some(code.to_string()),
                args_sha256: Some(hash.to_string()),
                detail: truncate_chars(detail, 300),
                tool_execution_id: execution_id.map(|id| id.to_string()),
                started_at,
                finished_at: Utc::now(),
            },
        )
        .await?;
        self.audit_event(
            state.run_id,
            "agent.tool_refused",
            tool,
            AuditOutcome::Denied,
            Some(code),
        )
        .await?;
        state.refusals += 1;
        if state.refusals > self.config.max_refusals {
            return Err(Halt::RefusalLimit);
        }
        Ok(prompt::refusal_message(code))
    }

    /// Opens and closes a `denied` execution row for a registered tool that was refused.
    async fn record_denied_execution(
        &self,
        state: &RunState,
        name: &str,
        code: &str,
    ) -> Result<Uuid, Halt> {
        let id = Uuid::new_v4();
        executions::start(
            self.pool,
            &ToolExecution {
                id,
                tool: name.to_string(),
                actor: AuditActor::Agent {
                    run_id: state.run_id.to_string(),
                },
                job_id: None,
                confirmed: state.grants.confirmed_tools.contains(name),
                status: ExecutionStatus::Denied,
                started_at: Utc::now(),
                finished_at: None,
                error_code: None,
            },
        )
        .await?;
        executions::complete(self.pool, id, ExecutionStatus::Denied, Some(code)).await?;
        Ok(id)
    }

    async fn finish_execution(
        &self,
        id: Uuid,
        status: ExecutionStatus,
        code: Option<&str>,
    ) -> Result<(), Halt> {
        executions::complete(self.pool, id, status, code).await?;
        Ok(())
    }

    /// Assigns the next sequence number, persists the step, emits it and keeps it in memory.
    async fn push_step(&self, state: &mut RunState, mut step: AgentStep) -> Result<(), Halt> {
        state.seq += 1;
        step.seq = state.seq;
        store::insert_step(self.pool, state.run_id, &step).await?;
        emit(&state.events, AgentEvent::Step { step: step.clone() });
        state.steps.push(step);
        Ok(())
    }

    async fn audit_event(
        &self,
        run_id: Uuid,
        action: &str,
        tool: Option<&str>,
        outcome: AuditOutcome,
        detail: Option<&str>,
    ) -> Result<(), Halt> {
        let mut event = AuditEvent::new(
            AuditActor::Agent {
                run_id: run_id.to_string(),
            },
            action,
            outcome,
        );
        if let Some(tool) = tool {
            event = event.with_tool(tool);
        }
        if let Some(detail) = detail {
            event = event.with_detail(detail);
        }
        self.audit.record(event).await?;
        Ok(())
    }

    /// Run-level audit events. A failure is logged, not fatal: the run outcome is already known.
    async fn audit_run(
        &self,
        run_id: Uuid,
        action: &str,
        outcome: AuditOutcome,
        detail: Option<&str>,
    ) {
        let mut event = AuditEvent::new(
            AuditActor::Agent {
                run_id: run_id.to_string(),
            },
            action,
            outcome,
        )
        .with_target("agent_run", run_id.to_string());
        if let Some(detail) = detail {
            event = event.with_detail(detail);
        }
        if self.audit.record(event).await.is_err() {
            tracing::warn!(
                action,
                "no se pudo registrar el evento de auditoría del agente"
            );
        }
    }

    /// One provider call with bounded retries on transient provider errors.
    async fn call_model(
        &self,
        request: &ChatRequest,
        cancel: &CancellationToken,
    ) -> Result<ChatResponse, AiError> {
        let mut attempt = 0u32;
        loop {
            match chat_with_limits(self.provider, request, &self.config.limits, cancel).await {
                Err(AiError::Provider(_)) if attempt < self.config.max_retries => {
                    attempt += 1;
                    let backoff = Duration::from_millis(250 * u64::from(attempt));
                    tokio::select! {
                        _ = cancel.cancelled() => return Err(AiError::Cancelled),
                        _ = tokio::time::sleep(backoff) => {}
                    }
                }
                other => return other,
            }
        }
    }

    /// Registry tools of a role that are registered in this build, as provider tool specs.
    fn catalog_for(&self, config: &RoleConfig) -> Vec<ToolSpec> {
        config
            .tools
            .iter()
            .filter_map(|name| self.registry.get(name))
            .map(|descriptor| ToolSpec {
                name: descriptor.name.clone(),
                description: descriptor.description.clone(),
                parameters: descriptor.parameters.clone(),
            })
            .collect()
    }

    /// Messages as sent to the provider. Remote providers receive redacted text.
    fn outbound(&self, messages: &[ChatMessage]) -> Vec<ChatMessage> {
        match &self.provider_ref.redaction {
            Some(options) => messages
                .iter()
                .map(|message| ChatMessage {
                    role: message.role,
                    content: redact(&message.content, options).0,
                })
                .collect(),
            None => messages.to_vec(),
        }
    }
}

/// Validates the run input. No I/O.
fn validate_input(request: &RunRequest, text: &str, remote: bool) -> KatiaResult<()> {
    if text.is_empty() {
        return Err(KatiaError::InvalidInput(
            "escribe una solicitud".to_string(),
        ));
    }
    if text.chars().count() > MAX_REQUEST_CHARS {
        return Err(KatiaError::InvalidInput(format!(
            "la solicitud supera los {MAX_REQUEST_CHARS} caracteres"
        )));
    }
    if request.roles.len() > MAX_ROLES {
        return Err(KatiaError::InvalidInput(format!(
            "se pueden elegir hasta {MAX_ROLES} agentes"
        )));
    }
    if request.file_tokens.len() > MAX_FILE_TOKENS {
        return Err(KatiaError::InvalidInput(format!(
            "se pueden usar hasta {MAX_FILE_TOKENS} archivos concedidos"
        )));
    }
    if request.confirmed_tools.len() > MAX_CONFIRMED_TOOLS {
        return Err(KatiaError::InvalidInput(format!(
            "se pueden confirmar hasta {MAX_CONFIRMED_TOOLS} herramientas"
        )));
    }
    for permission in &request.granted_permissions {
        if !RUN_GRANTABLE_PERMISSIONS.contains(permission) {
            return Err(KatiaError::PermissionDenied(format!(
                "el permiso {permission:?} no puede concederse a agentes"
            )));
        }
    }
    if remote && !request.allow_remote_provider {
        return Err(KatiaError::ConfirmationRequired(
            "envío de la ejecución a un proveedor remoto de IA".to_string(),
        ));
    }
    Ok(())
}

/// Parses one model response according to the mode. Only the first native call is used.
fn parse_response(
    mode: ExecutionMode,
    response: &ChatResponse,
) -> Result<AgentAction, ProtocolError> {
    match mode {
        ExecutionMode::ToolCalling => match response.tool_calls.first() {
            Some(call) => action_from_native(&call.name, &call.arguments),
            None => Err(ProtocolError::NoToolCall),
        },
        ExecutionMode::JsonPlan => action_from_plan(&response.content),
    }
}

fn estimate_request(request: &ChatRequest) -> u64 {
    let messages: u64 = request
        .messages
        .iter()
        .map(|message| estimate_tokens(&message.content))
        .sum();
    let tools: u64 = request
        .tools
        .iter()
        .map(|tool| estimate_tokens(&tool.parameters.to_string()))
        .sum();
    messages.saturating_add(tools)
}

fn note_for(role: AgentRole, finish: &Finish) -> String {
    let mut text = format!("[{}] {}", role_label(role), finish.summary);
    for finding in &finish.findings {
        text.push_str(&format!(
            "\n- {} ({:?}): {}",
            finding.title, finding.severity, finding.detail
        ));
    }
    prompt::wrap_data("resultado_agente", &truncate_chars(&text, MAX_NOTE_CHARS))
}

#[allow(clippy::too_many_arguments)]
fn tool_step(
    role: AgentRole,
    depth: u32,
    tool: &str,
    status: StepStatus,
    error_code: Option<&str>,
    hash: &str,
    execution_id: Option<String>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    detail: &str,
) -> AgentStep {
    AgentStep {
        seq: 0,
        depth,
        role,
        kind: StepKind::ToolCall,
        tool: Some(tool.to_string()),
        status,
        error_code: error_code.map(str::to_string),
        args_sha256: Some(hash.to_string()),
        detail: truncate_chars(detail, 300),
        tool_execution_id: execution_id,
        started_at,
        finished_at,
    }
}

/// Tool names are shown and logged only in their safe form (lowercase, digits, underscore).
fn short_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
        .take(64)
        .collect()
}

fn granted_list(set: &PermissionSet) -> Vec<Permission> {
    set.iter().collect()
}

fn sha256_text(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn emit(events: &Option<UnboundedSender<AgentEvent>>, event: AgentEvent) {
    if let Some(sender) = events {
        // A closed receiver means the UI stopped listening; the run continues and is logged.
        let _ = sender.send(event);
    }
}
