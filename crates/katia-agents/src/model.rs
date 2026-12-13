//! Public data model of the agents module: requests, steps, reports and streamed events.
//! Serialized as snake_case. Mirrored manually in `frontend/src/types/agents.ts`.

use chrono::{DateTime, Utc};
use katia_core::permissions::Permission;
use katia_core::result::{AnalysisResult, RiskLevel, Verdict};
use serde::{Deserialize, Serialize};

use crate::roles::AgentRole;

/// Maximum length of the request text, in characters.
pub const MAX_REQUEST_CHARS: usize = 8000;
/// Maximum number of granted files per run.
pub const MAX_FILE_TOKENS: usize = 5;
/// Maximum number of confirmed tool names per run.
pub const MAX_CONFIRMED_TOOLS: usize = 16;
/// Maximum number of roles selected manually.
pub const MAX_ROLES: usize = 3;

/// How the model expresses its decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Native tool calling of the provider (`ProviderCapabilities::tool_calling`).
    ToolCalling,
    /// Fallback: the model returns one JSON plan in its text, validated by Rust.
    JsonPlan,
}

/// Final state of a run. Every state is distinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Completed,
    Cancelled,
    Failed,
    IterationLimit,
    Timeout,
    BudgetExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    /// The model produced a decision (call, delegation or finish).
    Decision,
    /// A registry tool call (executed, failed or refused).
    ToolCall,
    /// A delegation to another role.
    Delegation,
    /// A role finished with its interpretation.
    Finish,
    /// A model output or call that was rejected.
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Ok,
    Refused,
    Failed,
    Cancelled,
    Timeout,
}

/// One entry of the run log. Never contains tool arguments, only their hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentStep {
    pub seq: u32,
    pub depth: u32,
    pub role: AgentRole,
    pub kind: StepKind,
    pub tool: Option<String>,
    pub status: StepStatus,
    pub error_code: Option<String>,
    pub args_sha256: Option<String>,
    pub detail: String,
    pub tool_execution_id: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

/// Input of a run as received from the UI. The request text is untrusted data.
#[derive(Debug, Clone, Deserialize)]
pub struct RunRequest {
    pub request: String,
    /// Roles chosen by the user. Empty means automatic selection.
    #[serde(default)]
    pub roles: Vec<AgentRole>,
    /// Grant tokens from `pick_file`. Tools may only use these.
    #[serde(default)]
    pub file_tokens: Vec<String>,
    /// Extra permissions for this run only. Added to the read-only defaults.
    #[serde(default)]
    pub granted_permissions: Vec<Permission>,
    /// Tools whose confirmation the user gave for this run.
    #[serde(default)]
    pub confirmed_tools: Vec<String>,
    /// Explicit consent to send run content to a remote AI provider. Local providers ignore it.
    #[serde(default)]
    pub allow_remote_provider: bool,
    /// Optional token budget for this run; capped by the policy.
    #[serde(default)]
    pub token_budget: Option<u64>,
}

/// Complete outcome of a run. Also the shape returned when a finished run is read back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunReport {
    pub run_id: String,
    pub status: RunStatus,
    pub mode: ExecutionMode,
    pub roles: Vec<AgentRole>,
    pub iterations: u32,
    pub tokens_used: u64,
    pub provider_config_id: Option<String>,
    pub model: Option<String>,
    pub remote_provider: bool,
    pub error_code: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub steps: Vec<AgentStep>,
    pub result: Option<AnalysisResult>,
}

/// Compact row for the run log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    pub run_id: String,
    pub status: RunStatus,
    pub mode: ExecutionMode,
    pub roles: Vec<AgentRole>,
    pub request_label: String,
    pub iterations: u32,
    pub tokens_used: u64,
    pub verdict: Option<Verdict>,
    pub risk: Option<RiskLevel>,
    pub error_code: Option<String>,
    pub model: Option<String>,
    pub remote_provider: bool,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// Events streamed to the UI while a run executes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEvent {
    RunStarted {
        run_id: String,
        mode: ExecutionMode,
        roles: Vec<AgentRole>,
    },
    Step {
        step: AgentStep,
    },
    RunFinished {
        run_id: String,
        status: RunStatus,
    },
}

impl RunStatus {
    /// Stable text stored in `agent_runs.status`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::IterationLimit => "iteration_limit",
            Self::Timeout => "timeout",
            Self::BudgetExceeded => "budget_exceeded",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "running" => Self::Running,
            "completed" => Self::Completed,
            "cancelled" => Self::Cancelled,
            "failed" => Self::Failed,
            "iteration_limit" => Self::IterationLimit,
            "timeout" => Self::Timeout,
            "budget_exceeded" => Self::BudgetExceeded,
            _ => return None,
        })
    }
}

impl ExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolCalling => "tool_calling",
            Self::JsonPlan => "json_plan",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "tool_calling" => Some(Self::ToolCalling),
            "json_plan" => Some(Self::JsonPlan),
            _ => None,
        }
    }
}

impl StepKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::ToolCall => "tool_call",
            Self::Delegation => "delegation",
            Self::Finish => "finish",
            Self::Error => "error",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "decision" => Self::Decision,
            "tool_call" => Self::ToolCall,
            "delegation" => Self::Delegation,
            "finish" => Self::Finish,
            "error" => Self::Error,
            _ => return None,
        })
    }
}

impl StepStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "ok" => Self::Ok,
            "refused" => Self::Refused,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            "timeout" => Self::Timeout,
            _ => return None,
        })
    }
}

/// Maps a risk level to a rank so the maximum can be taken.
pub fn risk_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Unknown => 0,
        RiskLevel::Low => 1,
        RiskLevel::Medium => 2,
        RiskLevel::High => 3,
        RiskLevel::Critical => 4,
    }
}
