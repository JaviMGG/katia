//! KATIA multi-agent module (`katia-agents`, owned by the agents module).
//!
//! - [`orchestrator`]: KATIA CORE. Runs the spec section 7 loop with all controls.
//! - [`roles`]: the eight specialized roles as configuration (instructions, tools, ceilings).
//! - [`validate`]: Rust validation of every proposed tool call, before any execution.
//! - [`protocol`]: parsing of model output (native tool calls or the JSON plan fallback).
//! - [`prompt`]: prompts; untrusted content is always delimited as data.
//! - [`executor`]: the `ToolExecutor` boundary the integrator wires to the real tool crates.
//! - [`result`]: merges tool results and agent interpretations into one `AnalysisResult`.
//! - [`store`]: run log (`agent_runs`, `agent_steps`).
//!
//! Agent output is interpretation (`Confidence::AiInterpretation`). It never replaces tool results.

pub mod executor;
pub mod model;
pub mod orchestrator;
pub mod prompt;
pub mod protocol;
pub mod result;
pub mod roles;
pub mod store;
pub mod validate;

#[cfg(test)]
mod orchestrator_tests;
#[cfg(test)]
mod test_support;

pub use executor::{ToolExecutor, UnwiredToolExecutor};
pub use model::{
    AgentEvent, AgentStep, ExecutionMode, RunReport, RunRequest, RunStatus, RunSummary, StepKind,
    StepStatus,
};
pub use orchestrator::{Orchestrator, ProviderRef, RunConfig};
pub use roles::{AgentRole, RoleConfig, role_config};
