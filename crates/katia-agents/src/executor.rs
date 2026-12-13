//! Tool execution boundary. The orchestrator never calls a tool crate directly: it hands a
//! validated call to a [`ToolExecutor`], which the integrator wires to the real tool services
//! (the same functions the Tauri commands use, including file grants and history).

use std::future::Future;

use katia_core::tools::ToolDescriptor;
use katia_core::{KatiaError, KatiaResult};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

/// Runs one authorized tool. Only called with a `ValidatedCall`'s descriptor and arguments.
/// Must honour `cancel`. The orchestrator applies the per-tool timeout around this call.
pub trait ToolExecutor: Send + Sync {
    /// Returns the tool output as JSON. An `AnalysisResult` is expected; other shapes are
    /// recorded as limitations and excluded from the verdict.
    fn execute(
        &self,
        tool: &ToolDescriptor,
        arguments: &Value,
        cancel: &CancellationToken,
    ) -> impl Future<Output = KatiaResult<Value>> + Send;
}

/// Executor used while no tool is connected to the registry. Every call fails with
/// `Unavailable`; nothing is simulated.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnwiredToolExecutor;

impl ToolExecutor for UnwiredToolExecutor {
    fn execute(
        &self,
        tool: &ToolDescriptor,
        _arguments: &Value,
        _cancel: &CancellationToken,
    ) -> impl Future<Output = KatiaResult<Value>> + Send {
        let message = format!(
            "la herramienta `{}` no está conectada al ejecutor",
            tool.name
        );
        async move { Err(KatiaError::Unavailable(message)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use katia_core::tools::ToolCategory;

    #[tokio::test]
    async fn unwired_executor_never_succeeds() {
        let tool = ToolDescriptor {
            name: "file_inspect".into(),
            description: String::new(),
            category: ToolCategory::SecurityResearch,
            parameters: serde_json::json!({"type": "object"}),
            permissions: vec![],
            needs_internet: false,
            modifies_data: false,
            requires_confirmation: false,
        };
        let outcome = UnwiredToolExecutor
            .execute(&tool, &serde_json::json!({}), &CancellationToken::new())
            .await;
        assert!(matches!(outcome, Err(KatiaError::Unavailable(_))));
    }
}
