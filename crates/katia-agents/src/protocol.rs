//! Model output protocol. Two transports, one decision type:
//!
//! - Native tool calling (provider declares `tool_calling`): the model calls registry tools
//!   by name, or the two control tools [`FINISH_TOOL`] and [`DELEGATE_TOOL`].
//! - JSON plan fallback (provider without tool calling): the model returns one JSON object in
//!   its text with `"action"` set to `call_tool`, `delegate` or `finish`.
//!
//! Everything here is parsing only. Nothing is executed; the orchestrator validates every action
//! in Rust before any tool runs. Oversized or malformed output is rejected, never repaired silently
//! beyond stripping one code fence.

use katia_ai::provider::ToolSpec;
use katia_core::result::RiskLevel;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::roles::ALL_ROLES;

/// Control tool: the agent ends its turn with a summary and interpretations.
pub const FINISH_TOOL: &str = "katia_finish";
/// Control tool: the agent asks for another specialized role to work on a sub-task.
pub const DELEGATE_TOOL: &str = "katia_delegate";

/// Maximum size of one model output.
pub const MAX_MODEL_OUTPUT_BYTES: usize = 32 * 1024;
pub const MAX_SUMMARY_CHARS: usize = 4000;
pub const MAX_FINDINGS: usize = 20;
pub const MAX_FINDING_TITLE_CHARS: usize = 200;
pub const MAX_FINDING_DETAIL_CHARS: usize = 1000;
pub const MAX_LIMITATIONS: usize = 10;
pub const MAX_LIMITATION_CHARS: usize = 300;
pub const MAX_TASK_CHARS: usize = 1000;
pub const MAX_TOOL_NAME_CHARS: usize = 64;

/// One decision of the model, already parsed but not yet validated.
#[derive(Debug, Clone, PartialEq)]
pub enum AgentAction {
    CallTool { name: String, arguments: Value },
    Delegate { role: String, task: String },
    Finish(Finish),
}

/// Final output of a role: an interpretation, never a detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finish {
    pub summary: String,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub limitations: Vec<String>,
}

/// One interpreted observation. Its severity is the agent's opinion and never changes a verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub title: String,
    pub detail: String,
    pub severity: RiskLevel,
}

/// Why a model output was rejected. The code is stable and never echoes the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    Empty,
    TooLarge,
    NotJson,
    NotObject,
    UnknownAction,
    NoToolCall,
    MissingField(&'static str),
    InvalidField(&'static str),
}

impl ProtocolError {
    pub fn code(self) -> &'static str {
        "invalid_model_output"
    }

    /// Short Spanish hint sent back to the model when it must retry. Contains no model text.
    pub fn hint(self) -> &'static str {
        match self {
            Self::Empty => "La respuesta estaba vacía.",
            Self::TooLarge => "La respuesta era demasiado grande.",
            Self::NotJson => "La respuesta no era un objeto JSON válido.",
            Self::NotObject => "La respuesta debe ser un único objeto JSON.",
            Self::UnknownAction => "La acción no es call_tool, delegate ni finish.",
            Self::NoToolCall => "Debes llamar a una herramienta o terminar con la acción final.",
            Self::MissingField(_) => "Falta un campo obligatorio de la acción.",
            Self::InvalidField(_) => "Un campo de la acción no tiene el tipo o formato esperado.",
        }
    }
}

/// Schema of the finish control tool (also the JSON plan `finish` shape).
pub fn finish_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "summary": { "type": "string", "maxLength": MAX_SUMMARY_CHARS },
            "findings": {
                "type": "array",
                "maxItems": MAX_FINDINGS,
                "items": {
                    "type": "object",
                    "properties": {
                        "title": { "type": "string", "maxLength": MAX_FINDING_TITLE_CHARS },
                        "detail": { "type": "string", "maxLength": MAX_FINDING_DETAIL_CHARS },
                        "severity": {
                            "type": "string",
                            "enum": ["unknown", "low", "medium", "high", "critical"]
                        }
                    },
                    "required": ["title", "detail", "severity"]
                }
            },
            "limitations": {
                "type": "array",
                "maxItems": MAX_LIMITATIONS,
                "items": { "type": "string", "maxLength": MAX_LIMITATION_CHARS }
            }
        },
        "required": ["summary"]
    })
}

/// Schema of the delegate control tool.
pub fn delegate_schema() -> Value {
    let roles: Vec<&str> = ALL_ROLES.iter().map(|role| role.id()).collect();
    json!({
        "type": "object",
        "properties": {
            "role": { "type": "string", "enum": roles },
            "task": { "type": "string", "maxLength": MAX_TASK_CHARS }
        },
        "required": ["role", "task"]
    })
}

/// Native tool specs for the control tools, appended to the role's registry tools.
pub fn control_tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: DELEGATE_TOOL.to_string(),
            description: "Pide a otro agente especializado que realice una subtarea concreta. Úsalo solo si falta información.".to_string(),
            parameters: delegate_schema(),
        },
        ToolSpec {
            name: FINISH_TOOL.to_string(),
            description: "Termina tu turno con un resumen, interpretaciones y limitaciones. Las interpretaciones no son detecciones.".to_string(),
            parameters: finish_schema(),
        },
    ]
}

/// Parses a native tool call. Control tools are recognized by name; anything else is a registry call.
pub fn action_from_native(name: &str, arguments: &Value) -> Result<AgentAction, ProtocolError> {
    if name == FINISH_TOOL {
        return parse_finish(arguments).map(AgentAction::Finish);
    }
    if name == DELEGATE_TOOL {
        let (role, task) = parse_delegate(arguments)?;
        return Ok(AgentAction::Delegate { role, task });
    }
    if !arguments.is_object() {
        return Err(ProtocolError::InvalidField("arguments"));
    }
    Ok(AgentAction::CallTool {
        name: name.to_string(),
        arguments: arguments.clone(),
    })
}

/// Parses the JSON plan fallback. Exactly one object is accepted; one surrounding code fence is stripped.
pub fn action_from_plan(text: &str) -> Result<AgentAction, ProtocolError> {
    let trimmed = strip_code_fence(text.trim());
    if trimmed.is_empty() {
        return Err(ProtocolError::Empty);
    }
    if trimmed.len() > MAX_MODEL_OUTPUT_BYTES {
        return Err(ProtocolError::TooLarge);
    }
    let value: Value = serde_json::from_str(trimmed).map_err(|_| ProtocolError::NotJson)?;
    let object = value.as_object().ok_or(ProtocolError::NotObject)?;
    let action = object
        .get("action")
        .and_then(Value::as_str)
        .ok_or(ProtocolError::MissingField("action"))?;
    match action {
        "call_tool" => {
            let name = object
                .get("name")
                .and_then(Value::as_str)
                .ok_or(ProtocolError::MissingField("name"))?;
            if name.is_empty() || name.chars().count() > MAX_TOOL_NAME_CHARS {
                return Err(ProtocolError::InvalidField("name"));
            }
            let arguments = object
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !arguments.is_object() {
                return Err(ProtocolError::InvalidField("arguments"));
            }
            Ok(AgentAction::CallTool {
                name: name.to_string(),
                arguments,
            })
        }
        "delegate" => {
            let (role, task) = parse_delegate(&value)?;
            Ok(AgentAction::Delegate { role, task })
        }
        "finish" => parse_finish(&value).map(AgentAction::Finish),
        _ => Err(ProtocolError::UnknownAction),
    }
}

fn strip_code_fence(text: &str) -> &str {
    let Some(inner) = text.strip_prefix("```") else {
        return text;
    };
    let inner = inner.strip_prefix("json").unwrap_or(inner);
    inner
        .trim()
        .strip_suffix("```")
        .map(str::trim)
        .unwrap_or(text)
}

fn parse_delegate(value: &Value) -> Result<(String, String), ProtocolError> {
    let role = value
        .get("role")
        .and_then(Value::as_str)
        .ok_or(ProtocolError::MissingField("role"))?;
    let task = value
        .get("task")
        .and_then(Value::as_str)
        .ok_or(ProtocolError::MissingField("task"))?;
    if task.trim().is_empty() {
        return Err(ProtocolError::InvalidField("task"));
    }
    Ok((
        role.to_string(),
        truncate_chars(task.trim(), MAX_TASK_CHARS),
    ))
}

/// Parses a finish payload. Strings are truncated to their limits; counts are capped.
fn parse_finish(value: &Value) -> Result<Finish, ProtocolError> {
    let summary = value
        .get("summary")
        .and_then(Value::as_str)
        .ok_or(ProtocolError::MissingField("summary"))?;
    let summary = truncate_chars(summary.trim(), MAX_SUMMARY_CHARS);

    let mut findings = Vec::new();
    if let Some(items) = value.get("findings") {
        let items = items
            .as_array()
            .ok_or(ProtocolError::InvalidField("findings"))?;
        for item in items.iter().take(MAX_FINDINGS) {
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .ok_or(ProtocolError::MissingField("title"))?;
            let detail = item
                .get("detail")
                .and_then(Value::as_str)
                .ok_or(ProtocolError::MissingField("detail"))?;
            let severity = item
                .get("severity")
                .cloned()
                .map(serde_json::from_value::<RiskLevel>)
                .transpose()
                .map_err(|_| ProtocolError::InvalidField("severity"))?
                .unwrap_or(RiskLevel::Unknown);
            findings.push(Finding {
                title: truncate_chars(title.trim(), MAX_FINDING_TITLE_CHARS),
                detail: truncate_chars(detail.trim(), MAX_FINDING_DETAIL_CHARS),
                severity,
            });
        }
    }

    let mut limitations = Vec::new();
    if let Some(items) = value.get("limitations") {
        let items = items
            .as_array()
            .ok_or(ProtocolError::InvalidField("limitations"))?;
        for item in items.iter().take(MAX_LIMITATIONS) {
            let text = item
                .as_str()
                .ok_or(ProtocolError::InvalidField("limitations"))?;
            limitations.push(truncate_chars(text.trim(), MAX_LIMITATION_CHARS));
        }
    }

    Ok(Finish {
        summary,
        findings,
        limitations,
    })
}

/// Truncates to `max` characters (not bytes), never splitting a character.
pub fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_registry_call_is_passed_through_unvalidated() {
        let action =
            action_from_native("file_inspect", &json!({"file_token": "t"})).expect("parses");
        assert!(matches!(action, AgentAction::CallTool { ref name, .. } if name == "file_inspect"));
        assert!(action_from_native("file_inspect", &json!("texto")).is_err());
    }

    #[test]
    fn native_finish_and_delegate_are_control_actions() {
        let finish = action_from_native(
            FINISH_TOOL,
            &json!({"summary": "Resumen", "findings": [{"title": "t", "detail": "d", "severity": "high"}]}),
        )
        .expect("parses");
        match finish {
            AgentAction::Finish(payload) => {
                assert_eq!(payload.findings[0].severity, RiskLevel::High);
            }
            other => panic!("unexpected {other:?}"),
        }
        let delegate = action_from_native(
            DELEGATE_TOOL,
            &json!({"role": "privacy_analyst", "task": "revisa metadatos"}),
        )
        .expect("parses");
        assert!(
            matches!(delegate, AgentAction::Delegate { ref role, .. } if role == "privacy_analyst")
        );
    }

    #[test]
    fn plan_accepts_one_object_with_optional_fence() {
        let text = "```json\n{\"action\": \"call_tool\", \"name\": \"file_inspect\", \"arguments\": {\"file_token\": \"x\"}}\n```";
        assert!(matches!(
            action_from_plan(text),
            Ok(AgentAction::CallTool { .. })
        ));
        assert!(matches!(
            action_from_plan(r#"{"action":"finish","summary":"ok"}"#),
            Ok(AgentAction::Finish(_))
        ));
    }

    #[test]
    fn plan_rejects_malformed_output() {
        assert_eq!(action_from_plan("   "), Err(ProtocolError::Empty));
        assert_eq!(action_from_plan("hola"), Err(ProtocolError::NotJson));
        assert_eq!(action_from_plan("[1,2]"), Err(ProtocolError::NotObject));
        assert_eq!(
            action_from_plan(r#"{"action":"borrar_todo"}"#),
            Err(ProtocolError::UnknownAction)
        );
        assert_eq!(
            action_from_plan(r#"{"action":"call_tool","name":"x","arguments":[1]}"#),
            Err(ProtocolError::InvalidField("arguments"))
        );
        let big = format!(
            "{{\"action\":\"finish\",\"summary\":\"{}\"}}",
            "a".repeat(MAX_MODEL_OUTPUT_BYTES)
        );
        assert_eq!(action_from_plan(&big), Err(ProtocolError::TooLarge));
    }

    #[test]
    fn finish_strings_are_truncated() {
        let long = "é".repeat(MAX_SUMMARY_CHARS + 50);
        let action = action_from_plan(&format!(r#"{{"action":"finish","summary":"{long}"}}"#))
            .expect("parses");
        match action {
            AgentAction::Finish(payload) => {
                assert_eq!(payload.summary.chars().count(), MAX_SUMMARY_CHARS);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
