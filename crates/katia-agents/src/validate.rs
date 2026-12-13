//! Rust-side validation of every tool call proposed by a model. Runs BEFORE any execution, in this
//! order, and stops at the first failure:
//!
//! 1. The tool exists in the registry (`NotFound` otherwise).
//! 2. The tool is in the role's allow-list (`PermissionDenied`).
//! 3. The arguments satisfy the registry JSON Schema (`InvalidInput`, no values echoed).
//! 4. Every `*_token` argument is a file token granted to THIS run (`PermissionDenied`).
//! 5. Permissions: effective = run grants AND role ceiling; `katia_core::tools::authorize`
//!    checks permissions, network, data modification and confirmation (`PermissionDenied`,
//!    `ConfirmationRequired`).
//! 6. Loop prevention: identical calls beyond the limit are refused (`loop_detected`).
//!
//! Nothing here touches the network, the filesystem or the database.

use std::collections::{BTreeSet, HashMap};

use katia_core::permissions::{Permission, PermissionSet};
use katia_core::tools::{ToolDescriptor, ToolRegistry, authorize};
use katia_core::{KatiaError, KatiaResult};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::roles::RoleConfig;

/// Identical calls allowed per run before refusal.
pub const MAX_IDENTICAL_CALLS: u32 = 2;

/// Permissions a run has granted, plus the file tokens and tool confirmations it contains.
#[derive(Debug, Clone)]
pub struct RunGrants {
    pub granted: PermissionSet,
    pub file_tokens: BTreeSet<String>,
    pub confirmed_tools: BTreeSet<String>,
}

/// A call that passed every check. Only this type may reach a `ToolExecutor`.
#[derive(Debug, Clone)]
pub struct ValidatedCall {
    pub descriptor: ToolDescriptor,
    pub arguments: Value,
    pub args_sha256: String,
    pub effective: PermissionSet,
}

/// Permissions usable by a role in this run: granted AND within the role's ceiling.
pub fn effective_permissions(granted: &PermissionSet, ceiling: &[Permission]) -> PermissionSet {
    granted
        .iter()
        .filter(|permission| ceiling.contains(permission))
        .collect()
}

/// Validates a proposed call. Performs no execution.
pub fn validate_call(
    registry: &ToolRegistry,
    role: &RoleConfig,
    grants: &RunGrants,
    name: &str,
    arguments: &Value,
) -> KatiaResult<ValidatedCall> {
    let descriptor = registry
        .get(name)
        .ok_or_else(|| KatiaError::NotFound("herramienta desconocida".to_string()))?
        .clone();

    if !role.tools.contains(&descriptor.name.as_str()) {
        return Err(KatiaError::PermissionDenied(
            "la herramienta no está permitida para este agente".to_string(),
        ));
    }

    check_schema(&descriptor, arguments)?;
    check_file_tokens(grants, arguments)?;

    let effective = effective_permissions(&grants.granted, role.permission_ceiling);
    let confirmed = grants.confirmed_tools.contains(&descriptor.name);
    authorize(&descriptor, &effective, confirmed)?;

    Ok(ValidatedCall {
        args_sha256: args_hash(arguments),
        effective,
        descriptor,
        arguments: arguments.clone(),
    })
}

/// Checks arguments against the registry schema. Error text never contains the values.
fn check_schema(descriptor: &ToolDescriptor, arguments: &Value) -> KatiaResult<()> {
    let validator = jsonschema::validator_for(&descriptor.parameters).map_err(|_| {
        KatiaError::Internal("esquema de herramienta no válido en el registro".to_string())
    })?;
    if !arguments.is_object() {
        return Err(KatiaError::InvalidInput(
            "los argumentos deben ser un objeto".to_string(),
        ));
    }
    validator.validate(arguments).map_err(|_| {
        KatiaError::InvalidInput(
            "argumentos no válidos para el esquema de la herramienta".to_string(),
        )
    })
}

/// Every argument named `*_token` must be a token granted to this run. Models cannot invent them.
fn check_file_tokens(grants: &RunGrants, arguments: &Value) -> KatiaResult<()> {
    let Some(object) = arguments.as_object() else {
        return Ok(());
    };
    for (key, value) in object {
        if !key.ends_with("_token") {
            continue;
        }
        let token = value.as_str().unwrap_or_default();
        if !grants.file_tokens.contains(token) {
            return Err(KatiaError::PermissionDenied(
                "el archivo no fue concedido a esta ejecución".to_string(),
            ));
        }
    }
    Ok(())
}

/// SHA-256 of the canonical JSON (object keys sorted recursively). Used for logs and loop detection.
pub fn args_hash(arguments: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_json(arguments).as_bytes());
    hex(&hasher.finalize())
}

/// Canonical JSON text: object keys sorted at every level, so equal arguments give equal text.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|key| {
                    let key_text = serde_json::to_string(key).unwrap_or_default();
                    format!("{key_text}:{}", canonical_json(&map[key]))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => other.to_string(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Detects repeated identical calls within one run.
#[derive(Debug, Default)]
pub struct LoopGuard {
    counts: HashMap<String, u32>,
}

impl LoopGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an attempt. Returns `false` when this identical call exceeds the allowed repetitions.
    pub fn allow(&mut self, name: &str, args_sha256: &str) -> bool {
        let count = self
            .counts
            .entry(format!("{name}|{args_sha256}"))
            .or_insert(0);
        *count += 1;
        *count <= MAX_IDENTICAL_CALLS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::{AgentRole, role_config};
    use katia_core::tools::ToolCategory;
    use serde_json::json;

    fn descriptor(
        name: &str,
        permissions: Vec<Permission>,
        modifies: bool,
        confirm: bool,
    ) -> ToolDescriptor {
        ToolDescriptor {
            name: name.to_string(),
            description: "prueba".to_string(),
            category: ToolCategory::SecurityResearch,
            parameters: json!({
                "type": "object",
                "properties": {
                    "file_token": { "type": "string" },
                    "mode": { "type": "string", "enum": ["fast", "deep"] }
                },
                "required": ["mode"],
                "additionalProperties": false
            }),
            permissions,
            needs_internet: false,
            modifies_data: modifies,
            requires_confirmation: confirm,
        }
    }

    fn registry() -> ToolRegistry {
        let mut registry = ToolRegistry::new();
        // "file_inspect" is a real name in the Malware/File roles. Reuse it for the fixtures.
        registry
            .register(descriptor(
                "file_inspect",
                vec![Permission::ReadGrantedFile],
                false,
                false,
            ))
            .expect("registers");
        registry
            .register(descriptor(
                "malware_analyze",
                vec![Permission::ReadGrantedFile, Permission::RunExternalEngine],
                true,
                false,
            ))
            .expect("registers");
        registry
            .register(descriptor(
                "yara_import_rules",
                vec![Permission::ModifyData],
                true,
                true,
            ))
            .expect("registers");
        registry
    }

    fn grants(extra: &[Permission], tokens: &[&str], confirmed: &[&str]) -> RunGrants {
        let mut granted = PermissionSet::agent_read_only();
        for permission in extra {
            granted.grant(*permission);
        }
        RunGrants {
            granted,
            file_tokens: tokens.iter().map(|t| t.to_string()).collect(),
            confirmed_tools: confirmed.iter().map(|t| t.to_string()).collect(),
        }
    }

    #[test]
    fn valid_call_is_accepted() {
        let call = validate_call(
            &registry(),
            &role_config(AgentRole::FileSecurityAnalyst),
            &grants(&[], &["tok"], &[]),
            "file_inspect",
            &json!({"file_token": "tok", "mode": "fast"}),
        );
        assert!(call.is_ok());
    }

    #[test]
    fn unknown_tool_is_refused() {
        let result = validate_call(
            &registry(),
            &role_config(AgentRole::FileSecurityAnalyst),
            &grants(&[], &[], &[]),
            "shell_exec",
            &json!({"mode": "fast"}),
        );
        assert!(matches!(result, Err(KatiaError::NotFound(_))));
    }

    #[test]
    fn tool_outside_role_allow_list_is_refused() {
        let result = validate_call(
            &registry(),
            &role_config(AgentRole::PhishingAnalyst),
            &grants(&[], &["tok"], &[]),
            "file_inspect",
            &json!({"file_token": "tok", "mode": "fast"}),
        );
        assert!(matches!(result, Err(KatiaError::PermissionDenied(_))));
    }

    #[test]
    fn schema_violations_are_refused_without_echoing_values() {
        let result = validate_call(
            &registry(),
            &role_config(AgentRole::FileSecurityAnalyst),
            &grants(&[], &["tok"], &[]),
            "file_inspect",
            &json!({"file_token": "tok", "mode": "secreto-123", "extra": 1}),
        );
        match result {
            Err(KatiaError::InvalidInput(message)) => assert!(!message.contains("secreto")),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
        assert!(matches!(
            validate_call(
                &registry(),
                &role_config(AgentRole::FileSecurityAnalyst),
                &grants(&[], &["tok"], &[]),
                "file_inspect",
                &json!("texto"),
            ),
            Err(KatiaError::InvalidInput(_))
        ));
    }

    #[test]
    fn invented_file_token_is_refused() {
        let result = validate_call(
            &registry(),
            &role_config(AgentRole::FileSecurityAnalyst),
            &grants(&[], &["tok"], &[]),
            "file_inspect",
            &json!({"file_token": "inventado", "mode": "fast"}),
        );
        assert!(matches!(result, Err(KatiaError::PermissionDenied(_))));
    }

    #[test]
    fn permission_denied_when_run_lacks_modify_data() {
        // malware_analyze modifies data; the default read-only run must not execute it.
        let result = validate_call(
            &registry(),
            &role_config(AgentRole::MalwareAnalyst),
            &grants(&[Permission::RunExternalEngine], &["tok"], &[]),
            "malware_analyze",
            &json!({"file_token": "tok", "mode": "fast"}),
        );
        assert!(matches!(result, Err(KatiaError::PermissionDenied(_))));
    }

    #[test]
    fn write_tool_without_confirmation_is_refused_and_passes_when_confirmed() {
        let role = role_config(AgentRole::IncidentInvestigator);
        let mut registry = registry();
        // Reuse the registry through a dedicated write tool that requires confirmation.
        registry
            .register(descriptor(
                "incident_export",
                vec![Permission::WriteCopy],
                true,
                true,
            ))
            .expect("registers");
        let args = json!({"mode": "fast"});
        let without = validate_call(
            &registry,
            &role,
            &grants(&[Permission::WriteCopy, Permission::ModifyData], &[], &[]),
            "incident_export",
            &args,
        );
        assert!(matches!(without, Err(KatiaError::ConfirmationRequired(_))));
        let with = validate_call(
            &registry,
            &role,
            &grants(
                &[Permission::WriteCopy, Permission::ModifyData],
                &[],
                &["incident_export"],
            ),
            "incident_export",
            &args,
        );
        assert!(with.is_ok());
    }

    #[test]
    fn ceiling_limits_permissions_even_when_granted() {
        // ExternalTransmission is granted to the run but no role ceiling contains it.
        let effective = effective_permissions(
            &PermissionSet::from_iter([
                Permission::ExternalTransmission,
                Permission::ReadGrantedFile,
            ]),
            role_config(AgentRole::PrivacyAnalyst).permission_ceiling,
        );
        assert!(!effective.contains(Permission::ExternalTransmission));
        assert!(effective.contains(Permission::ReadGrantedFile));
    }

    #[test]
    fn loop_guard_refuses_repeated_identical_calls() {
        let mut guard = LoopGuard::new();
        let hash = args_hash(&json!({"mode": "fast"}));
        assert!(guard.allow("file_inspect", &hash));
        assert!(guard.allow("file_inspect", &hash));
        assert!(!guard.allow("file_inspect", &hash));
        assert!(guard.allow("file_inspect", &args_hash(&json!({"mode": "deep"}))));
    }

    #[test]
    fn canonical_hash_ignores_key_order() {
        assert_eq!(
            args_hash(&json!({"a": 1, "b": {"y": 2, "x": 1}})),
            args_hash(&json!({"b": {"x": 1, "y": 2}, "a": 1}))
        );
    }
}
