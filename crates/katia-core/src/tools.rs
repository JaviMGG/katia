//! Tool registry and authorization. Tools are registered explicitly.
//!
//! [`ToolRegistry::authorize_call`] must run BEFORE any tool executes. It returns an error
//! without executing anything when the caller lacks a permission or confirmation was not given.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::error::{KatiaError, KatiaResult};
use crate::permissions::{Permission, PermissionSet};

/// Functional area of a tool. Mirrors the sidebar sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCategory {
    PersonalSecurity,
    SecurityResearch,
    Intelligence,
    System,
}

/// Declarative description of a tool, exposed to the UI and to agents.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ToolDescriptor {
    /// Unique identifier: lowercase ASCII letters, digits and underscores.
    pub name: String,
    pub description: String,
    pub category: ToolCategory,
    /// JSON Schema (draft 2020-12 compatible object) describing the input parameters.
    pub parameters: serde_json::Value,
    pub permissions: Vec<Permission>,
    pub needs_internet: bool,
    pub modifies_data: bool,
    pub requires_confirmation: bool,
}

impl ToolDescriptor {
    /// Whether this tool transmits data externally. Such tools always require confirmation.
    pub fn transmits_externally(&self) -> bool {
        self.permissions.contains(&Permission::ExternalTransmission)
    }
}

/// Checks whether `tool` may run for a caller holding `granted`, with or without confirmation.
///
/// Rules:
/// 1. Every permission declared by the tool must be granted.
/// 2. `needs_internet` requires `NetworkRead`.
/// 3. `modifies_data` requires `ModifyData`.
/// 4. `requires_confirmation`, or any external transmission, requires `confirmed == true`.
pub fn authorize(
    tool: &ToolDescriptor,
    granted: &PermissionSet,
    confirmed: bool,
) -> KatiaResult<()> {
    for permission in &tool.permissions {
        if !granted.contains(*permission) {
            return Err(KatiaError::PermissionDenied(format!(
                "la herramienta `{}` requiere el permiso {:?}",
                tool.name, permission
            )));
        }
    }
    if tool.needs_internet && !granted.contains(Permission::NetworkRead) {
        return Err(KatiaError::PermissionDenied(format!(
            "la herramienta `{}` necesita acceso de red",
            tool.name
        )));
    }
    if tool.modifies_data && !granted.contains(Permission::ModifyData) {
        return Err(KatiaError::PermissionDenied(format!(
            "la herramienta `{}` modifica datos y no está autorizada",
            tool.name
        )));
    }
    let needs_confirmation = tool.requires_confirmation || tool.transmits_externally();
    if needs_confirmation && !confirmed {
        return Err(KatiaError::ConfirmationRequired(tool.name.clone()));
    }
    Ok(())
}

/// Explicit registry of tools. Iteration order is alphabetical and deterministic.
#[derive(Debug, Default)]
pub struct ToolRegistry {
    tools: BTreeMap<String, ToolDescriptor>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a tool. Fails on invalid names or duplicates.
    pub fn register(&mut self, descriptor: ToolDescriptor) -> KatiaResult<()> {
        if !is_valid_tool_name(&descriptor.name) {
            return Err(KatiaError::InvalidInput(
                "nombre de herramienta no válido".to_string(),
            ));
        }
        if self.tools.contains_key(&descriptor.name) {
            return Err(KatiaError::Config(format!(
                "la herramienta `{}` ya está registrada",
                descriptor.name
            )));
        }
        self.tools.insert(descriptor.name.clone(), descriptor);
        Ok(())
    }

    /// Looks up a tool by name.
    pub fn get(&self, name: &str) -> Option<&ToolDescriptor> {
        self.tools.get(name)
    }

    /// Lists all registered tools.
    pub fn list(&self) -> Vec<ToolDescriptor> {
        self.tools.values().cloned().collect()
    }

    /// Looks up a tool and authorizes the call. Never executes the tool.
    pub fn authorize_call(
        &self,
        name: &str,
        granted: &PermissionSet,
        confirmed: bool,
    ) -> KatiaResult<&ToolDescriptor> {
        let tool = self
            .get(name)
            .ok_or_else(|| KatiaError::NotFound(format!("herramienta `{name}`")))?;
        authorize(tool, granted, confirmed)?;
        Ok(tool)
    }
}

fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str) -> ToolDescriptor {
        ToolDescriptor {
            name: name.to_string(),
            description: "test".to_string(),
            category: ToolCategory::System,
            parameters: serde_json::json!({"type": "object"}),
            permissions: vec![Permission::ReadGrantedFile],
            needs_internet: false,
            modifies_data: false,
            requires_confirmation: false,
        }
    }

    #[test]
    fn rejects_duplicates_and_bad_names() {
        let mut registry = ToolRegistry::new();
        assert!(registry.register(tool("file_hash")).is_ok());
        assert!(registry.register(tool("file_hash")).is_err());
        assert!(registry.register(tool("Bad Name")).is_err());
        assert_eq!(registry.list().len(), 1);
    }

    #[test]
    fn denies_missing_permission_and_unknown_tool() {
        let mut registry = ToolRegistry::new();
        registry.register(tool("file_hash")).expect("registers");
        assert!(matches!(
            registry.authorize_call("file_hash", &PermissionSet::none(), false),
            Err(KatiaError::PermissionDenied(_))
        ));
        assert!(matches!(
            registry.authorize_call("missing", &PermissionSet::interactive_user(), false),
            Err(KatiaError::NotFound(_))
        ));
        assert!(
            registry
                .authorize_call("file_hash", &PermissionSet::interactive_user(), false)
                .is_ok()
        );
    }

    #[test]
    fn confirmation_is_enforced_for_transmission() {
        let mut upload = tool("upload_sample");
        upload.permissions = vec![Permission::ExternalTransmission];
        let granted = PermissionSet::from_iter([Permission::ExternalTransmission]);
        assert!(matches!(
            authorize(&upload, &granted, false),
            Err(KatiaError::ConfirmationRequired(_))
        ));
        assert!(authorize(&upload, &granted, true).is_ok());
    }

    #[test]
    fn modifying_tool_requires_modify_permission() {
        let mut edit = tool("case_edit");
        edit.modifies_data = true;
        assert!(authorize(&edit, &PermissionSet::agent_read_only(), false).is_err());
        assert!(authorize(&edit, &PermissionSet::interactive_user(), false).is_ok());
    }
}
