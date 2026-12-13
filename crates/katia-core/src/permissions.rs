//! Permission model. Every tool declares the permissions it needs; the backend checks them.
//! Frontend restrictions are never sufficient on their own.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Capabilities a tool may require.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Read a file the user explicitly selected (through a file grant token).
    ReadGrantedFile,
    /// Write a new copy of a file (never the original).
    WriteCopy,
    /// Make outbound network requests through the controlled client (SSRF rules apply).
    NetworkRead,
    /// Modify KATIA's own stored data (cases, settings, history).
    ModifyData,
    /// Send data or files to an external party. Always requires confirmation.
    ExternalTransmission,
    /// Run a locally installed external engine (e.g. YARA, ClamAV) after detecting it.
    RunExternalEngine,
    /// Call an AI provider.
    UseAi,
    /// Read or write entries in the system secret store.
    ManageSecrets,
}

/// A set of granted permissions for a caller (user action, agent run, etc.).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermissionSet(BTreeSet<Permission>);

impl PermissionSet {
    /// Empty set: nothing is allowed.
    pub fn none() -> Self {
        Self::default()
    }

    /// Permissions granted to direct user actions in the UI.
    pub fn interactive_user() -> Self {
        Self::from_iter([
            Permission::ReadGrantedFile,
            Permission::WriteCopy,
            Permission::NetworkRead,
            Permission::ModifyData,
            Permission::RunExternalEngine,
            Permission::ManageSecrets,
        ])
    }

    /// Default for agents: read-only by default. Writes and transmissions must be granted explicitly.
    pub fn agent_read_only() -> Self {
        Self::from_iter([Permission::ReadGrantedFile, Permission::NetworkRead])
    }

    /// Whether the permission is granted.
    pub fn contains(&self, permission: Permission) -> bool {
        self.0.contains(&permission)
    }

    /// Adds a permission.
    pub fn grant(&mut self, permission: Permission) {
        self.0.insert(permission);
    }

    /// Removes a permission.
    pub fn revoke(&mut self, permission: Permission) {
        self.0.remove(&permission);
    }

    /// Iterates over granted permissions in a stable order.
    pub fn iter(&self) -> impl Iterator<Item = Permission> + '_ {
        self.0.iter().copied()
    }
}

impl FromIterator<Permission> for PermissionSet {
    fn from_iter<I: IntoIterator<Item = Permission>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}
