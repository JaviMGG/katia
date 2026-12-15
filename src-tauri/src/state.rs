//! Application state managed by Tauri. Built once in `setup`.

use std::path::Path;

use katia_core::KatiaResult;
use katia_core::config::AppSettings;
use katia_core::jobs::JobManager;
use katia_core::tools::ToolRegistry;
use katia_database::Database;
use katia_database::audit::SqliteAuditSink;
use tokio::sync::RwLock;

use crate::grants::FileGrants;

/// Maximum analysis jobs running at the same time.
const MAX_CONCURRENT_JOBS: usize = 2;

pub struct AppState {
    pub database: Database,
    pub audit: SqliteAuditSink,
    pub settings: RwLock<AppSettings>,
    pub registry: ToolRegistry,
    // Part of the documented AppState contract. No command schedules background jobs yet, so
    // this field is the one place the allow is needed.
    #[allow(dead_code)]
    pub jobs: JobManager,
    pub grants: FileGrants,
}

impl AppState {
    /// Opens the database, applies migrations, loads settings and builds the registry.
    pub async fn initialize(db_path: &Path) -> KatiaResult<Self> {
        let database = Database::open(db_path).await?;
        let settings = katia_database::settings::load(database.pool()).await?;
        if let Err(error) =
            katia_malware_analysis::store::ensure_default_rule_set(database.pool()).await
        {
            tracing::warn!(?error, "no se pudo instalar el conjunto YARA por defecto");
        }
        Ok(Self {
            audit: SqliteAuditSink::new(database.pool().clone()),
            database,
            settings: RwLock::new(settings),
            registry: build_registry()?,
            jobs: JobManager::new(MAX_CONCURRENT_JOBS),
            grants: FileGrants::new(),
        })
    }
}

/// Explicit tool registration point. Every tool exposed to the UI and to agents is listed here.
///
/// `ToolRegistry::register` rejects duplicate or invalid names, so a clash between two crates
/// fails the startup instead of silently replacing a descriptor.
fn build_registry() -> KatiaResult<ToolRegistry> {
    let mut descriptors = vec![
        katia_link_inspector::inspect_descriptor(),
        katia_link_inspector::remote_descriptor(),
        katia_link_inspector::qr_descriptor(),
        katia_file_inspector::tool_descriptor(),
        katia_web_audit::descriptor(),
        katia_vulnerability::tool_descriptor(),
        katia_threat_intel::tool_descriptor(),
    ];
    descriptors.extend(katia_phishing::tool_descriptors());
    descriptors.extend(katia_privacy::tool_descriptors());
    descriptors.extend(katia_exposure::tool_descriptors());
    descriptors.extend(katia_malware_analysis::tool_descriptors());
    descriptors.extend(katia_incidents::tool_descriptors());

    let mut registry = ToolRegistry::new();
    for descriptor in descriptors {
        registry.register(descriptor)?;
    }
    Ok(registry)
}

#[cfg(test)]
mod tests {
    use katia_core::KatiaError;

    use super::*;

    /// Descriptors exposed by the domain crates: 3 link + 1 file + 1 web + 1 vuln + 1 threat
    /// + 2 phishing + 2 privacy + 4 exposure + 2 malware + 3 incidents.
    const EXPECTED_TOOLS: usize = 20;

    #[test]
    fn registry_contains_every_crate_descriptor() -> KatiaResult<()> {
        let registry = build_registry()?;
        assert_eq!(registry.list().len(), EXPECTED_TOOLS);
        let lookup = registry
            .get("threat_lookup")
            .ok_or_else(|| KatiaError::NotFound("threat_lookup".into()))?;
        assert!(lookup.needs_internet);
        assert!(lookup.requires_confirmation);
        Ok(())
    }
}
