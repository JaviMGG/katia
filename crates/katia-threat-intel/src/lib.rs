//! KATIA Threat Intelligence Center.
//!
//! - [`ioc`]: indicator classification and validation (re-exported from `katia-integrations`).
//! - [`lookup::lookup_indicator`]: the reputation hook. Queries the configured sources, caches
//!   answers with their age, aggregates the verdict and records history.
//! - [`store`]: indicators, manual classification, investigation notes and relations.
//! - [`export`]: JSON and CSV export with spreadsheet-injection protection.
//!
//! Depends on `katia-integrations` for sources. It does not depend on the link inspector.

use katia_core::permissions::Permission;
use katia_core::tools::{ToolCategory, ToolDescriptor};

pub mod export;
pub mod lookup;
pub mod store;

pub use katia_integrations::ioc;
pub use katia_integrations::{Indicator, IndicatorKind};
pub use lookup::{LookupOptions, RecentLookup, lookup_indicator, recent_lookups};
pub use store::{Classification, IndicatorDetail, RelationKind};

/// Tool name of the indicator lookup (also used by the `threat_intelligence_analyst` role).
pub const TOOL_LOOKUP: &str = "threat_lookup";

/// Registry descriptor of `threat_lookup`. Consulting remote sources transmits the indicator to
/// a third party, so the descriptor requires confirmation: an agent run can only call it after the
/// user confirmed that run's tool list. The lookup itself stays offline-aware (`offline_mode`).
pub fn tool_descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: TOOL_LOOKUP.to_string(),
        description: "Consulta un indicador (IP, dominio, URL o hash) en las fuentes de inteligencia configuradas. Sin fuentes o sin conexión devuelve el estado real de cada fuente.".to_string(),
        category: ToolCategory::Intelligence,
        parameters: serde_json::json!({
            "type": "object",
            "properties": {
                "value": { "type": "string", "maxLength": 2048, "description": "Indicador a consultar" }
            },
            "required": ["value"],
            "additionalProperties": false
        }),
        permissions: vec![Permission::NetworkRead],
        needs_internet: true,
        modifies_data: true,
        requires_confirmation: true,
    }
}
