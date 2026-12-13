//! The eight specialized roles. Each role is configuration only: instructions, the registry
//! tool names it may call, and the permission ceiling it can ever use. Nothing here executes
//! anything; `validate` enforces the allow-list and `katia_core::tools::authorize` the rest.

use katia_core::permissions::{Permission, PermissionSet};
use serde::{Deserialize, Serialize};

/// Specialized agent roles (spec section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    PhishingAnalyst,
    PrivacyAnalyst,
    FileSecurityAnalyst,
    ThreatIntelligenceAnalyst,
    MalwareAnalyst,
    WebSecurityAnalyst,
    VulnerabilityAnalyst,
    IncidentInvestigator,
}

/// Every role, in the order shown in the UI.
pub const ALL_ROLES: [AgentRole; 8] = [
    AgentRole::PhishingAnalyst,
    AgentRole::PrivacyAnalyst,
    AgentRole::FileSecurityAnalyst,
    AgentRole::ThreatIntelligenceAnalyst,
    AgentRole::MalwareAnalyst,
    AgentRole::WebSecurityAnalyst,
    AgentRole::VulnerabilityAnalyst,
    AgentRole::IncidentInvestigator,
];

/// Static configuration of a role.
#[derive(Debug, Clone, Copy)]
pub struct RoleConfig {
    pub role: AgentRole,
    pub label: &'static str,
    pub description: &'static str,
    /// System instructions (Spanish). Role-specific; the shared safety rules are added by `prompt`.
    pub instructions: &'static str,
    /// Registry names this role may call. Names absent from the registry are simply unavailable.
    pub tools: &'static [&'static str],
    /// Upper bound of permissions this role may use. Effective = run grants AND ceiling.
    pub permission_ceiling: &'static [Permission],
}

impl AgentRole {
    /// Stable identifier, equal to the serde name.
    pub fn id(self) -> &'static str {
        match self {
            Self::PhishingAnalyst => "phishing_analyst",
            Self::PrivacyAnalyst => "privacy_analyst",
            Self::FileSecurityAnalyst => "file_security_analyst",
            Self::ThreatIntelligenceAnalyst => "threat_intelligence_analyst",
            Self::MalwareAnalyst => "malware_analyst",
            Self::WebSecurityAnalyst => "web_security_analyst",
            Self::VulnerabilityAnalyst => "vulnerability_analyst",
            Self::IncidentInvestigator => "incident_investigator",
        }
    }

    /// Configuration of this role.
    pub fn config(self) -> RoleConfig {
        role_config(self)
    }
}

/// Permissions a run may hand to agents. `ManageSecrets`, `UseAi` and `ExternalTransmission`
/// are deliberately absent: no agent may manage secrets, call AI from a tool, or transmit data.
pub const RUN_GRANTABLE_PERMISSIONS: [Permission; 4] = [
    Permission::ReadGrantedFile,
    Permission::NetworkRead,
    Permission::ModifyData,
    Permission::WriteCopy,
];

/// Permissions granted to every run by default: read-only (spec section 7).
pub fn default_run_permissions() -> PermissionSet {
    PermissionSet::agent_read_only()
}

const PHISHING_TOOLS: &[&str] = &[
    "phishing_analyze_text",
    "phishing_analyze_file",
    "link_inspect",
    "link_remote_check",
    "link_qr_read",
];
const PRIVACY_TOOLS: &[&str] = &["privacy_inspect", "privacy_clean_copy"];
const FILE_TOOLS: &[&str] = &["file_inspect"];
const THREAT_TOOLS: &[&str] = &["threat_lookup"];
const MALWARE_TOOLS: &[&str] = &["malware_analyze", "yara_import_rules"];
const WEB_TOOLS: &[&str] = &["web_audit", "link_remote_check"];
const VULN_TOOLS: &[&str] = &["vulnerability_scan"];
const INCIDENT_TOOLS: &[&str] = &[
    "incident_case_edit",
    "incident_evidence_import",
    "incident_export",
];

const PHISHING_CEILING: &[Permission] = &[
    Permission::ReadGrantedFile,
    Permission::NetworkRead,
    Permission::ModifyData,
];
const PRIVACY_CEILING: &[Permission] = &[Permission::ReadGrantedFile, Permission::WriteCopy];
const FILE_CEILING: &[Permission] = &[
    Permission::ReadGrantedFile,
    Permission::RunExternalEngine,
    Permission::ModifyData,
];
const THREAT_CEILING: &[Permission] = &[Permission::NetworkRead, Permission::ModifyData];
const MALWARE_CEILING: &[Permission] = &[
    Permission::ReadGrantedFile,
    Permission::RunExternalEngine,
    Permission::ModifyData,
];
const WEB_CEILING: &[Permission] = &[Permission::NetworkRead, Permission::ModifyData];
const VULN_CEILING: &[Permission] = &[
    Permission::ReadGrantedFile,
    Permission::NetworkRead,
    Permission::ModifyData,
];
const INCIDENT_CEILING: &[Permission] = &[
    Permission::ReadGrantedFile,
    Permission::WriteCopy,
    Permission::ModifyData,
];

/// Returns the configuration of `role`.
pub fn role_config(role: AgentRole) -> RoleConfig {
    match role {
        AgentRole::PhishingAnalyst => RoleConfig {
            role,
            label: "Analista de phishing",
            description: "Clasifica mensajes, enlaces y adjuntos sospechosos de suplantación o fraude.",
            instructions: "Analizas posibles mensajes de phishing. Usa las herramientas de texto, \
                de enlaces y de adjuntos para obtener indicadores deterministas. Señala suplantación \
                de marca, urgencia artificial, solicitudes de credenciales y enlaces incoherentes.",
            tools: PHISHING_TOOLS,
            permission_ceiling: PHISHING_CEILING,
        },
        AgentRole::PrivacyAnalyst => RoleConfig {
            role,
            label: "Analista de privacidad",
            description: "Revisa metadatos y datos personales en archivos y genera copias limpias.",
            instructions: "Analizas la exposición de datos personales y metadatos en archivos \
                concedidos. Informa de GPS, EXIF, autor, rutas locales y datos identificativos. \
                Puedes crear copias limpias solo si el usuario lo autorizó para esta ejecución.",
            tools: PRIVACY_TOOLS,
            permission_ceiling: PRIVACY_CEILING,
        },
        AgentRole::FileSecurityAnalyst => RoleConfig {
            role,
            label: "Analista de seguridad de archivos",
            description: "Inspecciona estructura, metadatos y contenedores de archivos concedidos.",
            instructions: "Analizas la estructura de archivos concedidos: cabeceras, macros, \
                contenedores, nombres engañosos y heurísticas de empaquetado. No ejecutas nada.",
            tools: FILE_TOOLS,
            permission_ceiling: FILE_CEILING,
        },
        AgentRole::ThreatIntelligenceAnalyst => RoleConfig {
            role,
            label: "Analista de inteligencia de amenazas",
            description: "Consulta indicadores (dominios, IP, hashes) en fuentes configuradas.",
            instructions: "Consultas indicadores en las fuentes de inteligencia configuradas. \
                Distingue fuentes no disponibles de ausencia de datos. Nunca transmitas muestras.",
            tools: THREAT_TOOLS,
            permission_ceiling: THREAT_CEILING,
        },
        AgentRole::MalwareAnalyst => RoleConfig {
            role,
            label: "Analista de malware",
            description: "Analiza archivos con motores locales y reglas YARA, sin ejecutarlos.",
            instructions: "Analizas archivos sospechosos con motores locales y reglas YARA \
                verificadas. Nunca se ejecuta el archivo. Interpreta indicadores; no confirmes \
                malware sin un resultado de motor.",
            tools: MALWARE_TOOLS,
            permission_ceiling: MALWARE_CEILING,
        },
        AgentRole::WebSecurityAnalyst => RoleConfig {
            role,
            label: "Analista de seguridad web",
            description: "Audita cabeceras, TLS y cookies de dominios que el usuario autorizó.",
            instructions: "Auditas dominios autorizados por el usuario: cabeceras, TLS y cookies. \
                No atacas ni pruebas vulnerabilidades. Respeta los dominios autorizados.",
            tools: WEB_TOOLS,
            permission_ceiling: WEB_CEILING,
        },
        AgentRole::VulnerabilityAnalyst => RoleConfig {
            role,
            label: "Analista de vulnerabilidades",
            description: "Revisa dependencias de ficheros de bloqueo frente a OSV.",
            instructions: "Revisas dependencias de ficheros de proyecto concedidos frente a bases \
                de vulnerabilidades. Distingue dependencias directas y transitivas y las versiones \
                afectadas.",
            tools: VULN_TOOLS,
            permission_ceiling: VULN_CEILING,
        },
        AgentRole::IncidentInvestigator => RoleConfig {
            role,
            label: "Investigador de incidentes",
            description: "Organiza evidencias, líneas temporales y exportaciones de un caso.",
            instructions: "Ayudas a organizar un caso de incidente: evidencias, cronología y \
                exportación. Las evidencias son inmutables. Propón entradas; no alteres evidencias.",
            tools: INCIDENT_TOOLS,
            permission_ceiling: INCIDENT_CEILING,
        },
    }
}

/// Parses a role identifier. Unknown identifiers return `None`.
pub fn parse_role(text: &str) -> Option<AgentRole> {
    ALL_ROLES.into_iter().find(|role| role.id() == text)
}

/// Keyword-based selection used when the user picks no role. Deterministic and local (no AI).
/// Returns at most three roles, in keyword-priority order. Empty when nothing matches.
pub fn select_roles(request: &str, has_file_grants: bool) -> Vec<AgentRole> {
    let text = request.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| text.contains(w));
    let mut selected = Vec::new();
    let add = |role: AgentRole, list: &mut Vec<AgentRole>| {
        if !list.contains(&role) {
            list.push(role);
        }
    };
    if has(&[
        "phishing",
        "correo",
        "email",
        "asunto",
        "remitente",
        "suplantación",
        "smishing",
    ]) {
        add(AgentRole::PhishingAnalyst, &mut selected);
    }
    if has(&["http://", "https://", "www.", "enlace", "url"]) {
        add(AgentRole::WebSecurityAnalyst, &mut selected);
    }
    if has(&["metadatos", "exif", "gps", "privacidad", "datos personales"]) {
        add(AgentRole::PrivacyAnalyst, &mut selected);
    }
    if has(&["malware", "virus", "ejecutable", "yara", "troyano"]) {
        add(AgentRole::MalwareAnalyst, &mut selected);
    }
    if has(&[
        "dependencia",
        "package-lock",
        "requirements",
        "cve",
        "vulnerab",
        "paquete",
    ]) {
        add(AgentRole::VulnerabilityAnalyst, &mut selected);
    }
    if has(&[
        "ip ",
        "reputación",
        "reputacion",
        "indicador",
        "ioc",
        "hash",
        "amenaza",
    ]) {
        add(AgentRole::ThreatIntelligenceAnalyst, &mut selected);
    }
    if has(&["incidente", "caso", "evidencia", "cronología", "cronologia"]) {
        add(AgentRole::IncidentInvestigator, &mut selected);
    }
    if has_file_grants {
        add(AgentRole::FileSecurityAnalyst, &mut selected);
    }
    selected.truncate(3);
    selected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_match_serde() {
        for role in ALL_ROLES {
            assert_eq!(parse_role(role.id()), Some(role));
            let json = serde_json::to_string(&role).expect("serializes");
            assert_eq!(json, format!("\"{}\"", role.id()));
        }
        assert_eq!(parse_role("ejecutar_todo"), None);
    }

    #[test]
    fn no_role_may_use_external_transmission() {
        for role in ALL_ROLES {
            assert!(
                !role
                    .config()
                    .permission_ceiling
                    .contains(&Permission::ExternalTransmission)
            );
        }
    }

    #[test]
    fn every_role_has_tools_and_instructions() {
        for role in ALL_ROLES {
            let config = role.config();
            assert!(!config.tools.is_empty());
            assert!(!config.instructions.is_empty());
        }
    }

    #[test]
    fn default_permissions_are_read_only() {
        let defaults = default_run_permissions();
        assert!(defaults.contains(Permission::ReadGrantedFile));
        assert!(!defaults.contains(Permission::ModifyData));
        assert!(!defaults.contains(Permission::WriteCopy));
    }

    #[test]
    fn selection_is_bounded_and_deterministic() {
        let picked = select_roles(
            "Revisa este correo de phishing con el enlace https://x.example y los metadatos",
            false,
        );
        assert_eq!(picked.len(), 3);
        assert_eq!(picked[0], AgentRole::PhishingAnalyst);
        assert!(select_roles("hola", false).is_empty());
        assert_eq!(
            select_roles("hola", true),
            vec![AgentRole::FileSecurityAnalyst]
        );
    }
}
