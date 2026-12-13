//! Real tool executor for the agent orchestrator.
//!
//! The orchestrator has already validated each call before it gets here: registry membership,
//! the role allow-list, the JSON schema, file tokens, permissions and confirmation. This executor
//! adds three checks of its own and then dispatches:
//!
//! 1. The tool must be in the registry (`AppState::registry`). Anything else is refused.
//! 2. Tools that transmit externally are refused. Agents can never be granted
//!    `ExternalTransmission`, and those tools only run through their own preview and confirmation.
//! 3. The tool name maps to exactly one command. Unmapped names are refused.
//!
//! Grant tokens are passed through unchanged: the commands resolve them with `FileGrants`, which
//! revalidates the file on every use. Commands keep their own authorization checks, so a
//! call here is never more privileged than the same call from the UI.

use std::future::Future;

use katia_agents::executor::ToolExecutor;
use katia_core::tools::ToolDescriptor;
use katia_core::{KatiaError, KatiaResult};
use katia_incidents::model::{EvidenceKind, ExportFormat};
use katia_phishing::InputKind;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tauri::{AppHandle, Manager, State};
use tokio_util::sync::CancellationToken;

use crate::commands::incidents::{ImportEvidenceInput, incident_export, incident_import_evidence};
use crate::commands::{file, link, malware, phishing, privacy, threat, vuln, web};
use crate::state::AppState;

/// Executes registry tools by calling the command functions with the application state.
#[derive(Clone)]
pub struct RegistryExecutor {
    app: AppHandle,
}

impl RegistryExecutor {
    pub fn new(app: AppHandle) -> Self {
        Self { app }
    }
}

impl ToolExecutor for RegistryExecutor {
    fn execute(
        &self,
        tool: &ToolDescriptor,
        arguments: &Value,
        cancel: &CancellationToken,
    ) -> impl Future<Output = KatiaResult<Value>> + Send {
        let app = self.app.clone();
        let name = tool.name.clone();
        let arguments = arguments.clone();
        let cancel = cancel.clone();
        async move {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(KatiaError::Cancelled),
                result = dispatch(&app, &name, &arguments) => result,
            }
        }
    }
}

fn state_of(app: &AppHandle) -> KatiaResult<State<'_, AppState>> {
    app.try_state::<AppState>()
        .ok_or_else(|| KatiaError::Internal("estado de la aplicación no disponible".into()))
}

async fn dispatch(app: &AppHandle, name: &str, arguments: &Value) -> KatiaResult<Value> {
    // Rule 1: the registry is the source of truth. The descriptor is re-read here, not trusted
    // from the caller.
    let descriptor = state_of(app)?
        .registry
        .get(name)
        .cloned()
        .ok_or_else(|| KatiaError::NotFound(format!("herramienta `{name}`")))?;
    // Rule 2: external transmission never runs from an agent.
    if descriptor.transmits_externally() {
        return Err(KatiaError::PermissionDenied(format!(
            "la herramienta `{name}` transmite datos fuera de la aplicación y no está disponible para agentes"
        )));
    }

    // Rule 3: one command per tool name. Grant tokens are forwarded unchanged.
    match name {
        "link_inspect" => {
            let a: LinkInspectArgs = parse(arguments)?;
            to_value(link::link_inspect(state_of(app)?, a.url, a.remote).await?)
        }
        "link_remote_check" => {
            let a: LinkRemoteArgs = parse(arguments)?;
            to_value(link::link_inspect(state_of(app)?, a.url, Some(true)).await?)
        }
        "link_qr_read" => {
            let a: LinkQrArgs = parse(arguments)?;
            to_value(link::link_qr_read(state_of(app)?, a.file_token).await?)
        }
        "phishing_analyze_text" => {
            let a: PhishingTextArgs = parse(arguments)?;
            to_value(phishing::analyze_phishing_text(state_of(app)?, a.kind, a.content).await?)
        }
        "phishing_analyze_file" => {
            let a: TokenArgs = parse(arguments)?;
            to_value(phishing::analyze_phishing_file(state_of(app)?, a.token).await?)
        }
        "file_inspect" => {
            let a: TokenArgs = parse(arguments)?;
            to_value(file::file_inspect(state_of(app)?, a.token).await?)
        }
        "privacy_inspect" => {
            let a: TokenArgs = parse(arguments)?;
            to_value(privacy::privacy_analyze(state_of(app)?, a.token).await?)
        }
        "privacy_clean_copy" => {
            let a: PrivacyCleanArgs = parse(arguments)?;
            to_value(
                privacy::privacy_export_clean(
                    app.clone(),
                    state_of(app)?,
                    a.token,
                    a.expected_sha256,
                )
                .await?,
            )
        }
        "threat_lookup" => {
            // Only reached after the orchestrator confirmed this run's call: the descriptor
            // requires confirmation, and `validate_call` refuses it otherwise.
            let a: ThreatArgs = parse(arguments)?;
            to_value(threat::threat_lookup(state_of(app)?, a.value, Some(true)).await?)
        }
        "malware_analyze" => {
            let a: MalwareAnalyzeArgs = parse(arguments)?;
            to_value(malware::malware_analyze(state_of(app)?, a.token, a.run_yara).await?)
        }
        "yara_import_rules" => {
            let a: YaraImportArgs = parse(arguments)?;
            to_value(
                malware::yara_import_rules(state_of(app)?, a.token, a.origin, a.category).await?,
            )
        }
        "web_audit" => {
            // The descriptor requires confirmation; the orchestrator enforced it before this point.
            let a: DomainArgs = parse(arguments)?;
            to_value(web::web_run_audit(state_of(app)?, a.domain, true).await?)
        }
        "vulnerability_scan" => {
            let a: GrantTokenArgs = parse(arguments)?;
            to_value(vuln::vuln_scan_file(state_of(app)?, a.grant_token).await?)
        }
        "incident_evidence_import" => {
            let a: EvidenceImportArgs = parse(arguments)?;
            let input = ImportEvidenceInput {
                kind: a.kind,
                label: a.label,
                origin: a.origin.unwrap_or_else(|| "agente".to_string()),
                store_copy: a.store_copy.unwrap_or(false),
            };
            to_value(
                incident_import_evidence(
                    app.clone(),
                    state_of(app)?,
                    a.case_id,
                    a.grant_token,
                    input,
                )
                .await?,
            )
        }
        "incident_export" => {
            let a: IncidentExportArgs = parse(arguments)?;
            to_value(incident_export(app.clone(), state_of(app)?, a.case_id, a.format).await?)
        }
        // `incident_case_edit` covers many operations (case, evidence, timeline, relations,
        // removals) and its schema does not name one. An agent cannot choose a single command
        // safely, so it is refused until the descriptor declares an explicit operation.
        "incident_case_edit" => Err(KatiaError::Unavailable(
            "incident_case_edit requiere una operación explícita y no está disponible para agentes"
                .into(),
        )),
        _ => Err(KatiaError::Unavailable(format!(
            "la herramienta `{name}` no tiene ejecutor"
        ))),
    }
}

fn parse<T: DeserializeOwned>(arguments: &Value) -> KatiaResult<T> {
    // The message never echoes the values: arguments may contain tokens or user content.
    serde_json::from_value(arguments.clone())
        .map_err(|_| KatiaError::InvalidInput("argumentos no válidos para la herramienta".into()))
}

fn to_value<T: serde::Serialize>(value: T) -> KatiaResult<Value> {
    serde_json::to_value(value)
        .map_err(|_| KatiaError::Internal("no se pudo serializar el resultado".into()))
}

#[derive(Deserialize)]
struct LinkInspectArgs {
    url: String,
    remote: Option<bool>,
}

#[derive(Deserialize)]
struct LinkRemoteArgs {
    url: String,
}

#[derive(Deserialize)]
struct LinkQrArgs {
    // The schema of `link_qr_read` names this `file_token`; the command takes `token`.
    file_token: String,
}

#[derive(Deserialize)]
struct PhishingTextArgs {
    kind: InputKind,
    content: String,
}

#[derive(Deserialize)]
struct TokenArgs {
    token: String,
}

#[derive(Deserialize)]
struct PrivacyCleanArgs {
    token: String,
    expected_sha256: String,
}

#[derive(Deserialize)]
struct ThreatArgs {
    value: String,
}

#[derive(Deserialize)]
struct MalwareAnalyzeArgs {
    token: String,
    run_yara: Option<bool>,
}

#[derive(Deserialize)]
struct YaraImportArgs {
    token: String,
    origin: Option<String>,
    category: Option<String>,
}

#[derive(Deserialize)]
struct DomainArgs {
    domain: String,
}

#[derive(Deserialize)]
struct GrantTokenArgs {
    grant_token: String,
}

#[derive(Deserialize)]
struct EvidenceImportArgs {
    grant_token: String,
    case_id: String,
    kind: EvidenceKind,
    store_copy: Option<bool>,
    label: Option<String>,
    origin: Option<String>,
}

#[derive(Deserialize)]
struct IncidentExportArgs {
    case_id: String,
    format: ExportFormat,
}
