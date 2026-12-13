//! Use cases of the incident module. This is the only write path: every mutation runs in one
//! transaction together with its append-only change-log rows, and then records an audit event.
//!
//! Removals are soft. Integrity fields of imported evidence are immutable (also enforced by a
//! SQLite trigger). Original files are opened read-only and never modified.

use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, NaiveDate, Utc};
use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::result::AnalysisResult;
use katia_core::safe_fs::{self, ValidatedFile};
use katia_core::{KatiaError, KatiaResult};
use serde::Serialize;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::export;
use crate::model::{
    CaseDetail, CasePatch, CaseStatus, CaseSummary, EntityKind, EntityRef, EvidenceItem,
    EvidenceKind, EvidencePatch, ExportArtifact, ExportFormat, HashAlgorithm, IncidentCase,
    IndicatorRecord, NewCase, NewEvidence, NewRelation, NewTimelineEntry, Relation, TimelineEntry,
    TimelinePatch, to_text,
};
use crate::repo::{self, ChangeEntry, EvidenceRow};
use crate::validate::{
    self, MAX_LONG, MAX_NAME, MAX_ORIGIN, MAX_REASON, MAX_RESULT_JSON_BYTES, MAX_SHORT,
};
use crate::vault;
use crate::{TOOL_CASE_EDIT, TOOL_EVIDENCE_IMPORT, TOOL_EXPORT};

const ACTOR_USER: &str = "usuario";
const ACTOR_SYSTEM: &str = "sistema";
const TARGET_CASE: &str = "incident_case";

/// Options for importing a file or screenshot.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// `File` or `Screenshot`. Screenshots must have a PNG, JPEG, GIF or WEBP signature.
    pub kind: EvidenceKind,
    /// Defaults to the original file name.
    pub label: Option<String>,
    pub origin: String,
    /// Copy the file into the case vault (hash-verified, read-only). The original is untouched.
    pub store_copy: bool,
}

/// Where a change happened, shared by every field edit of one operation.
#[derive(Clone, Copy)]
struct Scope {
    case_id: Uuid,
    entity: &'static str,
    entity_id: Uuid,
    actor: &'static str,
    at: DateTime<Utc>,
}

impl Scope {
    fn change(
        self,
        action: &'static str,
        field: Option<&'static str>,
        old_value: Option<String>,
        new_value: Option<String>,
    ) -> ChangeEntry {
        ChangeEntry {
            case_id: self.case_id,
            entity_kind: self.entity,
            entity_id: self.entity_id,
            action,
            field,
            old_value,
            new_value,
            actor: self.actor,
            at: self.at,
        }
    }
}

/// Text used in the change log for a value. Null (absent optional) is the empty string.
fn text_of<T: Serialize>(value: &T) -> KatiaResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        Ok(serde_json::Value::Null) => Ok(String::new()),
        Ok(other) => Ok(other.to_string()),
        Err(_) => Err(KatiaError::Internal("serialización de un valor".into())),
    }
}

/// Assigns `next` to `slot` only if it differs, recording old and new values in `changes`.
fn apply<T>(
    scope: Scope,
    changes: &mut Vec<ChangeEntry>,
    field: &'static str,
    slot: &mut T,
    next: T,
) -> KatiaResult<()>
where
    T: Serialize + PartialEq,
{
    if *slot == next {
        return Ok(());
    }
    let old = text_of(&*slot)?;
    let new = text_of(&next)?;
    changes.push(scope.change("updated", Some(field), Some(old), Some(new)));
    *slot = next;
    Ok(())
}

/// Comma-separated list of the fields changed by an operation (names only, never values).
fn changed_fields(changes: &[ChangeEntry]) -> String {
    let names: Vec<&str> = changes.iter().filter_map(|change| change.field).collect();
    format!("campos: {}", names.join(", "))
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn new_reference() -> String {
    let hex = Uuid::new_v4().simple().to_string();
    format!("EV-{}", hex[..12].to_ascii_uppercase())
}

fn required_value(value: Option<String>, field: &str) -> KatiaResult<String> {
    value
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| KatiaError::InvalidInput(format!("el campo {field} es obligatorio")))
}

fn is_tool_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Indicators associated with the active evidence of a case.
fn indicators_of(evidence: &[EvidenceItem]) -> Vec<IndicatorRecord> {
    let mut out = Vec::new();
    for item in evidence.iter().filter(|item| item.removed.is_none()) {
        match item.kind {
            EvidenceKind::Hash | EvidenceKind::Domain | EvidenceKind::Url | EvidenceKind::Ip => {
                out.push(IndicatorRecord {
                    evidence_reference: item.reference.clone(),
                    indicator_type: to_text(&item.kind).unwrap_or_default(),
                    value: item.value.clone().unwrap_or_default(),
                    description: item.label.clone(),
                    source: item.origin.clone(),
                    severity: None,
                    confidence: None,
                    verdict: None,
                });
            }
            EvidenceKind::File => {
                out.push(IndicatorRecord {
                    evidence_reference: item.reference.clone(),
                    indicator_type: "file".into(),
                    value: item.sha256.clone().unwrap_or_default(),
                    description: item.label.clone(),
                    source: item.origin.clone(),
                    severity: None,
                    confidence: None,
                    verdict: None,
                });
            }
            EvidenceKind::AnalysisResult => {
                if let Some(result) = &item.result {
                    for indicator in &result.indicators {
                        out.push(IndicatorRecord {
                            evidence_reference: item.reference.clone(),
                            indicator_type: indicator.kind.clone(),
                            value: indicator.title.clone(),
                            description: indicator.detail.clone(),
                            source: item.origin.clone(),
                            severity: Some(indicator.severity),
                            confidence: Some(indicator.confidence),
                            verdict: Some(result.verdict),
                        });
                    }
                }
            }
            EvidenceKind::Screenshot | EvidenceKind::Note => {}
        }
    }
    out
}

/// Incident case service. `A` is the audit sink (the SQLite one in the app).
pub struct IncidentService<A: AuditSink> {
    pool: SqlitePool,
    audit: A,
    vault_root: PathBuf,
}

impl<A: AuditSink> IncidentService<A> {
    /// `vault_root` is the directory that holds one subdirectory per case identifier.
    pub fn new(pool: SqlitePool, audit: A, vault_root: PathBuf) -> Self {
        Self {
            pool,
            audit,
            vault_root,
        }
    }

    pub async fn list_cases(&self) -> KatiaResult<Vec<CaseSummary>> {
        repo::list_summaries(&self.pool).await
    }

    pub async fn create_case(&self, input: NewCase) -> KatiaResult<IncidentCase> {
        let name = validate::required_text(&input.name, "nombre", MAX_NAME)?;
        let description =
            validate::optional_text(input.description.as_deref(), "descripción", MAX_LONG)?;
        let observations =
            validate::optional_text(input.observations.as_deref(), "observaciones", MAX_LONG)?;
        let now = Utc::now();
        let opened_on = match input
            .opened_on
            .as_deref()
            .filter(|text| !text.trim().is_empty())
        {
            Some(text) => validate::parse_date(text)?,
            None => now.date_naive(),
        };
        let identifier = self.unused_identifier(opened_on).await?;
        let case = IncidentCase {
            id: Uuid::new_v4(),
            identifier,
            name,
            description,
            opened_on: opened_on.format("%Y-%m-%d").to_string(),
            status: input.status.unwrap_or(CaseStatus::Open),
            priority: input.priority,
            category: input.category,
            observations,
            created_at: now,
            updated_at: now,
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::insert_case(&mut tx, &case).await?;
        repo::insert_change(
            &mut tx,
            Scope {
                case_id: case.id,
                entity: "case",
                entity_id: case.id,
                actor: ACTOR_USER,
                at: now,
            }
            .change("created", None, None, None),
        )
        .await?;
        tx.commit()
            .await
            .map_err(repo::storage("confirmar el caso"))?;
        self.audit_case(&case, "incident.case_created", TOOL_CASE_EDIT, None)
            .await?;
        Ok(case)
    }

    pub async fn get_case(&self, case_id: Uuid) -> KatiaResult<CaseDetail> {
        let case = self.require_case(case_id).await?;
        let evidence = repo::load_evidence(&self.pool, case_id).await?;
        let timeline = repo::load_timeline(&self.pool, case_id).await?;
        let relations = repo::load_relations(&self.pool, case_id).await?;
        let history = repo::load_changes(&self.pool, case_id).await?;
        let indicators = indicators_of(&evidence);
        Ok(CaseDetail {
            case,
            evidence,
            timeline,
            relations,
            indicators,
            history,
        })
    }

    pub async fn update_case(&self, case_id: Uuid, patch: CasePatch) -> KatiaResult<IncidentCase> {
        let mut case = self.require_case(case_id).await?;
        let scope = Scope {
            case_id,
            entity: "case",
            entity_id: case_id,
            actor: ACTOR_USER,
            at: Utc::now(),
        };
        let mut changes = Vec::new();
        if let Some(name) = patch.name {
            let name = validate::required_text(&name, "nombre", MAX_NAME)?;
            apply(scope, &mut changes, "name", &mut case.name, name)?;
        }
        if let Some(description) = patch.description {
            let text = validate::optional_text(Some(&description), "descripción", MAX_LONG)?;
            apply(
                scope,
                &mut changes,
                "description",
                &mut case.description,
                text,
            )?;
        }
        if let Some(observations) = patch.observations {
            let text = validate::optional_text(Some(&observations), "observaciones", MAX_LONG)?;
            apply(
                scope,
                &mut changes,
                "observations",
                &mut case.observations,
                text,
            )?;
        }
        if let Some(status) = patch.status {
            apply(scope, &mut changes, "status", &mut case.status, status)?;
        }
        if let Some(priority) = patch.priority {
            apply(
                scope,
                &mut changes,
                "priority",
                &mut case.priority,
                priority,
            )?;
        }
        if let Some(category) = patch.category {
            apply(
                scope,
                &mut changes,
                "category",
                &mut case.category,
                category,
            )?;
        }
        if changes.is_empty() {
            return Ok(case);
        }
        let fields = changed_fields(&changes);
        case.updated_at = scope.at;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::update_case(&mut tx, &case).await?;
        for change in changes.drain(..) {
            repo::insert_change(&mut tx, change).await?;
        }
        tx.commit()
            .await
            .map_err(repo::storage("confirmar el caso"))?;
        self.audit_case(
            &case,
            "incident.case_updated",
            TOOL_CASE_EDIT,
            Some(&fields),
        )
        .await?;
        Ok(case)
    }

    /// Adds a manual indicator (hash, domain, URL, IP) or a technical note.
    pub async fn add_manual_evidence(
        &self,
        case_id: Uuid,
        input: NewEvidence,
    ) -> KatiaResult<EvidenceItem> {
        let case = self.require_case(case_id).await?;
        let label = validate::required_text(&input.label, "etiqueta", MAX_SHORT)?;
        let origin = validate::optional_text(input.origin.as_deref(), "origen", MAX_ORIGIN)?;
        let origin = if origin.is_empty() {
            "Entrada manual del analista".to_string()
        } else {
            origin
        };
        let notes = validate::optional_text(input.notes.as_deref(), "notas", MAX_LONG)?;
        let (value, algorithm) = match input.kind {
            EvidenceKind::Hash => {
                let (algorithm, digest) =
                    validate::normalize_hash(&required_value(input.value, "valor")?)?;
                (Some(digest), Some(algorithm))
            }
            EvidenceKind::Domain => (
                Some(validate::normalize_domain(&required_value(
                    input.value,
                    "valor",
                )?)?),
                None,
            ),
            EvidenceKind::Url => (
                Some(validate::normalize_url(&required_value(
                    input.value,
                    "valor",
                )?)?),
                None,
            ),
            EvidenceKind::Ip => (
                Some(validate::normalize_ip(&required_value(
                    input.value,
                    "valor",
                )?)?),
                None,
            ),
            EvidenceKind::Note => {
                if notes.is_empty() {
                    return Err(KatiaError::InvalidInput(
                        "la nota técnica no puede estar vacía".into(),
                    ));
                }
                (None, None)
            }
            EvidenceKind::File | EvidenceKind::Screenshot | EvidenceKind::AnalysisResult => {
                return Err(KatiaError::InvalidInput(
                    "este tipo de evidencia se incorpora desde su herramienta o mediante importación".into(),
                ));
            }
        };
        let now = Utc::now();
        let item = EvidenceItem {
            id: Uuid::new_v4(),
            case_id,
            reference: new_reference(),
            kind: input.kind,
            label,
            value,
            hash_algorithm: algorithm,
            sha256: None,
            file_size: None,
            media_type: None,
            stored_copy: false,
            origin,
            source_module: None,
            verdict: None,
            risk: None,
            result: None,
            notes,
            imported_at: now,
            removed: None,
        };
        self.persist_evidence(&case, &item, None, None).await?;
        self.audit_case(
            &case,
            "incident.evidence_added",
            TOOL_CASE_EDIT,
            Some(&item.reference),
        )
        .await?;
        Ok(item)
    }

    /// Imports a granted file. The file is read once, hashed, optionally copied into the vault
    /// with verification, and recorded. The original is never written.
    pub async fn import_file(
        &self,
        case_id: Uuid,
        file: &ValidatedFile,
        max_bytes: u64,
        options: ImportOptions,
    ) -> KatiaResult<EvidenceItem> {
        if !matches!(options.kind, EvidenceKind::File | EvidenceKind::Screenshot) {
            return Err(KatiaError::InvalidInput(
                "tipo de importación no admitido".into(),
            ));
        }
        let case = self.require_case(case_id).await?;
        let origin = validate::required_text(&options.origin, "origen", MAX_ORIGIN)?;
        let bytes = safe_fs::read_bounded(file, max_bytes)?;
        let media_type = vault::detect_image_type(&bytes).map(str::to_string);
        if options.kind == EvidenceKind::Screenshot && media_type.is_none() {
            return Err(KatiaError::InvalidInput(
                "la captura debe ser un archivo PNG, JPEG, GIF o WEBP".into(),
            ));
        }
        let file_name = file.display_name();
        let label = match options
            .label
            .as_deref()
            .filter(|text| !text.trim().is_empty())
        {
            Some(text) => validate::required_text(text, "etiqueta", MAX_SHORT)?,
            None => validate::required_text(
                &truncate_chars(&file_name, MAX_SHORT),
                "etiqueta",
                MAX_SHORT,
            )?,
        };
        let sha256 = vault::sha256_hex(&bytes);
        let reference = new_reference();
        let vault_file = format!("{reference}.bin");
        let vault_dir = self.vault_root.join(&case.identifier);
        if options.store_copy {
            vault::store_verified_copy(&vault_dir, &vault_file, &bytes, &sha256)?;
        }
        let stored_name = options.store_copy.then_some(vault_file.as_str());
        let now = Utc::now();
        let item = EvidenceItem {
            id: Uuid::new_v4(),
            case_id,
            reference,
            kind: options.kind,
            label,
            value: Some(file_name),
            hash_algorithm: Some(HashAlgorithm::Sha256),
            sha256: Some(sha256),
            file_size: Some(u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
            media_type,
            stored_copy: options.store_copy,
            origin,
            source_module: None,
            verdict: None,
            risk: None,
            result: None,
            notes: String::new(),
            imported_at: now,
            removed: None,
        };
        if let Err(error) = self.persist_evidence(&case, &item, stored_name, None).await {
            if options.store_copy {
                let _ = fs::remove_file(vault_dir.join(&vault_file));
            }
            return Err(error);
        }
        let detail = format!(
            "sha256 registrado; copia en bóveda: {}",
            if options.store_copy { "sí" } else { "no" }
        );
        self.audit_case(
            &case,
            "incident.evidence_imported",
            TOOL_EVIDENCE_IMPORT,
            Some(&format!("{} {detail}", item.reference)),
        )
        .await?;
        Ok(item)
    }

    /// Imports an analysis result produced by another module. Stored as JSON, never as a detection.
    pub async fn import_analysis_result(
        &self,
        case_id: Uuid,
        result: &AnalysisResult,
    ) -> KatiaResult<EvidenceItem> {
        let case = self.require_case(case_id).await?;
        let tool = result.tool.trim().to_string();
        if !is_tool_name(&tool) {
            return Err(KatiaError::InvalidInput(
                "nombre de módulo no válido".into(),
            ));
        }
        let json = serde_json::to_string(result)
            .map_err(|_| KatiaError::Internal("serialización del resultado".into()))?;
        if json.len() > MAX_RESULT_JSON_BYTES {
            return Err(KatiaError::InvalidInput(
                "el resultado supera el tamaño admitido".into(),
            ));
        }
        let item = EvidenceItem {
            id: Uuid::new_v4(),
            case_id,
            reference: new_reference(),
            kind: EvidenceKind::AnalysisResult,
            label: format!("Resultado del módulo {tool}"),
            value: Some(tool.clone()),
            hash_algorithm: None,
            sha256: None,
            file_size: None,
            media_type: None,
            stored_copy: false,
            origin: format!("Módulo {tool}"),
            source_module: Some(tool.clone()),
            verdict: Some(result.verdict),
            risk: Some(result.risk),
            result: Some(result.clone()),
            notes: String::new(),
            imported_at: Utc::now(),
            removed: None,
        };
        self.persist_evidence(&case, &item, None, Some(&json))
            .await?;
        self.audit_case_as(
            &case,
            AuditActor::System,
            "incident.result_imported",
            TOOL_CASE_EDIT,
            Some(&format!("{} resultado de {tool}", item.reference)),
        )
        .await?;
        Ok(item)
    }

    pub async fn update_evidence(
        &self,
        case_id: Uuid,
        evidence_id: Uuid,
        patch: EvidencePatch,
    ) -> KatiaResult<EvidenceItem> {
        let case = self.require_case(case_id).await?;
        let mut item = self.require_active_evidence(case_id, evidence_id).await?;
        let scope = Scope {
            case_id,
            entity: "evidence",
            entity_id: evidence_id,
            actor: ACTOR_USER,
            at: Utc::now(),
        };
        let mut changes = Vec::new();
        if let Some(label) = patch.label {
            let label = validate::required_text(&label, "etiqueta", MAX_SHORT)?;
            apply(scope, &mut changes, "label", &mut item.label, label)?;
        }
        if let Some(origin) = patch.origin {
            let origin = validate::required_text(&origin, "origen", MAX_ORIGIN)?;
            apply(scope, &mut changes, "origin", &mut item.origin, origin)?;
        }
        if let Some(notes) = patch.notes {
            let notes = validate::optional_text(Some(&notes), "notas", MAX_LONG)?;
            apply(scope, &mut changes, "notes", &mut item.notes, notes)?;
        }
        if changes.is_empty() {
            return Ok(item);
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::update_evidence_text(&mut tx, evidence_id, &item.label, &item.origin, &item.notes)
            .await?;
        for change in changes.drain(..) {
            repo::insert_change(&mut tx, change).await?;
        }
        repo::touch_case(&mut tx, case_id, scope.at).await?;
        tx.commit()
            .await
            .map_err(repo::storage("confirmar la evidencia"))?;
        self.audit_case(
            &case,
            "incident.evidence_updated",
            TOOL_CASE_EDIT,
            Some(&item.reference),
        )
        .await?;
        Ok(item)
    }

    /// Retires evidence with a reason. The item, its hash and any vault copy are kept.
    pub async fn remove_evidence(
        &self,
        case_id: Uuid,
        evidence_id: Uuid,
        reason: &str,
    ) -> KatiaResult<()> {
        let reason = validate::required_text(reason, "motivo", MAX_REASON)?;
        let case = self.require_case(case_id).await?;
        let item = self.require_active_evidence(case_id, evidence_id).await?;
        let now = Utc::now();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::mark_evidence_removed(&mut tx, evidence_id, now, &reason).await?;
        repo::insert_change(
            &mut tx,
            Scope {
                case_id,
                entity: "evidence",
                entity_id: evidence_id,
                actor: ACTOR_USER,
                at: now,
            }
            .change("removed", Some("removal_reason"), None, Some(reason)),
        )
        .await?;
        repo::touch_case(&mut tx, case_id, now).await?;
        tx.commit()
            .await
            .map_err(repo::storage("retirar la evidencia"))?;
        self.audit_case(
            &case,
            "incident.evidence_removed",
            TOOL_CASE_EDIT,
            Some(&item.reference),
        )
        .await
    }

    pub async fn add_timeline_entry(
        &self,
        case_id: Uuid,
        input: NewTimelineEntry,
    ) -> KatiaResult<TimelineEntry> {
        let case = self.require_case(case_id).await?;
        let occurred_at = validate::parse_event_time(&input.occurred_at)?;
        let event = validate::required_text(&input.event, "evento", MAX_SHORT)?;
        let author = validate::required_text(&input.author, "autor", MAX_NAME)?;
        let source = validate::required_text(&input.source, "fuente", MAX_SHORT)?;
        let description =
            validate::optional_text(input.description.as_deref(), "descripción", MAX_LONG)?;
        if let Some(evidence_id) = input.evidence_id {
            self.require_active_evidence(case_id, evidence_id).await?;
        }
        let now = Utc::now();
        let entry = TimelineEntry {
            id: Uuid::new_v4(),
            case_id,
            occurred_at,
            event,
            evidence_id: input.evidence_id,
            author,
            source,
            description,
            created_at: now,
            updated_at: now,
            removed: None,
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::insert_timeline(&mut tx, &entry).await?;
        repo::insert_change(
            &mut tx,
            Scope {
                case_id,
                entity: "timeline",
                entity_id: entry.id,
                actor: ACTOR_USER,
                at: now,
            }
            .change("created", None, None, None),
        )
        .await?;
        repo::touch_case(&mut tx, case_id, now).await?;
        tx.commit()
            .await
            .map_err(repo::storage("registrar la cronología"))?;
        self.audit_case(&case, "incident.timeline_added", TOOL_CASE_EDIT, None)
            .await?;
        Ok(entry)
    }

    pub async fn update_timeline_entry(
        &self,
        case_id: Uuid,
        entry_id: Uuid,
        patch: TimelinePatch,
    ) -> KatiaResult<TimelineEntry> {
        let case = self.require_case(case_id).await?;
        let mut entry = self.require_active_timeline(case_id, entry_id).await?;
        let scope = Scope {
            case_id,
            entity: "timeline",
            entity_id: entry_id,
            actor: ACTOR_USER,
            at: Utc::now(),
        };
        let mut changes = Vec::new();
        if let Some(occurred_at) = patch.occurred_at {
            let occurred_at = validate::parse_event_time(&occurred_at)?;
            apply(
                scope,
                &mut changes,
                "occurred_at",
                &mut entry.occurred_at,
                occurred_at,
            )?;
        }
        if let Some(event) = patch.event {
            let event = validate::required_text(&event, "evento", MAX_SHORT)?;
            apply(scope, &mut changes, "event", &mut entry.event, event)?;
        }
        if let Some(author) = patch.author {
            let author = validate::required_text(&author, "autor", MAX_NAME)?;
            apply(scope, &mut changes, "author", &mut entry.author, author)?;
        }
        if let Some(source) = patch.source {
            let source = validate::required_text(&source, "fuente", MAX_SHORT)?;
            apply(scope, &mut changes, "source", &mut entry.source, source)?;
        }
        if let Some(description) = patch.description {
            let description = validate::optional_text(Some(&description), "descripción", MAX_LONG)?;
            apply(
                scope,
                &mut changes,
                "description",
                &mut entry.description,
                description,
            )?;
        }
        if patch.clear_evidence == Some(true) {
            apply(
                scope,
                &mut changes,
                "evidence_id",
                &mut entry.evidence_id,
                None,
            )?;
        } else if let Some(evidence_id) = patch.evidence_id {
            self.require_active_evidence(case_id, evidence_id).await?;
            apply(
                scope,
                &mut changes,
                "evidence_id",
                &mut entry.evidence_id,
                Some(evidence_id),
            )?;
        }
        if changes.is_empty() {
            return Ok(entry);
        }
        entry.updated_at = scope.at;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::update_timeline(&mut tx, &entry).await?;
        for change in changes.drain(..) {
            repo::insert_change(&mut tx, change).await?;
        }
        repo::touch_case(&mut tx, case_id, scope.at).await?;
        tx.commit()
            .await
            .map_err(repo::storage("actualizar la cronología"))?;
        self.audit_case(&case, "incident.timeline_updated", TOOL_CASE_EDIT, None)
            .await?;
        Ok(entry)
    }

    pub async fn remove_timeline_entry(
        &self,
        case_id: Uuid,
        entry_id: Uuid,
        reason: &str,
    ) -> KatiaResult<()> {
        let reason = validate::required_text(reason, "motivo", MAX_REASON)?;
        let case = self.require_case(case_id).await?;
        self.require_active_timeline(case_id, entry_id).await?;
        let now = Utc::now();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::mark_timeline_removed(&mut tx, entry_id, now, &reason).await?;
        repo::insert_change(
            &mut tx,
            Scope {
                case_id,
                entity: "timeline",
                entity_id: entry_id,
                actor: ACTOR_USER,
                at: now,
            }
            .change("removed", Some("removal_reason"), None, Some(reason)),
        )
        .await?;
        repo::touch_case(&mut tx, case_id, now).await?;
        tx.commit()
            .await
            .map_err(repo::storage("retirar la cronología"))?;
        self.audit_case(&case, "incident.timeline_removed", TOOL_CASE_EDIT, None)
            .await
    }

    pub async fn add_relation(&self, case_id: Uuid, input: NewRelation) -> KatiaResult<Relation> {
        let case = self.require_case(case_id).await?;
        let from = self.check_entity(case_id, input.from).await?;
        let to = self.check_entity(case_id, input.to).await?;
        let note = validate::optional_text(input.note.as_deref(), "nota", MAX_LONG)?;
        let now = Utc::now();
        let relation = Relation {
            id: Uuid::new_v4(),
            case_id,
            from,
            to,
            relation: input.relation,
            note,
            created_at: now,
            removed: None,
        };
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::insert_relation(&mut tx, &relation).await?;
        repo::insert_change(
            &mut tx,
            Scope {
                case_id,
                entity: "relation",
                entity_id: relation.id,
                actor: ACTOR_USER,
                at: now,
            }
            .change("created", None, None, None),
        )
        .await?;
        repo::touch_case(&mut tx, case_id, now).await?;
        tx.commit()
            .await
            .map_err(repo::storage("registrar la relación"))?;
        self.audit_case(&case, "incident.relation_added", TOOL_CASE_EDIT, None)
            .await?;
        Ok(relation)
    }

    pub async fn remove_relation(
        &self,
        case_id: Uuid,
        relation_id: Uuid,
        reason: &str,
    ) -> KatiaResult<()> {
        let reason = validate::required_text(reason, "motivo", MAX_REASON)?;
        let case = self.require_case(case_id).await?;
        let relation = repo::find_relation(&self.pool, case_id, relation_id)
            .await?
            .ok_or_else(|| KatiaError::NotFound("relación del caso".into()))?;
        if relation.removed.is_some() {
            return Err(KatiaError::InvalidInput(
                "la relación ya está retirada".into(),
            ));
        }
        let now = Utc::now();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::mark_relation_removed(&mut tx, relation_id, now, &reason).await?;
        repo::insert_change(
            &mut tx,
            Scope {
                case_id,
                entity: "relation",
                entity_id: relation_id,
                actor: ACTOR_USER,
                at: now,
            }
            .change("removed", Some("removal_reason"), None, Some(reason)),
        )
        .await?;
        repo::touch_case(&mut tx, case_id, now).await?;
        tx.commit()
            .await
            .map_err(repo::storage("retirar la relación"))?;
        self.audit_case(&case, "incident.relation_removed", TOOL_CASE_EDIT, None)
            .await
    }

    /// Renders an export. The caller writes it to a location chosen by the user.
    pub async fn export(&self, case_id: Uuid, format: ExportFormat) -> KatiaResult<ExportArtifact> {
        let detail = self.get_case(case_id).await?;
        let stem = format!("katia-{}", detail.case.identifier);
        let generated_at = Utc::now();
        let (file_name, media_type, content) = match format {
            ExportFormat::Json => (
                format!("{stem}.json"),
                "application/json",
                export::case_json(&detail, generated_at)?,
            ),
            ExportFormat::IndicatorsCsv => (
                format!("{stem}-indicadores.csv"),
                "text/csv",
                export::indicators_csv(&detail.indicators),
            ),
            ExportFormat::TimelineCsv => (
                format!("{stem}-cronologia.csv"),
                "text/csv",
                export::timeline_csv(&detail.timeline, &detail.evidence),
            ),
            ExportFormat::InventoryCsv => (
                format!("{stem}-evidencias.csv"),
                "text/csv",
                export::inventory_csv(&detail.evidence),
            ),
            ExportFormat::HtmlReport => (
                format!("{stem}-informe.html"),
                "text/html",
                export::html_report(&detail, generated_at),
            ),
        };
        Ok(ExportArtifact {
            file_name,
            media_type,
            content,
        })
    }

    /// Records that an export was written. Called by the command layer after the file is saved.
    pub async fn record_export(&self, case_id: Uuid, format: ExportFormat) -> KatiaResult<()> {
        let case = self.require_case(case_id).await?;
        let format_text = to_text(&format)?;
        self.audit_case(&case, "incident.exported", TOOL_EXPORT, Some(&format_text))
            .await
    }

    // ---- internals -----------------------------------------------------------------------

    async fn require_case(&self, case_id: Uuid) -> KatiaResult<IncidentCase> {
        repo::load_case(&self.pool, case_id)
            .await?
            .ok_or_else(|| KatiaError::NotFound("caso de incidente".into()))
    }

    async fn require_active_evidence(
        &self,
        case_id: Uuid,
        evidence_id: Uuid,
    ) -> KatiaResult<EvidenceItem> {
        let item = repo::find_evidence(&self.pool, case_id, evidence_id)
            .await?
            .ok_or_else(|| KatiaError::NotFound("evidencia del caso".into()))?;
        if item.removed.is_some() {
            return Err(KatiaError::InvalidInput(
                "la evidencia está retirada".into(),
            ));
        }
        Ok(item)
    }

    async fn require_active_timeline(
        &self,
        case_id: Uuid,
        entry_id: Uuid,
    ) -> KatiaResult<TimelineEntry> {
        let entry = repo::find_timeline(&self.pool, case_id, entry_id)
            .await?
            .ok_or_else(|| KatiaError::NotFound("entrada de la cronología".into()))?;
        if entry.removed.is_some() {
            return Err(KatiaError::InvalidInput("la entrada está retirada".into()));
        }
        Ok(entry)
    }

    async fn unused_identifier(&self, opened_on: NaiveDate) -> KatiaResult<String> {
        for _ in 0..5 {
            let hex = Uuid::new_v4().simple().to_string();
            let identifier = format!(
                "INC-{}-{}",
                opened_on.format("%Y%m%d"),
                hex[..6].to_ascii_uppercase()
            );
            if !repo::identifier_exists(&self.pool, &identifier).await? {
                return Ok(identifier);
            }
        }
        Err(KatiaError::Internal(
            "no se pudo generar un identificador único".into(),
        ))
    }

    /// Validates an endpoint of a relation and returns its normalized form.
    async fn check_entity(&self, case_id: Uuid, entity: EntityRef) -> KatiaResult<EntityRef> {
        let raw = entity.value.trim();
        let value = match entity.kind {
            EntityKind::Domain => validate::normalize_domain(raw)?,
            EntityKind::Ip => validate::normalize_ip(raw)?,
            EntityKind::Url => validate::normalize_url(raw)?,
            EntityKind::Hash => validate::normalize_hash(raw)?.1,
            EntityKind::File => {
                let reference = raw.to_ascii_uppercase();
                if !validate::is_evidence_reference(&reference) {
                    return Err(KatiaError::InvalidInput(
                        "la referencia de archivo no es válida".into(),
                    ));
                }
                let found = repo::load_evidence(&self.pool, case_id)
                    .await?
                    .into_iter()
                    .any(|item| {
                        item.reference == reference
                            && item.removed.is_none()
                            && matches!(item.kind, EvidenceKind::File | EvidenceKind::Screenshot)
                    });
                if !found {
                    return Err(KatiaError::NotFound("archivo o captura del caso".into()));
                }
                reference
            }
            EntityKind::Event => {
                let id = Uuid::parse_str(raw).map_err(|_| {
                    KatiaError::InvalidInput("el identificador del evento no es válido".into())
                })?;
                self.require_active_timeline(case_id, id).await?;
                id.to_string()
            }
            EntityKind::Case => {
                let identifier = raw.to_ascii_uppercase();
                if !validate::is_case_identifier(&identifier) {
                    return Err(KatiaError::InvalidInput(
                        "el identificador de caso no es válido".into(),
                    ));
                }
                if repo::case_id_by_identifier(&self.pool, &identifier)
                    .await?
                    .is_none()
                {
                    return Err(KatiaError::NotFound("caso relacionado".into()));
                }
                identifier
            }
        };
        Ok(EntityRef {
            kind: entity.kind,
            value,
        })
    }

    /// Writes an evidence row and its creation change, touching the case, in one transaction.
    async fn persist_evidence(
        &self,
        case: &IncidentCase,
        item: &EvidenceItem,
        vault_file: Option<&str>,
        result_json: Option<&str>,
    ) -> KatiaResult<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(repo::storage("iniciar transacción"))?;
        repo::insert_evidence(
            &mut tx,
            EvidenceRow {
                item,
                vault_file,
                result_json,
            },
        )
        .await?;
        repo::insert_change(
            &mut tx,
            Scope {
                case_id: case.id,
                entity: "evidence",
                entity_id: item.id,
                actor: if item.kind == EvidenceKind::AnalysisResult {
                    ACTOR_SYSTEM
                } else {
                    ACTOR_USER
                },
                at: item.imported_at,
            }
            .change("created", None, None, None),
        )
        .await?;
        repo::touch_case(&mut tx, case.id, item.imported_at).await?;
        tx.commit()
            .await
            .map_err(repo::storage("registrar la evidencia"))?;
        Ok(())
    }

    async fn audit_case(
        &self,
        case: &IncidentCase,
        action: &str,
        tool: &str,
        detail: Option<&str>,
    ) -> KatiaResult<()> {
        self.audit_case_as(case, AuditActor::User, action, tool, detail)
            .await
    }

    async fn audit_case_as(
        &self,
        case: &IncidentCase,
        actor: AuditActor,
        action: &str,
        tool: &str,
        detail: Option<&str>,
    ) -> KatiaResult<()> {
        let mut event = AuditEvent::new(actor, action, AuditOutcome::Success)
            .with_tool(tool)
            .with_target(TARGET_CASE, case.identifier.clone());
        if let Some(detail) = detail {
            event = event.with_detail(truncate_chars(detail, 300));
        }
        self.audit.record(event).await
    }
}

/// Attaches an analysis result from any module to a case. Other tools call this function.
pub async fn import_analysis_result<A: AuditSink>(
    service: &IncidentService<A>,
    case_id: Uuid,
    result: &AnalysisResult,
) -> KatiaResult<EvidenceItem> {
    service.import_analysis_result(case_id, result).await
}
