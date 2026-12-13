//! SQLite access for the incident module. Runtime queries only (no `query!` macros).
//! Reads take the pool; writes take a connection so they can run inside a transaction together
//! with their change-log rows. SQL errors are reduced to generic messages.

use chrono::{DateTime, Utc};
use katia_core::result::{AnalysisResult, RiskLevel, Verdict};
use katia_core::{KatiaError, KatiaResult};
use katia_database::time_text;
use sqlx::sqlite::SqliteRow;
use sqlx::{AssertSqlSafe, Row, SqliteConnection, SqlitePool};
use uuid::Uuid;

use crate::model::{
    CaseStatus, CaseSummary, Category, ChangeRecord, EntityKind, EntityRef, EvidenceItem,
    EvidenceKind, HashAlgorithm, IncidentCase, Priority, Relation, RelationKind, Removal,
    TimelineEntry, from_text, to_text,
};

/// The column lists and table names in this module are compile-time constants; `AssertSqlSafe`
/// only joins them. No user input is ever interpolated into SQL.
pub(crate) type Conn = SqliteConnection;

pub(crate) fn storage(operation: &'static str) -> impl FnOnce(sqlx::Error) -> KatiaError {
    move |_error| {
        tracing::warn!(operation, "fallo de base de datos en incidentes");
        KatiaError::Storage(format!("fallo al {operation}"))
    }
}

fn get<'r, T>(row: &'r SqliteRow, column: &str) -> KatiaResult<T>
where
    T: sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    row.try_get(column)
        .map_err(|_| KatiaError::Storage("lectura de fila de incidentes no válida".into()))
}

fn uuid_of(text: &str) -> KatiaResult<Uuid> {
    Uuid::parse_str(text)
        .map_err(|_| KatiaError::Storage("identificador almacenado no válido".into()))
}

fn time_of(text: &str) -> KatiaResult<DateTime<Utc>> {
    time_text::from_db(text)
}

fn removal_of(at: Option<String>, reason: Option<String>) -> KatiaResult<Option<Removal>> {
    match (at, reason) {
        (Some(at), reason) => Ok(Some(Removal {
            at: time_of(&at)?,
            reason: reason.unwrap_or_default(),
        })),
        (None, _) => Ok(None),
    }
}

// ---- Cases ------------------------------------------------------------------------------------

const CASE_COLUMNS: &str = "id, identifier, name, description, opened_on, status, priority, category, \
                            observations, created_at, updated_at";

fn case_from_row(row: &SqliteRow) -> KatiaResult<IncidentCase> {
    let id: String = get(row, "id")?;
    let status: String = get(row, "status")?;
    let priority: String = get(row, "priority")?;
    let category: String = get(row, "category")?;
    let created: String = get(row, "created_at")?;
    let updated: String = get(row, "updated_at")?;
    Ok(IncidentCase {
        id: uuid_of(&id)?,
        identifier: get(row, "identifier")?,
        name: get(row, "name")?,
        description: get(row, "description")?,
        opened_on: get(row, "opened_on")?,
        status: from_text(&status)?,
        priority: from_text(&priority)?,
        category: from_text(&category)?,
        observations: get(row, "observations")?,
        created_at: time_of(&created)?,
        updated_at: time_of(&updated)?,
    })
}

pub(crate) async fn identifier_exists(pool: &SqlitePool, identifier: &str) -> KatiaResult<bool> {
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM incident_cases WHERE identifier = ?1")
            .bind(identifier)
            .fetch_one(pool)
            .await
            .map_err(storage("consultar identificadores"))?;
    Ok(count > 0)
}

pub(crate) async fn insert_case(conn: &mut Conn, case: &IncidentCase) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO incident_cases (id, identifier, name, description, opened_on, status, priority, \
         category, observations, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .bind(case.id.to_string())
    .bind(&case.identifier)
    .bind(&case.name)
    .bind(&case.description)
    .bind(&case.opened_on)
    .bind(to_text(&case.status)?)
    .bind(to_text(&case.priority)?)
    .bind(to_text(&case.category)?)
    .bind(&case.observations)
    .bind(time_text::to_db(case.created_at))
    .bind(time_text::to_db(case.updated_at))
    .execute(conn)
    .await
    .map_err(storage("registrar el caso"))?;
    Ok(())
}

pub(crate) async fn update_case(conn: &mut Conn, case: &IncidentCase) -> KatiaResult<()> {
    sqlx::query(
        "UPDATE incident_cases SET name = ?2, description = ?3, status = ?4, priority = ?5, \
         category = ?6, observations = ?7, updated_at = ?8 WHERE id = ?1",
    )
    .bind(case.id.to_string())
    .bind(&case.name)
    .bind(&case.description)
    .bind(to_text(&case.status)?)
    .bind(to_text(&case.priority)?)
    .bind(to_text(&case.category)?)
    .bind(&case.observations)
    .bind(time_text::to_db(case.updated_at))
    .execute(conn)
    .await
    .map_err(storage("actualizar el caso"))?;
    Ok(())
}

pub(crate) async fn touch_case(conn: &mut Conn, id: Uuid, at: DateTime<Utc>) -> KatiaResult<()> {
    sqlx::query("UPDATE incident_cases SET updated_at = ?2 WHERE id = ?1")
        .bind(id.to_string())
        .bind(time_text::to_db(at))
        .execute(conn)
        .await
        .map_err(storage("actualizar el caso"))?;
    Ok(())
}

pub(crate) async fn load_case(pool: &SqlitePool, id: Uuid) -> KatiaResult<Option<IncidentCase>> {
    let sql = format!("SELECT {CASE_COLUMNS} FROM incident_cases WHERE id = ?1");
    let row = sqlx::query(AssertSqlSafe(sql))
        .bind(id.to_string())
        .fetch_optional(pool)
        .await
        .map_err(storage("leer el caso"))?;
    row.as_ref().map(case_from_row).transpose()
}

pub(crate) async fn case_id_by_identifier(
    pool: &SqlitePool,
    identifier: &str,
) -> KatiaResult<Option<Uuid>> {
    let text: Option<String> =
        sqlx::query_scalar("SELECT id FROM incident_cases WHERE identifier = ?1")
            .bind(identifier)
            .fetch_optional(pool)
            .await
            .map_err(storage("buscar el caso"))?;
    text.as_deref().map(uuid_of).transpose()
}

pub(crate) async fn list_summaries(pool: &SqlitePool) -> KatiaResult<Vec<CaseSummary>> {
    let rows = sqlx::query(
        "SELECT c.id, c.identifier, c.name, c.status, c.priority, c.category, c.opened_on, c.updated_at, \
         (SELECT COUNT(*) FROM incident_evidence e WHERE e.case_id = c.id AND e.removed_at IS NULL) AS evidence_count, \
         (SELECT COUNT(*) FROM incident_timeline t WHERE t.case_id = c.id AND t.removed_at IS NULL) AS timeline_count \
         FROM incident_cases c ORDER BY c.updated_at DESC, c.rowid DESC",
    )
    .fetch_all(pool)
    .await
    .map_err(storage("listar casos"))?;
    rows.iter()
        .map(|row| {
            let id: String = get(row, "id")?;
            let status: String = get(row, "status")?;
            let priority: String = get(row, "priority")?;
            let category: String = get(row, "category")?;
            let updated: String = get(row, "updated_at")?;
            let evidence: i64 = get(row, "evidence_count")?;
            let timeline: i64 = get(row, "timeline_count")?;
            Ok(CaseSummary {
                id: uuid_of(&id)?,
                identifier: get(row, "identifier")?,
                name: get(row, "name")?,
                status: from_text::<CaseStatus>(&status)?,
                priority: from_text::<Priority>(&priority)?,
                category: from_text::<Category>(&category)?,
                opened_on: get(row, "opened_on")?,
                updated_at: time_of(&updated)?,
                evidence_count: u32::try_from(evidence).unwrap_or(u32::MAX),
                timeline_count: u32::try_from(timeline).unwrap_or(u32::MAX),
            })
        })
        .collect()
}

// ---- Evidence ---------------------------------------------------------------------------------

pub(crate) struct EvidenceRow<'a> {
    pub item: &'a EvidenceItem,
    pub vault_file: Option<&'a str>,
    pub result_json: Option<&'a str>,
}

const EVIDENCE_COLUMNS: &str = "id, case_id, reference, kind, label, value, hash_algorithm, sha256, \
    file_size, media_type, vault_file, origin, source_module, result_json, verdict, risk, notes, \
    imported_at, removed_at, removal_reason";

fn evidence_from_row(row: &SqliteRow) -> KatiaResult<EvidenceItem> {
    let id: String = get(row, "id")?;
    let case_id: String = get(row, "case_id")?;
    let kind: String = get(row, "kind")?;
    let algorithm: Option<String> = get(row, "hash_algorithm")?;
    let file_size: Option<i64> = get(row, "file_size")?;
    let vault_file: Option<String> = get(row, "vault_file")?;
    let result_json: Option<String> = get(row, "result_json")?;
    let verdict: Option<String> = get(row, "verdict")?;
    let risk: Option<String> = get(row, "risk")?;
    let imported: String = get(row, "imported_at")?;
    let removed_at: Option<String> = get(row, "removed_at")?;
    let removal_reason: Option<String> = get(row, "removal_reason")?;
    let result: Option<AnalysisResult> = result_json
        .as_deref()
        .map(|text| {
            serde_json::from_str(text)
                .map_err(|_| KatiaError::Storage("resultado almacenado no válido".into()))
        })
        .transpose()?;
    Ok(EvidenceItem {
        id: uuid_of(&id)?,
        case_id: uuid_of(&case_id)?,
        reference: get(row, "reference")?,
        kind: from_text::<EvidenceKind>(&kind)?,
        label: get(row, "label")?,
        value: get(row, "value")?,
        hash_algorithm: algorithm
            .as_deref()
            .map(from_text::<HashAlgorithm>)
            .transpose()?,
        sha256: get(row, "sha256")?,
        file_size: file_size.map(|size| u64::try_from(size).unwrap_or(0)),
        media_type: get(row, "media_type")?,
        stored_copy: vault_file.is_some(),
        origin: get(row, "origin")?,
        source_module: get(row, "source_module")?,
        verdict: verdict.as_deref().map(from_text::<Verdict>).transpose()?,
        risk: risk.as_deref().map(from_text::<RiskLevel>).transpose()?,
        result,
        notes: get(row, "notes")?,
        imported_at: time_of(&imported)?,
        removed: removal_of(removed_at, removal_reason)?,
    })
}

pub(crate) async fn insert_evidence(conn: &mut Conn, row: EvidenceRow<'_>) -> KatiaResult<()> {
    let item = row.item;
    sqlx::query(
        "INSERT INTO incident_evidence (id, case_id, reference, kind, label, value, hash_algorithm, sha256, \
         file_size, media_type, vault_file, origin, source_module, result_json, verdict, risk, notes, imported_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
    )
    .bind(item.id.to_string())
    .bind(item.case_id.to_string())
    .bind(&item.reference)
    .bind(to_text(&item.kind)?)
    .bind(&item.label)
    .bind(&item.value)
    .bind(item.hash_algorithm.as_ref().map(to_text).transpose()?)
    .bind(&item.sha256)
    .bind(item.file_size.map(|size| i64::try_from(size).unwrap_or(i64::MAX)))
    .bind(&item.media_type)
    .bind(row.vault_file)
    .bind(&item.origin)
    .bind(&item.source_module)
    .bind(row.result_json)
    .bind(item.verdict.as_ref().map(to_text).transpose()?)
    .bind(item.risk.as_ref().map(to_text).transpose()?)
    .bind(&item.notes)
    .bind(time_text::to_db(item.imported_at))
    .execute(conn)
    .await
    .map_err(storage("registrar la evidencia"))?;
    Ok(())
}

pub(crate) async fn load_evidence(
    pool: &SqlitePool,
    case_id: Uuid,
) -> KatiaResult<Vec<EvidenceItem>> {
    let sql = format!(
        "SELECT {EVIDENCE_COLUMNS} FROM incident_evidence WHERE case_id = ?1 ORDER BY imported_at ASC, rowid ASC"
    );
    let rows = sqlx::query(AssertSqlSafe(sql))
        .bind(case_id.to_string())
        .fetch_all(pool)
        .await
        .map_err(storage("leer la evidencia"))?;
    rows.iter().map(evidence_from_row).collect()
}

pub(crate) async fn find_evidence(
    pool: &SqlitePool,
    case_id: Uuid,
    id: Uuid,
) -> KatiaResult<Option<EvidenceItem>> {
    let sql =
        format!("SELECT {EVIDENCE_COLUMNS} FROM incident_evidence WHERE case_id = ?1 AND id = ?2");
    let row = sqlx::query(AssertSqlSafe(sql))
        .bind(case_id.to_string())
        .bind(id.to_string())
        .fetch_optional(pool)
        .await
        .map_err(storage("leer la evidencia"))?;
    row.as_ref().map(evidence_from_row).transpose()
}

pub(crate) async fn update_evidence_text(
    conn: &mut Conn,
    id: Uuid,
    label: &str,
    origin: &str,
    notes: &str,
) -> KatiaResult<()> {
    sqlx::query("UPDATE incident_evidence SET label = ?2, origin = ?3, notes = ?4 WHERE id = ?1")
        .bind(id.to_string())
        .bind(label)
        .bind(origin)
        .bind(notes)
        .execute(conn)
        .await
        .map_err(storage("actualizar la evidencia"))?;
    Ok(())
}

pub(crate) async fn mark_evidence_removed(
    conn: &mut Conn,
    id: Uuid,
    at: DateTime<Utc>,
    reason: &str,
) -> KatiaResult<()> {
    sqlx::query("UPDATE incident_evidence SET removed_at = ?2, removal_reason = ?3 WHERE id = ?1")
        .bind(id.to_string())
        .bind(time_text::to_db(at))
        .bind(reason)
        .execute(conn)
        .await
        .map_err(storage("retirar la evidencia"))?;
    Ok(())
}

// ---- Timeline ---------------------------------------------------------------------------------

const TIMELINE_COLUMNS: &str = "id, case_id, occurred_at, event, evidence_id, author, source, description, \
    created_at, updated_at, removed_at, removal_reason";

fn timeline_from_row(row: &SqliteRow) -> KatiaResult<TimelineEntry> {
    let id: String = get(row, "id")?;
    let case_id: String = get(row, "case_id")?;
    let occurred: String = get(row, "occurred_at")?;
    let evidence: Option<String> = get(row, "evidence_id")?;
    let created: String = get(row, "created_at")?;
    let updated: String = get(row, "updated_at")?;
    let removed_at: Option<String> = get(row, "removed_at")?;
    let removal_reason: Option<String> = get(row, "removal_reason")?;
    Ok(TimelineEntry {
        id: uuid_of(&id)?,
        case_id: uuid_of(&case_id)?,
        occurred_at: time_of(&occurred)?,
        event: get(row, "event")?,
        evidence_id: evidence.as_deref().map(uuid_of).transpose()?,
        author: get(row, "author")?,
        source: get(row, "source")?,
        description: get(row, "description")?,
        created_at: time_of(&created)?,
        updated_at: time_of(&updated)?,
        removed: removal_of(removed_at, removal_reason)?,
    })
}

pub(crate) async fn insert_timeline(conn: &mut Conn, entry: &TimelineEntry) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO incident_timeline (id, case_id, occurred_at, event, evidence_id, author, source, \
         description, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(entry.id.to_string())
    .bind(entry.case_id.to_string())
    .bind(time_text::to_db(entry.occurred_at))
    .bind(&entry.event)
    .bind(entry.evidence_id.map(|id| id.to_string()))
    .bind(&entry.author)
    .bind(&entry.source)
    .bind(&entry.description)
    .bind(time_text::to_db(entry.created_at))
    .bind(time_text::to_db(entry.updated_at))
    .execute(conn)
    .await
    .map_err(storage("registrar la cronología"))?;
    Ok(())
}

pub(crate) async fn update_timeline(conn: &mut Conn, entry: &TimelineEntry) -> KatiaResult<()> {
    sqlx::query(
        "UPDATE incident_timeline SET occurred_at = ?2, event = ?3, evidence_id = ?4, author = ?5, \
         source = ?6, description = ?7, updated_at = ?8 WHERE id = ?1",
    )
    .bind(entry.id.to_string())
    .bind(time_text::to_db(entry.occurred_at))
    .bind(&entry.event)
    .bind(entry.evidence_id.map(|id| id.to_string()))
    .bind(&entry.author)
    .bind(&entry.source)
    .bind(&entry.description)
    .bind(time_text::to_db(entry.updated_at))
    .execute(conn)
    .await
    .map_err(storage("actualizar la cronología"))?;
    Ok(())
}

pub(crate) async fn load_timeline(
    pool: &SqlitePool,
    case_id: Uuid,
) -> KatiaResult<Vec<TimelineEntry>> {
    let sql = format!(
        "SELECT {TIMELINE_COLUMNS} FROM incident_timeline WHERE case_id = ?1 \
         ORDER BY occurred_at ASC, created_at ASC, rowid ASC"
    );
    let rows = sqlx::query(AssertSqlSafe(sql))
        .bind(case_id.to_string())
        .fetch_all(pool)
        .await
        .map_err(storage("leer la cronología"))?;
    rows.iter().map(timeline_from_row).collect()
}

pub(crate) async fn find_timeline(
    pool: &SqlitePool,
    case_id: Uuid,
    id: Uuid,
) -> KatiaResult<Option<TimelineEntry>> {
    let sql =
        format!("SELECT {TIMELINE_COLUMNS} FROM incident_timeline WHERE case_id = ?1 AND id = ?2");
    let row = sqlx::query(AssertSqlSafe(sql))
        .bind(case_id.to_string())
        .bind(id.to_string())
        .fetch_optional(pool)
        .await
        .map_err(storage("leer la cronología"))?;
    row.as_ref().map(timeline_from_row).transpose()
}

pub(crate) async fn mark_timeline_removed(
    conn: &mut Conn,
    id: Uuid,
    at: DateTime<Utc>,
    reason: &str,
) -> KatiaResult<()> {
    sqlx::query("UPDATE incident_timeline SET removed_at = ?2, removal_reason = ?3 WHERE id = ?1")
        .bind(id.to_string())
        .bind(time_text::to_db(at))
        .bind(reason)
        .execute(conn)
        .await
        .map_err(storage("retirar la cronología"))?;
    Ok(())
}

// ---- Relations --------------------------------------------------------------------------------

const RELATION_COLUMNS: &str = "id, case_id, from_kind, from_value, to_kind, to_value, relation, note, \
    created_at, removed_at, removal_reason";

fn relation_from_row(row: &SqliteRow) -> KatiaResult<Relation> {
    let id: String = get(row, "id")?;
    let case_id: String = get(row, "case_id")?;
    let from_kind: String = get(row, "from_kind")?;
    let to_kind: String = get(row, "to_kind")?;
    let relation: String = get(row, "relation")?;
    let created: String = get(row, "created_at")?;
    let removed_at: Option<String> = get(row, "removed_at")?;
    let removal_reason: Option<String> = get(row, "removal_reason")?;
    Ok(Relation {
        id: uuid_of(&id)?,
        case_id: uuid_of(&case_id)?,
        from: EntityRef {
            kind: from_text::<EntityKind>(&from_kind)?,
            value: get(row, "from_value")?,
        },
        to: EntityRef {
            kind: from_text::<EntityKind>(&to_kind)?,
            value: get(row, "to_value")?,
        },
        relation: from_text::<RelationKind>(&relation)?,
        note: get(row, "note")?,
        created_at: time_of(&created)?,
        removed: removal_of(removed_at, removal_reason)?,
    })
}

pub(crate) async fn insert_relation(conn: &mut Conn, relation: &Relation) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO incident_relations (id, case_id, from_kind, from_value, to_kind, to_value, relation, note, \
         created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(relation.id.to_string())
    .bind(relation.case_id.to_string())
    .bind(to_text(&relation.from.kind)?)
    .bind(&relation.from.value)
    .bind(to_text(&relation.to.kind)?)
    .bind(&relation.to.value)
    .bind(to_text(&relation.relation)?)
    .bind(&relation.note)
    .bind(time_text::to_db(relation.created_at))
    .execute(conn)
    .await
    .map_err(storage("registrar la relación"))?;
    Ok(())
}

pub(crate) async fn load_relations(pool: &SqlitePool, case_id: Uuid) -> KatiaResult<Vec<Relation>> {
    let sql = format!(
        "SELECT {RELATION_COLUMNS} FROM incident_relations WHERE case_id = ?1 ORDER BY created_at ASC, rowid ASC"
    );
    let rows = sqlx::query(AssertSqlSafe(sql))
        .bind(case_id.to_string())
        .fetch_all(pool)
        .await
        .map_err(storage("leer las relaciones"))?;
    rows.iter().map(relation_from_row).collect()
}

pub(crate) async fn find_relation(
    pool: &SqlitePool,
    case_id: Uuid,
    id: Uuid,
) -> KatiaResult<Option<Relation>> {
    let sql =
        format!("SELECT {RELATION_COLUMNS} FROM incident_relations WHERE case_id = ?1 AND id = ?2");
    let row = sqlx::query(AssertSqlSafe(sql))
        .bind(case_id.to_string())
        .bind(id.to_string())
        .fetch_optional(pool)
        .await
        .map_err(storage("leer las relaciones"))?;
    row.as_ref().map(relation_from_row).transpose()
}

pub(crate) async fn mark_relation_removed(
    conn: &mut Conn,
    id: Uuid,
    at: DateTime<Utc>,
    reason: &str,
) -> KatiaResult<()> {
    sqlx::query("UPDATE incident_relations SET removed_at = ?2, removal_reason = ?3 WHERE id = ?1")
        .bind(id.to_string())
        .bind(time_text::to_db(at))
        .bind(reason)
        .execute(conn)
        .await
        .map_err(storage("retirar la relación"))?;
    Ok(())
}

// ---- Change log -------------------------------------------------------------------------------

/// One append-only history row, written in the same transaction as the change it describes.
pub(crate) struct ChangeEntry {
    pub case_id: Uuid,
    pub entity_kind: &'static str,
    pub entity_id: Uuid,
    pub action: &'static str,
    pub field: Option<&'static str>,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub actor: &'static str,
    pub at: DateTime<Utc>,
}

pub(crate) async fn insert_change(conn: &mut Conn, entry: ChangeEntry) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO incident_change_log (id, case_id, entity_kind, entity_id, action, field, old_value, \
         new_value, actor, changed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(entry.case_id.to_string())
    .bind(entry.entity_kind)
    .bind(entry.entity_id.to_string())
    .bind(entry.action)
    .bind(entry.field)
    .bind(entry.old_value)
    .bind(entry.new_value)
    .bind(entry.actor)
    .bind(time_text::to_db(entry.at))
    .execute(conn)
    .await
    .map_err(storage("registrar el historial"))?;
    Ok(())
}

pub(crate) async fn load_changes(
    pool: &SqlitePool,
    case_id: Uuid,
) -> KatiaResult<Vec<ChangeRecord>> {
    let rows = sqlx::query(
        "SELECT id, entity_kind, entity_id, action, field, old_value, new_value, actor, changed_at \
         FROM incident_change_log WHERE case_id = ?1 ORDER BY changed_at ASC, rowid ASC",
    )
    .bind(case_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(storage("leer el historial"))?;
    rows.iter()
        .map(|row| {
            let id: String = get(row, "id")?;
            let entity: String = get(row, "entity_id")?;
            let changed: String = get(row, "changed_at")?;
            Ok(ChangeRecord {
                id: uuid_of(&id)?,
                entity_kind: get(row, "entity_kind")?,
                entity_id: uuid_of(&entity)?,
                action: get(row, "action")?,
                field: get(row, "field")?,
                old_value: get(row, "old_value")?,
                new_value: get(row, "new_value")?,
                actor: get(row, "actor")?,
                changed_at: time_of(&changed)?,
            })
        })
        .collect()
}
