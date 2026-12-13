//! SQLite repository for indicators, investigation notes and relations.
//! Tables are created by `migrations/0020_threat_intel.sql`.

use chrono::{DateTime, SecondsFormat, Utc};
use katia_core::{KatiaError, KatiaResult};
use katia_integrations::{Indicator, IndicatorKind};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

/// Maximum length of a note body, in characters.
pub const MAX_NOTE_CHARS: usize = 10_000;

fn storage(operation: &'static str) -> impl FnOnce(sqlx::Error) -> KatiaError {
    move |_| {
        tracing::warn!(operation, "fallo de base de datos");
        KatiaError::Storage(format!("fallo al {operation}"))
    }
}

fn to_db(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn from_db(text: &str) -> KatiaResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| KatiaError::Storage("marca temporal almacenada no válida".into()))
}

/// Manual classification chosen by the user. It is NOT a detection result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Unclassified,
    Benign,
    Suspicious,
    Malicious,
}

impl Classification {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unclassified => "unclassified",
            Self::Benign => "benign",
            Self::Suspicious => "suspicious",
            Self::Malicious => "malicious",
        }
    }

    fn from_text(text: &str) -> KatiaResult<Self> {
        match text {
            "unclassified" => Ok(Self::Unclassified),
            "benign" => Ok(Self::Benign),
            "suspicious" => Ok(Self::Suspicious),
            "malicious" => Ok(Self::Malicious),
            _ => Err(KatiaError::Storage(
                "clasificación almacenada no válida".into(),
            )),
        }
    }
}

/// Relation between two indicators, as entered by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationKind {
    ResolvesTo,
    Contains,
    CommunicatesWith,
    RelatedTo,
}

impl RelationKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::ResolvesTo => "resolves_to",
            Self::Contains => "contains",
            Self::CommunicatesWith => "communicates_with",
            Self::RelatedTo => "related_to",
        }
    }

    fn from_text(text: &str) -> KatiaResult<Self> {
        match text {
            "resolves_to" => Ok(Self::ResolvesTo),
            "contains" => Ok(Self::Contains),
            "communicates_with" => Ok(Self::CommunicatesWith),
            "related_to" => Ok(Self::RelatedTo),
            _ => Err(KatiaError::Storage(
                "tipo de relación almacenado no válido".into(),
            )),
        }
    }
}

/// A stored indicator with its manual classification.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ThreatIndicator {
    pub id: String,
    pub kind: IndicatorKind,
    pub value: String,
    pub classification: Classification,
    pub last_lookup_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Investigation note attached to an indicator.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Note {
    pub id: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Compact indicator reference used inside relations.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IndicatorRef {
    pub kind: IndicatorKind,
    pub value: String,
}

/// Relation seen from one of its indicators.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Relation {
    pub id: String,
    pub relation_kind: RelationKind,
    pub note: Option<String>,
    pub source: IndicatorRef,
    pub target: IndicatorRef,
    pub created_at: DateTime<Utc>,
}

/// Everything the user recorded about one indicator.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IndicatorDetail {
    pub indicator: Option<ThreatIndicator>,
    pub notes: Vec<Note>,
    pub relations: Vec<Relation>,
}

/// Returns the stored indicator, creating it (unclassified) when missing.
pub async fn ensure_indicator(
    pool: &SqlitePool,
    indicator: &Indicator,
    now: DateTime<Utc>,
) -> KatiaResult<ThreatIndicator> {
    sqlx::query(
        "INSERT OR IGNORE INTO threat_indicators (id, kind, value, classification, last_lookup_at, created_at, updated_at) \
         VALUES (?1, ?2, ?3, 'unclassified', NULL, ?4, ?4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(indicator.kind.as_str())
    .bind(&indicator.value)
    .bind(to_db(now))
    .execute(pool)
    .await
    .map_err(storage("guardar indicador"))?;
    find_indicator(pool, indicator)
        .await?
        .ok_or_else(|| KatiaError::Storage("indicador no encontrado tras guardarlo".into()))
}

/// Finds a stored indicator by kind and value.
pub async fn find_indicator(
    pool: &SqlitePool,
    indicator: &Indicator,
) -> KatiaResult<Option<ThreatIndicator>> {
    let row = sqlx::query(
        "SELECT id, kind, value, classification, last_lookup_at, created_at, updated_at \
         FROM threat_indicators WHERE kind = ?1 AND value = ?2",
    )
    .bind(indicator.kind.as_str())
    .bind(&indicator.value)
    .fetch_optional(pool)
    .await
    .map_err(storage("leer indicador"))?;
    row.map(|row| indicator_from_row(&row)).transpose()
}

fn indicator_from_row(row: &sqlx::sqlite::SqliteRow) -> KatiaResult<ThreatIndicator> {
    let kind: String = row.try_get("kind").map_err(storage("leer indicador"))?;
    let classification: String = row
        .try_get("classification")
        .map_err(storage("leer indicador"))?;
    let last: Option<String> = row
        .try_get("last_lookup_at")
        .map_err(storage("leer indicador"))?;
    let created: String = row
        .try_get("created_at")
        .map_err(storage("leer indicador"))?;
    let updated: String = row
        .try_get("updated_at")
        .map_err(storage("leer indicador"))?;
    Ok(ThreatIndicator {
        id: row.try_get("id").map_err(storage("leer indicador"))?,
        kind: IndicatorKind::from_text(&kind)
            .ok_or_else(|| KatiaError::Storage("tipo de indicador almacenado no válido".into()))?,
        value: row.try_get("value").map_err(storage("leer indicador"))?,
        classification: Classification::from_text(&classification)?,
        last_lookup_at: last.as_deref().map(from_db).transpose()?,
        created_at: from_db(&created)?,
        updated_at: from_db(&updated)?,
    })
}

/// Marks an indicator as looked up at `now`.
pub async fn mark_lookup(pool: &SqlitePool, id: &str, now: DateTime<Utc>) -> KatiaResult<()> {
    sqlx::query("UPDATE threat_indicators SET last_lookup_at = ?2, updated_at = ?2 WHERE id = ?1")
        .bind(id)
        .bind(to_db(now))
        .execute(pool)
        .await
        .map_err(storage("registrar consulta"))?;
    Ok(())
}

/// Sets the manual classification of an indicator (created if missing).
pub async fn set_classification(
    pool: &SqlitePool,
    indicator: &Indicator,
    classification: Classification,
    now: DateTime<Utc>,
) -> KatiaResult<ThreatIndicator> {
    let stored = ensure_indicator(pool, indicator, now).await?;
    sqlx::query("UPDATE threat_indicators SET classification = ?2, updated_at = ?3 WHERE id = ?1")
        .bind(&stored.id)
        .bind(classification.as_str())
        .bind(to_db(now))
        .execute(pool)
        .await
        .map_err(storage("guardar clasificación"))?;
    find_indicator(pool, indicator)
        .await?
        .ok_or_else(|| KatiaError::Storage("indicador no encontrado".into()))
}

/// Validates note text: trimmed, 1..=10 000 characters, no control characters except line breaks and tabs.
pub fn validate_note(body: &str) -> KatiaResult<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(KatiaError::InvalidInput("la nota está vacía".into()));
    }
    if trimmed.chars().count() > MAX_NOTE_CHARS {
        return Err(KatiaError::InvalidInput(format!(
            "la nota supera {MAX_NOTE_CHARS} caracteres"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(KatiaError::InvalidInput(
            "la nota contiene caracteres de control".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Adds a note to an indicator (created if missing).
pub async fn add_note(
    pool: &SqlitePool,
    indicator: &Indicator,
    body: &str,
    now: DateTime<Utc>,
) -> KatiaResult<Note> {
    let text = validate_note(body)?;
    let stored = ensure_indicator(pool, indicator, now).await?;
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO investigation_notes (id, indicator_id, body, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)",
    )
    .bind(&id)
    .bind(&stored.id)
    .bind(&text)
    .bind(to_db(now))
    .execute(pool)
    .await
    .map_err(storage("guardar nota"))?;
    Ok(Note {
        id,
        body: text,
        created_at: now,
        updated_at: now,
    })
}

/// Deletes a note. Returns whether it existed.
pub async fn delete_note(pool: &SqlitePool, note_id: &str) -> KatiaResult<bool> {
    let result = sqlx::query("DELETE FROM investigation_notes WHERE id = ?1")
        .bind(note_id)
        .execute(pool)
        .await
        .map_err(storage("eliminar nota"))?;
    Ok(result.rows_affected() > 0)
}

/// Adds a relation from `source` to `target`. Both indicators are created when missing.
pub async fn add_relation(
    pool: &SqlitePool,
    source: &Indicator,
    target: &Indicator,
    kind: RelationKind,
    note: Option<&str>,
    now: DateTime<Utc>,
) -> KatiaResult<()> {
    if source == target {
        return Err(KatiaError::InvalidInput(
            "un indicador no puede relacionarse consigo mismo".into(),
        ));
    }
    let note = note.map(str::trim).filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > 500) {
        return Err(KatiaError::InvalidInput(
            "la nota de relación supera 500 caracteres".into(),
        ));
    }
    let source_row = ensure_indicator(pool, source, now).await?;
    let target_row = ensure_indicator(pool, target, now).await?;
    let result = sqlx::query(
        "INSERT INTO indicator_relations (id, source_id, target_id, relation_kind, note, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&source_row.id)
    .bind(&target_row.id)
    .bind(kind.as_str())
    .bind(note)
    .bind(to_db(now))
    .execute(pool)
    .await;
    match result {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
            Err(KatiaError::InvalidInput("esa relación ya existe".into()))
        }
        Err(error) => Err(storage("guardar relación")(error)),
    }
}

/// Deletes a relation. Returns whether it existed.
pub async fn delete_relation(pool: &SqlitePool, relation_id: &str) -> KatiaResult<bool> {
    let result = sqlx::query("DELETE FROM indicator_relations WHERE id = ?1")
        .bind(relation_id)
        .execute(pool)
        .await
        .map_err(storage("eliminar relación"))?;
    Ok(result.rows_affected() > 0)
}

/// Full record of an indicator: classification, notes and relations in both directions.
pub async fn detail(pool: &SqlitePool, indicator: &Indicator) -> KatiaResult<IndicatorDetail> {
    let Some(stored) = find_indicator(pool, indicator).await? else {
        return Ok(IndicatorDetail {
            indicator: None,
            notes: Vec::new(),
            relations: Vec::new(),
        });
    };
    let note_rows = sqlx::query(
        "SELECT id, body, created_at, updated_at FROM investigation_notes WHERE indicator_id = ?1 \
         ORDER BY created_at, rowid",
    )
    .bind(&stored.id)
    .fetch_all(pool)
    .await
    .map_err(storage("leer notas"))?;
    let notes = note_rows
        .iter()
        .map(|row| {
            let created: String = row.try_get("created_at").map_err(storage("leer notas"))?;
            let updated: String = row.try_get("updated_at").map_err(storage("leer notas"))?;
            Ok(Note {
                id: row.try_get("id").map_err(storage("leer notas"))?,
                body: row.try_get("body").map_err(storage("leer notas"))?,
                created_at: from_db(&created)?,
                updated_at: from_db(&updated)?,
            })
        })
        .collect::<KatiaResult<Vec<_>>>()?;

    let relation_rows = sqlx::query(
        "SELECT r.id, r.relation_kind, r.note, r.created_at, \
                s.kind AS s_kind, s.value AS s_value, t.kind AS t_kind, t.value AS t_value \
         FROM indicator_relations r \
         JOIN threat_indicators s ON s.id = r.source_id \
         JOIN threat_indicators t ON t.id = r.target_id \
         WHERE r.source_id = ?1 OR r.target_id = ?1 \
         ORDER BY r.created_at, r.rowid",
    )
    .bind(&stored.id)
    .fetch_all(pool)
    .await
    .map_err(storage("leer relaciones"))?;
    let relations = relation_rows
        .iter()
        .map(|row| {
            let kind: String = row
                .try_get("relation_kind")
                .map_err(storage("leer relaciones"))?;
            let created: String = row
                .try_get("created_at")
                .map_err(storage("leer relaciones"))?;
            let s_kind: String = row.try_get("s_kind").map_err(storage("leer relaciones"))?;
            let t_kind: String = row.try_get("t_kind").map_err(storage("leer relaciones"))?;
            let kind_of = |text: &str| {
                IndicatorKind::from_text(text).ok_or_else(|| {
                    KatiaError::Storage("tipo de indicador almacenado no válido".into())
                })
            };
            Ok(Relation {
                id: row.try_get("id").map_err(storage("leer relaciones"))?,
                relation_kind: RelationKind::from_text(&kind)?,
                note: row.try_get("note").map_err(storage("leer relaciones"))?,
                source: IndicatorRef {
                    kind: kind_of(&s_kind)?,
                    value: row.try_get("s_value").map_err(storage("leer relaciones"))?,
                },
                target: IndicatorRef {
                    kind: kind_of(&t_kind)?,
                    value: row.try_get("t_value").map_err(storage("leer relaciones"))?,
                },
                created_at: from_db(&created)?,
            })
        })
        .collect::<KatiaResult<Vec<_>>>()?;

    Ok(IndicatorDetail {
        indicator: Some(stored),
        notes,
        relations,
    })
}
