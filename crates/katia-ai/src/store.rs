//! Persistence for the AI module: provider configurations (shared table), usage and conversation
//! metadata, and the AI policy (stored in `settings`). Never stores prompts, responses or keys.

use chrono::{DateTime, Utc};
use katia_database::time_text;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use crate::config::{ProviderConfig, ProviderKind};
use crate::error::AiError;
use crate::limits::AiPolicy;

const POLICY_KEY: &str = "ai_policy";

fn storage(context: &'static str) -> impl FnOnce(sqlx::Error) -> AiError {
    move |_| {
        tracing::warn!(context, "fallo de base de datos en el módulo de IA");
        AiError::Provider(format!("fallo de almacenamiento al {context}"))
    }
}

fn corrupt() -> AiError {
    AiError::Config("registro de IA almacenado no válido".into())
}

fn to_text(value: DateTime<Utc>) -> String {
    time_text::to_db(value)
}

fn from_text(text: &str) -> Result<DateTime<Utc>, AiError> {
    time_text::from_db(text).map_err(|_| corrupt())
}

pub async fn list_providers(pool: &SqlitePool) -> Result<Vec<ProviderConfig>, AiError> {
    let rows = sqlx::query(
        "SELECT id, kind, label, base_url, model, enabled, secret_ref, created_at, updated_at \
         FROM provider_configs ORDER BY created_at ASC, id ASC",
    )
    .fetch_all(pool)
    .await
    .map_err(storage("leer proveedores"))?;
    rows.iter().map(row_to_provider).collect()
}

pub async fn get_provider(pool: &SqlitePool, id: &str) -> Result<Option<ProviderConfig>, AiError> {
    let row = sqlx::query(
        "SELECT id, kind, label, base_url, model, enabled, secret_ref, created_at, updated_at \
         FROM provider_configs WHERE id = ?1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(storage("leer proveedor"))?;
    row.as_ref().map(row_to_provider).transpose()
}

fn row_to_provider(row: &sqlx::sqlite::SqliteRow) -> Result<ProviderConfig, AiError> {
    let kind: String = row.try_get("kind").map_err(|_| corrupt())?;
    let enabled: i64 = row.try_get("enabled").map_err(|_| corrupt())?;
    let created: String = row.try_get("created_at").map_err(|_| corrupt())?;
    let updated: String = row.try_get("updated_at").map_err(|_| corrupt())?;
    Ok(ProviderConfig {
        id: row.try_get("id").map_err(|_| corrupt())?,
        kind: ProviderKind::parse(&kind).map_err(|_| corrupt())?,
        label: row.try_get("label").map_err(|_| corrupt())?,
        base_url: row
            .try_get::<Option<String>, _>("base_url")
            .map_err(|_| corrupt())?
            .unwrap_or_default(),
        model: row
            .try_get::<Option<String>, _>("model")
            .map_err(|_| corrupt())?
            .unwrap_or_default(),
        enabled: enabled != 0,
        secret_ref: row.try_get("secret_ref").map_err(|_| corrupt())?,
        created_at: from_text(&created)?,
        updated_at: from_text(&updated)?,
    })
}

pub async fn upsert_provider(pool: &SqlitePool, config: &ProviderConfig) -> Result<(), AiError> {
    sqlx::query(
        "INSERT INTO provider_configs (id, kind, label, base_url, model, enabled, secret_ref, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
         ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, label = excluded.label, \
           base_url = excluded.base_url, model = excluded.model, enabled = excluded.enabled, \
           secret_ref = excluded.secret_ref, updated_at = excluded.updated_at",
    )
    .bind(&config.id)
    .bind(config.kind.as_str())
    .bind(&config.label)
    .bind(&config.base_url)
    .bind(&config.model)
    .bind(i64::from(config.enabled))
    .bind(&config.secret_ref)
    .bind(to_text(config.created_at))
    .bind(to_text(config.updated_at))
    .execute(pool)
    .await
    .map_err(storage("guardar proveedor"))?;
    Ok(())
}

pub async fn delete_provider(pool: &SqlitePool, id: &str) -> Result<bool, AiError> {
    let result = sqlx::query("DELETE FROM provider_configs WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(storage("eliminar proveedor"))?;
    Ok(result.rows_affected() > 0)
}

/// Operation that produced a usage record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageOperation {
    Chat,
    Stream,
    Test,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageOutcome {
    Success,
    Failed,
    Cancelled,
    Timeout,
}

impl UsageOutcome {
    pub fn from_error(error: &AiError) -> Self {
        match error {
            AiError::Cancelled => Self::Cancelled,
            AiError::Timeout { .. } => Self::Timeout,
            _ => Self::Failed,
        }
    }
}

/// One usage record. Token counts only when the provider returned them.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UsageEntry {
    pub id: String,
    pub occurred_at: DateTime<Utc>,
    pub conversation_id: Option<String>,
    pub provider_config_id: Option<String>,
    pub provider_kind: String,
    pub model: String,
    pub operation: UsageOperation,
    pub outcome: UsageOutcome,
    pub remote: bool,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: u64,
}

pub async fn record_usage(pool: &SqlitePool, entry: &UsageEntry) -> Result<(), AiError> {
    let input = entry.input_tokens.map(|v| v as i64);
    let output = entry.output_tokens.map(|v| v as i64);
    sqlx::query(
        "INSERT INTO ai_usage (id, occurred_at, conversation_id, provider_config_id, provider_kind, model, \
         operation, outcome, remote, input_tokens, output_tokens, total_tokens) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )
    .bind(&entry.id)
    .bind(to_text(entry.occurred_at))
    .bind(&entry.conversation_id)
    .bind(&entry.provider_config_id)
    .bind(&entry.provider_kind)
    .bind(&entry.model)
    .bind(snake(&entry.operation))
    .bind(snake(&entry.outcome))
    .bind(i64::from(entry.remote))
    .bind(input)
    .bind(output)
    .bind(entry.total_tokens as i64)
    .execute(pool)
    .await
    .map_err(storage("registrar uso de IA"))?;
    Ok(())
}

pub async fn list_usage(pool: &SqlitePool, limit: u32) -> Result<Vec<UsageEntry>, AiError> {
    let rows = sqlx::query(
        "SELECT id, occurred_at, conversation_id, provider_config_id, provider_kind, model, operation, outcome, \
         remote, input_tokens, output_tokens, total_tokens FROM ai_usage ORDER BY occurred_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 500)))
    .fetch_all(pool)
    .await
    .map_err(storage("leer uso de IA"))?;
    rows.iter()
        .map(|row| {
            let occurred: String = row.try_get("occurred_at").map_err(|_| corrupt())?;
            let operation: String = row.try_get("operation").map_err(|_| corrupt())?;
            let outcome: String = row.try_get("outcome").map_err(|_| corrupt())?;
            let remote: i64 = row.try_get("remote").map_err(|_| corrupt())?;
            let input: Option<i64> = row.try_get("input_tokens").map_err(|_| corrupt())?;
            let output: Option<i64> = row.try_get("output_tokens").map_err(|_| corrupt())?;
            let total: i64 = row.try_get("total_tokens").map_err(|_| corrupt())?;
            Ok(UsageEntry {
                id: row.try_get("id").map_err(|_| corrupt())?,
                occurred_at: from_text(&occurred)?,
                conversation_id: row.try_get("conversation_id").map_err(|_| corrupt())?,
                provider_config_id: row.try_get("provider_config_id").map_err(|_| corrupt())?,
                provider_kind: row.try_get("provider_kind").map_err(|_| corrupt())?,
                model: row.try_get("model").map_err(|_| corrupt())?,
                operation: parse_snake(&operation)?,
                outcome: parse_snake(&outcome)?,
                remote: remote != 0,
                input_tokens: input.map(|v| v.max(0) as u64),
                output_tokens: output.map(|v| v.max(0) as u64),
                total_tokens: total.max(0) as u64,
            })
        })
        .collect()
}

fn snake<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn parse_snake<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, AiError> {
    serde_json::from_value(serde_json::Value::String(text.to_string())).map_err(|_| corrupt())
}

/// Tokens already used in a session (sum of recorded usage).
pub async fn conversation_tokens_used(
    pool: &SqlitePool,
    conversation_id: &str,
) -> Result<u64, AiError> {
    let total: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(total_tokens), 0) FROM ai_usage WHERE conversation_id = ?1",
    )
    .bind(conversation_id)
    .fetch_one(pool)
    .await
    .map_err(storage("leer presupuesto de sesión"))?;
    Ok(total.max(0) as u64)
}

/// Creates the conversation metadata row or updates it after a message. No content is stored.
pub async fn touch_conversation(
    pool: &SqlitePool,
    conversation_id: &str,
    provider_config_id: Option<&str>,
    model: &str,
    attachment_count: u32,
) -> Result<(), AiError> {
    let now = to_text(Utc::now());
    sqlx::query(
        "INSERT INTO ai_conversations (id, provider_config_id, model, message_count, attachment_count, started_at, last_activity_at) \
         VALUES (?1, ?2, ?3, 1, ?4, ?5, ?5) \
         ON CONFLICT(id) DO UPDATE SET provider_config_id = excluded.provider_config_id, model = excluded.model, \
           message_count = ai_conversations.message_count + 1, \
           attachment_count = ai_conversations.attachment_count + excluded.attachment_count, \
           last_activity_at = excluded.last_activity_at",
    )
    .bind(conversation_id)
    .bind(provider_config_id)
    .bind(model)
    .bind(i64::from(attachment_count))
    .bind(now)
    .execute(pool)
    .await
    .map_err(storage("registrar sesión"))?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConversationMeta {
    pub id: String,
    pub provider_config_id: Option<String>,
    pub model: String,
    pub message_count: u32,
    pub attachment_count: u32,
    pub started_at: DateTime<Utc>,
    pub last_activity_at: DateTime<Utc>,
}

pub async fn list_conversations(
    pool: &SqlitePool,
    limit: u32,
) -> Result<Vec<ConversationMeta>, AiError> {
    let rows = sqlx::query(
        "SELECT id, provider_config_id, model, message_count, attachment_count, started_at, last_activity_at \
         FROM ai_conversations ORDER BY last_activity_at DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 500)))
    .fetch_all(pool)
    .await
    .map_err(storage("leer sesiones"))?;
    rows.iter()
        .map(|row| {
            let started: String = row.try_get("started_at").map_err(|_| corrupt())?;
            let last: String = row.try_get("last_activity_at").map_err(|_| corrupt())?;
            let messages: i64 = row.try_get("message_count").map_err(|_| corrupt())?;
            let attachments: i64 = row.try_get("attachment_count").map_err(|_| corrupt())?;
            Ok(ConversationMeta {
                id: row.try_get("id").map_err(|_| corrupt())?,
                provider_config_id: row.try_get("provider_config_id").map_err(|_| corrupt())?,
                model: row.try_get("model").map_err(|_| corrupt())?,
                message_count: messages.max(0) as u32,
                attachment_count: attachments.max(0) as u32,
                started_at: from_text(&started)?,
                last_activity_at: from_text(&last)?,
            })
        })
        .collect()
}

/// Loads the AI policy. Missing or unreadable values fall back to defaults.
pub async fn load_policy(pool: &SqlitePool) -> Result<AiPolicy, AiError> {
    let stored = sqlx::query_scalar::<_, String>("SELECT value_json FROM settings WHERE key = ?1")
        .bind(POLICY_KEY)
        .fetch_optional(pool)
        .await
        .map_err(storage("leer política de IA"))?;
    Ok(match stored {
        None => AiPolicy::default(),
        Some(json) => serde_json::from_str::<AiPolicy>(&json)
            .ok()
            .and_then(|policy| policy.validated().ok())
            .unwrap_or_default(),
    })
}

pub async fn save_policy(pool: &SqlitePool, policy: &AiPolicy) -> Result<(), AiError> {
    let json = serde_json::to_string(policy)
        .map_err(|_| AiError::Config("política no serializable".into()))?;
    sqlx::query(
        "INSERT INTO settings (key, value_json, updated_at) VALUES (?1, ?2, ?3) \
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
    )
    .bind(POLICY_KEY)
    .bind(json)
    .bind(to_text(Utc::now()))
    .execute(pool)
    .await
    .map_err(storage("guardar política de IA"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use katia_database::Database;

    async fn open() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(&dir.path().join("test.sqlite3"))
            .await
            .expect("open");
        (dir, db)
    }

    fn provider(id: &str) -> ProviderConfig {
        ProviderConfig {
            id: id.into(),
            kind: ProviderKind::Ollama,
            label: "Local".into(),
            base_url: "http://localhost:11434".into(),
            model: "llama3".into(),
            enabled: true,
            secret_ref: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn provider_round_trip_and_delete() {
        let (_dir, db) = open().await;
        let config = provider("00000000-0000-4000-8000-000000000001");
        upsert_provider(db.pool(), &config).await.expect("save");
        let loaded = get_provider(db.pool(), &config.id)
            .await
            .expect("load")
            .expect("present");
        assert_eq!(loaded.kind, ProviderKind::Ollama);
        assert_eq!(loaded.model, "llama3");
        assert_eq!(list_providers(db.pool()).await.expect("list").len(), 1);
        assert!(
            delete_provider(db.pool(), &config.id)
                .await
                .expect("delete")
        );
        assert!(
            get_provider(db.pool(), &config.id)
                .await
                .expect("load")
                .is_none()
        );
    }

    #[tokio::test]
    async fn usage_and_session_budget_are_summed_per_conversation() {
        let (_dir, db) = open().await;
        let conversation = "00000000-0000-4000-8000-0000000000aa";
        touch_conversation(db.pool(), conversation, None, "llama3", 1)
            .await
            .expect("session");
        touch_conversation(db.pool(), conversation, None, "llama3", 0)
            .await
            .expect("session again");
        for tokens in [30u64, 12] {
            record_usage(
                db.pool(),
                &UsageEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    occurred_at: Utc::now(),
                    conversation_id: Some(conversation.into()),
                    provider_config_id: None,
                    provider_kind: "ollama".into(),
                    model: "llama3".into(),
                    operation: UsageOperation::Stream,
                    outcome: UsageOutcome::Success,
                    remote: false,
                    input_tokens: Some(tokens),
                    output_tokens: None,
                    total_tokens: tokens,
                },
            )
            .await
            .expect("usage");
        }
        assert_eq!(
            conversation_tokens_used(db.pool(), conversation)
                .await
                .expect("sum"),
            42
        );
        let usage = list_usage(db.pool(), 10).await.expect("list");
        assert_eq!(usage.len(), 2);
        assert_eq!(usage[0].operation, UsageOperation::Stream);
        let sessions = list_conversations(db.pool(), 10).await.expect("sessions");
        assert_eq!(sessions[0].message_count, 2);
        assert_eq!(sessions[0].attachment_count, 1);
    }

    #[tokio::test]
    async fn policy_defaults_then_round_trip() {
        let (_dir, db) = open().await;
        assert_eq!(
            load_policy(db.pool()).await.expect("default"),
            AiPolicy::default()
        );
        let policy = AiPolicy {
            session_token_budget: 1234,
            ..AiPolicy::default()
        };
        save_policy(db.pool(), &policy).await.expect("save");
        assert_eq!(load_policy(db.pool()).await.expect("load"), policy);
    }
}
