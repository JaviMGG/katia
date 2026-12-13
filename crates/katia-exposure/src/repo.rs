//! Persistence of the exposure module (tables from migration 0014 and `user_consents`).
//! Queries run on the shared pool. Timestamps use `katia_database::time_text`.

use chrono::{DateTime, Utc};
use katia_core::result::RiskLevel;
use katia_core::{AnalysisResult, KatiaError, KatiaResult, Verdict};
use katia_database::time_text;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use crate::generic::GenericHttpConfig;
use crate::model::{AlertItem, CheckKind, ExposureAlert, ProviderKind, ProviderView};

fn storage(operation: &'static str) -> impl FnOnce(sqlx::Error) -> KatiaError {
    move |_| {
        tracing::warn!(operation, "fallo de base de datos (exposure)");
        KatiaError::Storage(format!("fallo al {operation}"))
    }
}

fn to_text<T: Serialize>(value: &T) -> KatiaResult<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => Ok(text),
        _ => Err(KatiaError::Internal("serialización de enumeración".into())),
    }
}

fn from_text<T: DeserializeOwned>(text: &str) -> KatiaResult<T> {
    serde_json::from_value(serde_json::Value::String(text.to_string()))
        .map_err(|_| KatiaError::Storage("valor almacenado no válido".into()))
}

fn parse_time(text: &str) -> KatiaResult<DateTime<Utc>> {
    time_text::from_db(text)
}

fn parse_opt_time(text: Option<String>) -> KatiaResult<Option<DateTime<Utc>>> {
    text.as_deref().map(time_text::from_db).transpose()
}

// ---------- providers ----------

/// Non-secret configuration stored in `exposure_providers.config_json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub authorization_confirmed: bool,
    pub generic: Option<GenericHttpConfig>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProviderRow {
    pub id: String,
    pub kind: ProviderKind,
    pub label: String,
    pub base_url: Option<String>,
    pub enabled: bool,
    pub config: ProviderConfig,
    pub secret_ref: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ProviderRow {
    pub fn view(&self) -> ProviderView {
        ProviderView {
            id: self.id.clone(),
            kind: self.kind,
            label: self.label.clone(),
            base_url: self.base_url.clone(),
            enabled: self.enabled,
            has_api_key: self.secret_ref.is_some(),
            authorization_confirmed: self.config.authorization_confirmed,
            created_at: self.created_at,
        }
    }
}

fn provider_from_row(row: &sqlx::sqlite::SqliteRow) -> KatiaResult<ProviderRow> {
    let kind: String = row.try_get("kind").map_err(storage("leer proveedor"))?;
    let config_json: String = row
        .try_get("config_json")
        .map_err(storage("leer proveedor"))?;
    let created: String = row
        .try_get("created_at")
        .map_err(storage("leer proveedor"))?;
    let updated: String = row
        .try_get("updated_at")
        .map_err(storage("leer proveedor"))?;
    let enabled: i64 = row.try_get("enabled").map_err(storage("leer proveedor"))?;
    Ok(ProviderRow {
        id: row.try_get("id").map_err(storage("leer proveedor"))?,
        kind: ProviderKind::from_db(&kind)?,
        label: row.try_get("label").map_err(storage("leer proveedor"))?,
        base_url: row.try_get("base_url").map_err(storage("leer proveedor"))?,
        enabled: enabled != 0,
        config: serde_json::from_str(&config_json)
            .map_err(|_| KatiaError::Storage("configuración de proveedor no válida".into()))?,
        secret_ref: row
            .try_get("secret_ref")
            .map_err(storage("leer proveedor"))?,
        created_at: parse_time(&created)?,
        updated_at: parse_time(&updated)?,
    })
}

pub async fn list_providers(pool: &SqlitePool) -> KatiaResult<Vec<ProviderRow>> {
    let rows = sqlx::query("SELECT * FROM exposure_providers ORDER BY created_at, id")
        .fetch_all(pool)
        .await
        .map_err(storage("leer proveedores"))?;
    rows.iter().map(provider_from_row).collect()
}

pub async fn get_provider(pool: &SqlitePool, id: &str) -> KatiaResult<Option<ProviderRow>> {
    let row = sqlx::query("SELECT * FROM exposure_providers WHERE id = ?1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(storage("leer proveedor"))?;
    row.as_ref().map(provider_from_row).transpose()
}

pub async fn upsert_provider(pool: &SqlitePool, row: &ProviderRow) -> KatiaResult<()> {
    let config_json = serde_json::to_string(&row.config)
        .map_err(|_| KatiaError::Internal("serialización de configuración".into()))?;
    sqlx::query(
        "INSERT INTO exposure_providers (id, kind, label, base_url, enabled, config_json, secret_ref, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
         ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, label = excluded.label, base_url = excluded.base_url, \
         enabled = excluded.enabled, config_json = excluded.config_json, secret_ref = excluded.secret_ref, \
         updated_at = excluded.updated_at",
    )
    .bind(&row.id)
    .bind(row.kind.as_db())
    .bind(&row.label)
    .bind(&row.base_url)
    .bind(i64::from(row.enabled))
    .bind(config_json)
    .bind(&row.secret_ref)
    .bind(time_text::to_db(row.created_at))
    .bind(time_text::to_db(row.updated_at))
    .execute(pool)
    .await
    .map_err(storage("guardar proveedor"))?;
    Ok(())
}

pub async fn delete_provider(pool: &SqlitePool, id: &str) -> KatiaResult<bool> {
    let result = sqlx::query("DELETE FROM exposure_providers WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(storage("eliminar proveedor"))?;
    Ok(result.rows_affected() > 0)
}

// ---------- consents ----------

/// Records a consent decision. `detail` must contain field names and destinations, never values.
pub async fn insert_consent(
    pool: &SqlitePool,
    consent_key: &str,
    granted: bool,
    detail: &str,
    now: DateTime<Utc>,
) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO user_consents (id, consent_key, granted, recorded_at, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(consent_key)
    .bind(i64::from(granted))
    .bind(time_text::to_db(now))
    .bind(detail)
    .execute(pool)
    .await
    .map_err(storage("registrar consentimiento"))?;
    Ok(())
}

// ---------- domain verifications ----------

#[derive(Debug, Clone, PartialEq)]
pub struct VerificationRow {
    pub domain: String,
    pub token: String,
    pub verified: bool,
    pub expires_at: DateTime<Utc>,
    pub verified_at: Option<DateTime<Utc>>,
}

pub async fn get_verification(
    pool: &SqlitePool,
    domain: &str,
) -> KatiaResult<Option<VerificationRow>> {
    let row = sqlx::query(
        "SELECT domain, token, status, expires_at, verified_at FROM exposure_domain_verifications WHERE domain = ?1",
    )
    .bind(domain)
    .fetch_optional(pool)
    .await
    .map_err(storage("leer verificación de dominio"))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let status: String = row
        .try_get("status")
        .map_err(storage("leer verificación de dominio"))?;
    let expires: String = row
        .try_get("expires_at")
        .map_err(storage("leer verificación de dominio"))?;
    let verified_at: Option<String> = row
        .try_get("verified_at")
        .map_err(storage("leer verificación de dominio"))?;
    Ok(Some(VerificationRow {
        domain: row
            .try_get("domain")
            .map_err(storage("leer verificación de dominio"))?,
        token: row
            .try_get("token")
            .map_err(storage("leer verificación de dominio"))?,
        verified: status == "verified",
        expires_at: parse_time(&expires)?,
        verified_at: parse_opt_time(verified_at)?,
    }))
}

/// Creates or replaces a pending challenge for `domain`.
pub async fn upsert_challenge(
    pool: &SqlitePool,
    domain: &str,
    token: &str,
    now: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> KatiaResult<()> {
    sqlx::query(
        "INSERT INTO exposure_domain_verifications (domain, token, status, created_at, expires_at, verified_at) \
         VALUES (?1, ?2, 'pending', ?3, ?4, NULL) \
         ON CONFLICT(domain) DO UPDATE SET token = excluded.token, status = 'pending', \
         created_at = excluded.created_at, expires_at = excluded.expires_at, verified_at = NULL",
    )
    .bind(domain)
    .bind(token)
    .bind(time_text::to_db(now))
    .bind(time_text::to_db(expires_at))
    .execute(pool)
    .await
    .map_err(storage("guardar desafío de dominio"))?;
    Ok(())
}

pub async fn mark_verified(
    pool: &SqlitePool,
    domain: &str,
    now: DateTime<Utc>,
    valid_until: DateTime<Utc>,
) -> KatiaResult<()> {
    sqlx::query(
        "UPDATE exposure_domain_verifications SET status = 'verified', verified_at = ?2, expires_at = ?3 WHERE domain = ?1",
    )
    .bind(domain)
    .bind(time_text::to_db(now))
    .bind(time_text::to_db(valid_until))
    .execute(pool)
    .await
    .map_err(storage("registrar verificación de dominio"))?;
    Ok(())
}

// ---------- checks ----------

#[derive(Debug, Clone, PartialEq)]
pub struct CheckRow {
    pub id: String,
    pub kind: CheckKind,
    pub target_ref: String,
    pub target_display: String,
    pub provider_id: Option<String>,
    pub provider_label: Option<String>,
    pub verdict: Verdict,
    pub risk: RiskLevel,
    pub from_cache: bool,
    pub data_fetched_at: Option<DateTime<Utc>>,
    pub indicator_ids: Vec<String>,
    pub result: AnalysisResult,
    pub created_at: DateTime<Utc>,
}

pub async fn insert_check(pool: &SqlitePool, row: &CheckRow) -> KatiaResult<()> {
    let result_json = serde_json::to_string(&row.result)
        .map_err(|_| KatiaError::Internal("serialización de resultado".into()))?;
    let ids_json = serde_json::to_string(&row.indicator_ids)
        .map_err(|_| KatiaError::Internal("serialización de indicadores".into()))?;
    sqlx::query(
        "INSERT INTO exposure_checks (id, kind, target_ref, target_display, provider_id, provider_label, verdict, risk, \
         from_cache, data_fetched_at, indicator_ids_json, result_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )
    .bind(&row.id)
    .bind(row.kind.as_db())
    .bind(&row.target_ref)
    .bind(&row.target_display)
    .bind(&row.provider_id)
    .bind(&row.provider_label)
    .bind(to_text(&row.verdict)?)
    .bind(to_text(&row.risk)?)
    .bind(i64::from(row.from_cache))
    .bind(row.data_fetched_at.map(time_text::to_db))
    .bind(ids_json)
    .bind(result_json)
    .bind(time_text::to_db(row.created_at))
    .execute(pool)
    .await
    .map_err(storage("guardar comprobación"))?;
    Ok(())
}

fn check_from_row(row: &sqlx::sqlite::SqliteRow) -> KatiaResult<CheckRow> {
    let kind: String = row.try_get("kind").map_err(storage("leer comprobación"))?;
    let verdict: String = row
        .try_get("verdict")
        .map_err(storage("leer comprobación"))?;
    let risk: String = row.try_get("risk").map_err(storage("leer comprobación"))?;
    let from_cache: i64 = row
        .try_get("from_cache")
        .map_err(storage("leer comprobación"))?;
    let fetched: Option<String> = row
        .try_get("data_fetched_at")
        .map_err(storage("leer comprobación"))?;
    let ids_json: String = row
        .try_get("indicator_ids_json")
        .map_err(storage("leer comprobación"))?;
    let result_json: String = row
        .try_get("result_json")
        .map_err(storage("leer comprobación"))?;
    let created: String = row
        .try_get("created_at")
        .map_err(storage("leer comprobación"))?;
    Ok(CheckRow {
        id: row.try_get("id").map_err(storage("leer comprobación"))?,
        kind: CheckKind::from_db(&kind)?,
        target_ref: row
            .try_get("target_ref")
            .map_err(storage("leer comprobación"))?,
        target_display: row
            .try_get("target_display")
            .map_err(storage("leer comprobación"))?,
        provider_id: row
            .try_get("provider_id")
            .map_err(storage("leer comprobación"))?,
        provider_label: row
            .try_get("provider_label")
            .map_err(storage("leer comprobación"))?,
        verdict: from_text(&verdict)?,
        risk: from_text(&risk)?,
        from_cache: from_cache != 0,
        data_fetched_at: parse_opt_time(fetched)?,
        indicator_ids: serde_json::from_str(&ids_json)
            .map_err(|_| KatiaError::Storage("indicadores almacenados no válidos".into()))?,
        result: serde_json::from_str(&result_json)
            .map_err(|_| KatiaError::Storage("resultado almacenado no válido".into()))?,
        created_at: parse_time(&created)?,
    })
}

pub async fn get_check(pool: &SqlitePool, id: &str) -> KatiaResult<Option<CheckRow>> {
    let row = sqlx::query("SELECT * FROM exposure_checks WHERE id = ?1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(storage("leer comprobación"))?;
    row.as_ref().map(check_from_row).transpose()
}

/// Most recent checks first. `limit` is clamped to 1..=200.
pub async fn list_checks(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<CheckRow>> {
    let rows =
        sqlx::query("SELECT * FROM exposure_checks ORDER BY created_at DESC, rowid DESC LIMIT ?1")
            .bind(i64::from(limit.clamp(1, 200)))
            .fetch_all(pool)
            .await
            .map_err(storage("leer historial de exposición"))?;
    rows.iter().map(check_from_row).collect()
}

/// Latest earlier check with data (not "not analyzed" / "unknown") for the same target, kind and provider.
pub async fn previous_comparable(
    pool: &SqlitePool,
    target_ref: &str,
    kind: CheckKind,
    provider_id: Option<&str>,
    before: DateTime<Utc>,
) -> KatiaResult<Option<CheckRow>> {
    let row = sqlx::query(
        "SELECT * FROM exposure_checks WHERE target_ref = ?1 AND kind = ?2 \
         AND COALESCE(provider_id, '') = ?3 AND created_at < ?4 \
         AND verdict NOT IN ('not_analyzed', 'unknown') \
         ORDER BY created_at DESC, rowid DESC LIMIT 1",
    )
    .bind(target_ref)
    .bind(kind.as_db())
    .bind(provider_id.unwrap_or(""))
    .bind(time_text::to_db(before))
    .fetch_optional(pool)
    .await
    .map_err(storage("leer comprobación previa"))?;
    row.as_ref().map(check_from_row).transpose()
}

// ---------- alerts ----------

pub async fn insert_alert(pool: &SqlitePool, alert: &ExposureAlert) -> KatiaResult<()> {
    let items = serde_json::to_string(&alert.new_items)
        .map_err(|_| KatiaError::Internal("serialización de alerta".into()))?;
    sqlx::query(
        "INSERT INTO exposure_alerts (id, check_id, previous_check_id, target_display, new_items_json, acknowledged, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(&alert.id)
    .bind(&alert.check_id)
    .bind(&alert.previous_check_id)
    .bind(&alert.target_display)
    .bind(items)
    .bind(i64::from(alert.acknowledged))
    .bind(time_text::to_db(alert.created_at))
    .execute(pool)
    .await
    .map_err(storage("guardar alerta"))?;
    Ok(())
}

pub async fn list_alerts(
    pool: &SqlitePool,
    only_open: bool,
    limit: u32,
) -> KatiaResult<Vec<ExposureAlert>> {
    let sql = if only_open {
        "SELECT * FROM exposure_alerts WHERE acknowledged = 0 ORDER BY created_at DESC, rowid DESC LIMIT ?1"
    } else {
        "SELECT * FROM exposure_alerts ORDER BY created_at DESC, rowid DESC LIMIT ?1"
    };
    let rows = sqlx::query(sql)
        .bind(i64::from(limit.clamp(1, 200)))
        .fetch_all(pool)
        .await
        .map_err(storage("leer alertas"))?;
    rows.iter()
        .map(|row| {
            let items: String = row
                .try_get("new_items_json")
                .map_err(storage("leer alertas"))?;
            let created: String = row.try_get("created_at").map_err(storage("leer alertas"))?;
            let acknowledged: i64 = row
                .try_get("acknowledged")
                .map_err(storage("leer alertas"))?;
            Ok(ExposureAlert {
                id: row.try_get("id").map_err(storage("leer alertas"))?,
                check_id: row.try_get("check_id").map_err(storage("leer alertas"))?,
                previous_check_id: row
                    .try_get("previous_check_id")
                    .map_err(storage("leer alertas"))?,
                target_display: row
                    .try_get("target_display")
                    .map_err(storage("leer alertas"))?,
                new_items: serde_json::from_str::<Vec<AlertItem>>(&items)
                    .map_err(|_| KatiaError::Storage("alerta almacenada no válida".into()))?,
                created_at: parse_time(&created)?,
                acknowledged: acknowledged != 0,
            })
        })
        .collect()
}

pub async fn acknowledge_alert(pool: &SqlitePool, id: &str) -> KatiaResult<bool> {
    let result = sqlx::query("UPDATE exposure_alerts SET acknowledged = 1 WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(storage("confirmar alerta"))?;
    Ok(result.rows_affected() > 0)
}
