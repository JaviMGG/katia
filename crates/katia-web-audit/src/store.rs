//! Persistence for the Web Security Auditor: `authorized_domains` and `website_audits`.
//! Repositories take a pool so the owning crate can be tested with a temporary database.

use chrono::{DateTime, Utc};
use katia_core::result::{RiskLevel, Verdict};
use katia_core::{KatiaError, KatiaResult};
use sqlx::{Row, SqlitePool};

use crate::model::{AuditSummary, AuthorizedDomain, WebAuditReport};

fn storage_error(operation: &'static str) -> impl FnOnce(sqlx::Error) -> KatiaError {
    move |_error| {
        tracing::warn!(operation, "fallo de base de datos");
        KatiaError::Storage(format!("fallo al {operation}"))
    }
}

/// Serializes a snake_case enum to its database text.
fn enum_text<T: serde::Serialize>(value: &T) -> KatiaResult<String> {
    serde_json::to_string(value)
        .map(|text| text.trim_matches('"').to_string())
        .map_err(|_| KatiaError::Internal("serialización de enumeración".into()))
}

fn enum_from_text<T: serde::de::DeserializeOwned>(text: &str) -> KatiaResult<T> {
    serde_json::from_str(&format!("\"{text}\""))
        .map_err(|_| KatiaError::Storage("valor de enumeración almacenado no válido".into()))
}

/// Records (or re-confirms) that the user controls or is authorized for `domain`.
pub async fn authorize_domain(
    pool: &SqlitePool,
    domain: &str,
    version: &str,
    now: DateTime<Utc>,
) -> KatiaResult<AuthorizedDomain> {
    sqlx::query(
        "INSERT INTO authorized_domains (id, domain, confirmed_at, confirmation_version, revoked_at) \
         VALUES (?1, ?2, ?3, ?4, NULL) \
         ON CONFLICT (domain) DO UPDATE SET \
            confirmed_at = excluded.confirmed_at, \
            confirmation_version = excluded.confirmation_version, \
            revoked_at = NULL",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(domain)
    .bind(katia_database::time_text::to_db(now))
    .bind(version)
    .execute(pool)
    .await
    .map_err(storage_error("guardar la autorización"))?;
    Ok(AuthorizedDomain {
        domain: domain.to_string(),
        confirmed_at: now,
        confirmation_version: version.to_string(),
    })
}

/// Active (not revoked) authorizations, alphabetical.
pub async fn list_authorized(pool: &SqlitePool) -> KatiaResult<Vec<AuthorizedDomain>> {
    let rows = sqlx::query(
        "SELECT domain, confirmed_at, confirmation_version FROM authorized_domains \
         WHERE revoked_at IS NULL ORDER BY domain",
    )
    .fetch_all(pool)
    .await
    .map_err(storage_error("leer dominios autorizados"))?;
    rows.iter().map(authorized_from_row).collect()
}

/// The active authorization for `domain`, if any.
pub async fn find_active(pool: &SqlitePool, domain: &str) -> KatiaResult<Option<AuthorizedDomain>> {
    let row = sqlx::query(
        "SELECT domain, confirmed_at, confirmation_version FROM authorized_domains \
         WHERE domain = ?1 AND revoked_at IS NULL",
    )
    .bind(domain)
    .fetch_optional(pool)
    .await
    .map_err(storage_error("leer dominios autorizados"))?;
    row.as_ref().map(authorized_from_row).transpose()
}

/// Revokes an authorization. Returns whether an active one existed. Past audits are kept.
pub async fn revoke(pool: &SqlitePool, domain: &str, now: DateTime<Utc>) -> KatiaResult<bool> {
    let result = sqlx::query(
        "UPDATE authorized_domains SET revoked_at = ?2 WHERE domain = ?1 AND revoked_at IS NULL",
    )
    .bind(domain)
    .bind(katia_database::time_text::to_db(now))
    .execute(pool)
    .await
    .map_err(storage_error("revocar la autorización"))?;
    Ok(result.rows_affected() > 0)
}

fn authorized_from_row(row: &sqlx::sqlite::SqliteRow) -> KatiaResult<AuthorizedDomain> {
    let confirmed: String = row
        .try_get("confirmed_at")
        .map_err(storage_error("leer dominios autorizados"))?;
    Ok(AuthorizedDomain {
        domain: row
            .try_get("domain")
            .map_err(storage_error("leer dominios autorizados"))?,
        confirmed_at: katia_database::time_text::from_db(&confirmed)?,
        confirmation_version: row
            .try_get("confirmation_version")
            .map_err(storage_error("leer dominios autorizados"))?,
    })
}

/// Stores one completed audit (full report as JSON, plus verdict and risk for listings).
pub async fn insert_audit(pool: &SqlitePool, report: &WebAuditReport) -> KatiaResult<()> {
    let result_json = serde_json::to_string(report)
        .map_err(|_| KatiaError::Internal("serialización de auditoría".into()))?;
    let checked = katia_database::time_text::to_db(report.checked_at);
    sqlx::query(
        "INSERT INTO website_audits (id, domain, verdict, risk, result_json, checked_at, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
    )
    .bind(&report.audit_id)
    .bind(&report.domain)
    .bind(enum_text(&report.result.verdict)?)
    .bind(enum_text(&report.result.risk)?)
    .bind(result_json)
    .bind(checked)
    .execute(pool)
    .await
    .map_err(storage_error("guardar la auditoría"))?;
    Ok(())
}

/// Most recent audits, newest first. `limit` is clamped to 1..=500.
pub async fn list_audits(pool: &SqlitePool, limit: u32) -> KatiaResult<Vec<AuditSummary>> {
    let rows = sqlx::query(
        "SELECT id, domain, verdict, risk, checked_at FROM website_audits \
         ORDER BY checked_at DESC, rowid DESC LIMIT ?1",
    )
    .bind(i64::from(limit.clamp(1, 500)))
    .fetch_all(pool)
    .await
    .map_err(storage_error("leer auditorías"))?;
    rows.iter()
        .map(|row| {
            let verdict: String = row
                .try_get("verdict")
                .map_err(storage_error("leer auditorías"))?;
            let risk: String = row
                .try_get("risk")
                .map_err(storage_error("leer auditorías"))?;
            let checked: String = row
                .try_get("checked_at")
                .map_err(storage_error("leer auditorías"))?;
            Ok(AuditSummary {
                audit_id: row
                    .try_get("id")
                    .map_err(storage_error("leer auditorías"))?,
                domain: row
                    .try_get("domain")
                    .map_err(storage_error("leer auditorías"))?,
                checked_at: katia_database::time_text::from_db(&checked)?,
                verdict: enum_from_text::<Verdict>(&verdict)?,
                risk: enum_from_text::<RiskLevel>(&risk)?,
            })
        })
        .collect()
}

/// Full report of one stored audit.
pub async fn get_audit(pool: &SqlitePool, audit_id: &str) -> KatiaResult<Option<WebAuditReport>> {
    let row = sqlx::query("SELECT result_json FROM website_audits WHERE id = ?1")
        .bind(audit_id)
        .fetch_optional(pool)
        .await
        .map_err(storage_error("leer auditoría"))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let json: String = row
        .try_get("result_json")
        .map_err(storage_error("leer auditoría"))?;
    serde_json::from_str(&json)
        .map(Some)
        .map_err(|_| KatiaError::Storage("auditoría almacenada no válida".into()))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use katia_audit::AuditOutcome;
    use katia_core::result::AnalysisResult;
    use katia_database::Database;
    use katia_database::audit::SqliteAuditSink;
    use uuid::Uuid;

    use super::*;
    use crate::service::{AuditRequest, run_audit};

    async fn database() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().expect("directorio temporal");
        let db = Database::open(&dir.path().join("katia.sqlite3"))
            .await
            .expect("base de datos");
        (dir, db)
    }

    #[tokio::test]
    async fn authorization_is_stored_revocable_and_reactivable() {
        let (_dir, db) = database().await;
        let pool = db.pool();
        authorize_domain(pool, "example.com", "v1", Utc::now())
            .await
            .expect("autoriza");
        assert!(
            find_active(pool, "example.com")
                .await
                .expect("lee")
                .is_some()
        );
        assert_eq!(list_authorized(pool).await.expect("lista").len(), 1);

        assert!(
            revoke(pool, "example.com", Utc::now())
                .await
                .expect("revoca")
        );
        assert!(
            find_active(pool, "example.com")
                .await
                .expect("lee")
                .is_none()
        );
        assert!(
            !revoke(pool, "example.com", Utc::now())
                .await
                .expect("revoca de nuevo")
        );

        authorize_domain(pool, "example.com", "v1", Utc::now())
            .await
            .expect("reactiva");
        assert!(
            find_active(pool, "example.com")
                .await
                .expect("lee")
                .is_some()
        );
    }

    #[tokio::test]
    async fn audit_history_round_trips_through_the_database() {
        let (_dir, db) = database().await;
        let now = Utc::now();
        let mut result = AnalysisResult::new(crate::TOOL, "resumen");
        result.verdict = katia_core::result::Verdict::NoKnownDetections;
        result.risk = katia_core::result::RiskLevel::Low;
        let report = WebAuditReport {
            audit_id: Uuid::new_v4().to_string(),
            domain: "example.com".into(),
            checked_at: now,
            checks: Vec::new(),
            result,
        };
        insert_audit(db.pool(), &report).await.expect("guarda");

        let listed = list_audits(db.pool(), 10).await.expect("lista");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].audit_id, report.audit_id);
        assert_eq!(
            listed[0].verdict,
            katia_core::result::Verdict::NoKnownDetections
        );
        let loaded = get_audit(db.pool(), &report.audit_id)
            .await
            .expect("carga")
            .expect("existe");
        assert_eq!(loaded.domain, "example.com");
    }

    #[tokio::test]
    async fn run_audit_refuses_without_confirmation_authorization_or_with_offline_mode() {
        let (_dir, db) = database().await;
        let sink = SqliteAuditSink::new(db.pool().clone());

        let no_confirm = run_audit(
            db.pool(),
            &sink,
            AuditRequest {
                domain: "example.com".into(),
                confirmed: false,
                offline_mode: false,
            },
        )
        .await;
        assert!(matches!(
            no_confirm,
            Err(KatiaError::ConfirmationRequired(_))
        ));

        let not_listed = run_audit(
            db.pool(),
            &sink,
            AuditRequest {
                domain: "example.com".into(),
                confirmed: true,
                offline_mode: false,
            },
        )
        .await;
        assert!(matches!(not_listed, Err(KatiaError::PermissionDenied(_))));

        crate::service::authorize_domain(db.pool(), &sink, "example.com", true)
            .await
            .expect("autoriza");
        let offline = run_audit(
            db.pool(),
            &sink,
            AuditRequest {
                domain: "example.com".into(),
                confirmed: true,
                offline_mode: true,
            },
        )
        .await;
        assert!(matches!(offline, Err(KatiaError::PermissionDenied(_))));

        let invalid = run_audit(
            db.pool(),
            &sink,
            AuditRequest {
                domain: "http://example.com".into(),
                confirmed: true,
                offline_mode: false,
            },
        )
        .await;
        assert!(matches!(invalid, Err(KatiaError::InvalidInput(_))));

        let events = katia_database::audit::list_recent(db.pool(), 20)
            .await
            .expect("auditoría");
        assert!(
            events
                .iter()
                .any(|e| e.action == "web_audit.denied" && e.outcome == AuditOutcome::Denied)
        );
        assert!(events.iter().any(|e| e.action == "web_audit.authorized"));
    }
}
