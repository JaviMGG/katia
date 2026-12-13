//! Integration tests against a real SQLite file in a temporary directory.

use chrono::{Duration, Utc};
use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::cache::{CacheEntry, TtlCache};
use katia_core::config::AppSettings;
use katia_core::jobs::JobStatus;
use katia_core::{AnalysisResult, RiskLevel, Verdict};
use katia_database::audit::{self, SqliteAuditSink};
use katia_database::cache::SqliteCache;
use katia_database::history::{self, HistoryEntry};
use katia_database::jobs::{self, AnalysisJobRecord};
use katia_database::{Database, executions, settings};
use sqlx::Row;
use uuid::Uuid;

async fn open_temp() -> (tempfile::TempDir, Database) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("katia.sqlite3"))
        .await
        .expect("open and migrate");
    (dir, db)
}

#[tokio::test]
async fn migrations_apply_and_create_core_tables() {
    let (_dir, db) = open_temp().await;
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(db.pool())
    .await
    .expect("list tables");
    for expected in [
        "analysis_findings",
        "analysis_jobs",
        "audit_events",
        "cache_entries",
        "integration_configs",
        "investigation_history",
        "provider_configs",
        "settings",
        "tool_executions",
        "user_consents",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "missing table {expected}"
        );
    }
    let versions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
        .fetch_one(db.pool())
        .await
        .expect("migration table");
    assert!(versions >= 1, "at least the core migration is recorded");
}

#[tokio::test]
async fn wal_and_foreign_keys_are_enabled() {
    let (_dir, db) = open_temp().await;
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(db.pool())
        .await
        .expect("journal mode");
    assert_eq!(mode.to_lowercase(), "wal");
    let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(db.pool())
        .await
        .expect("foreign keys");
    assert_eq!(fk, 1);
}

#[tokio::test]
async fn reopening_keeps_data_and_does_not_reapply_migrations() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("katia.sqlite3");
    {
        let db = Database::open(&path).await.expect("first open");
        settings::save(
            db.pool(),
            AppSettings {
                retention_days: 30,
                ..AppSettings::default()
            },
        )
        .await
        .expect("save");
        db.close().await;
    }
    let db = Database::open(&path).await.expect("second open");
    let loaded = settings::load(db.pool()).await.expect("load");
    assert_eq!(loaded.retention_days, 30);
}

#[tokio::test]
async fn audit_is_append_only_through_api_and_sql() {
    let (_dir, db) = open_temp().await;
    // The sink type only exposes `record`; there is no update or delete method to call.
    let sink = SqliteAuditSink::new(db.pool().clone());
    let event = AuditEvent::new(AuditActor::User, "settings.updated", AuditOutcome::Success)
        .with_tool("settings")
        .with_target("settings", "app")
        .with_detail("retention_days");
    let event_id = event.id;
    sink.record(event).await.expect("record");

    let events = audit::list_recent(db.pool(), 10).await.expect("list");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, event_id);
    assert_eq!(events[0].action, "settings.updated");

    // Even with raw SQL, the triggers refuse modification.
    let update = sqlx::query("UPDATE audit_events SET action = 'tampered'")
        .execute(db.pool())
        .await;
    assert!(update.is_err(), "UPDATE on audit_events must fail");
    let delete = sqlx::query("DELETE FROM audit_events")
        .execute(db.pool())
        .await;
    assert!(delete.is_err(), "DELETE on audit_events must fail");

    let action: String = sqlx::query("SELECT action FROM audit_events WHERE id = ?1")
        .bind(event_id.to_string())
        .fetch_one(db.pool())
        .await
        .expect("row still present")
        .get("action");
    assert_eq!(action, "settings.updated");
}

#[tokio::test]
async fn agent_actor_round_trips() {
    let (_dir, db) = open_temp().await;
    let sink = SqliteAuditSink::new(db.pool().clone());
    sink.record(AuditEvent::new(
        AuditActor::Agent {
            run_id: "run-1".into(),
        },
        "tool.denied",
        AuditOutcome::Denied,
    ))
    .await
    .expect("record");
    let events = audit::list_recent(db.pool(), 5).await.expect("list");
    assert_eq!(
        events[0].actor,
        AuditActor::Agent {
            run_id: "run-1".into()
        }
    );
    assert_eq!(events[0].outcome, AuditOutcome::Denied);
}

#[tokio::test]
async fn settings_round_trip_and_validation() {
    let (_dir, db) = open_temp().await;
    let defaults = settings::load(db.pool()).await.expect("defaults");
    assert_eq!(defaults, AppSettings::default());

    let saved = settings::save(
        db.pool(),
        AppSettings {
            ai_enabled: true,
            authorized_domains: vec!["Example.org".into()],
            ..AppSettings::default()
        },
    )
    .await
    .expect("save");
    assert_eq!(saved.authorized_domains, vec!["example.org".to_string()]);
    assert!(settings::load(db.pool()).await.expect("load").ai_enabled);

    let invalid = settings::save(
        db.pool(),
        AppSettings {
            retention_days: 0,
            ..AppSettings::default()
        },
    )
    .await;
    assert!(invalid.is_err());
}

#[tokio::test]
async fn foreign_keys_are_enforced() {
    let (_dir, db) = open_temp().await;
    let orphan = sqlx::query(
        "INSERT INTO analysis_findings (id, job_id, indicator_id, kind, title, detail, severity, confidence) \
         VALUES ('f1', 'missing-job', 'i1', 'k', 't', 'd', 'low', 'heuristic')",
    )
    .execute(db.pool())
    .await;
    assert!(orphan.is_err());
}

#[tokio::test]
async fn job_history_and_executions_persist() {
    let (_dir, db) = open_temp().await;
    let job_id = Uuid::new_v4();
    let job = AnalysisJobRecord {
        id: job_id,
        tool: "link_inspect".into(),
        status: JobStatus::Queued,
        input_summary: Some("URL (hash sha256:abcd)".into()),
        created_at: Utc::now(),
        started_at: None,
        finished_at: None,
        error_code: None,
        result_json: None,
    };
    jobs::insert(db.pool(), &job).await.expect("insert job");

    let mut result = AnalysisResult::new("link_inspect", "Resumen de prueba");
    result.verdict = Verdict::NoKnownDetections;
    result.risk = RiskLevel::Low;
    let result_json = serde_json::to_string(&result).expect("json");
    jobs::update_status(
        db.pool(),
        job_id,
        JobStatus::Done,
        Some(Utc::now()),
        None,
        Some(&result_json),
    )
    .await
    .expect("update job");
    let stored = jobs::get(db.pool(), job_id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(stored.status, JobStatus::Done);
    assert!(stored.finished_at.is_some());

    let entry =
        HistoryEntry::from_analysis("Enlace de prueba", &result, Some(job_id)).expect("entry");
    history::insert(db.pool(), &entry)
        .await
        .expect("insert history");
    let listed = history::list_recent(db.pool(), 10)
        .await
        .expect("list history");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].verdict, Some(Verdict::NoKnownDetections));
    assert_eq!(listed[0].risk, Some(RiskLevel::Low));
    assert_eq!(listed[0].job_id, Some(job_id));

    let exec_id = Uuid::new_v4();
    executions::start(
        db.pool(),
        &executions::ToolExecution {
            id: exec_id,
            tool: "link_inspect".into(),
            actor: AuditActor::User,
            job_id: Some(job_id),
            confirmed: false,
            status: executions::ExecutionStatus::Running,
            started_at: Utc::now(),
            finished_at: None,
            error_code: None,
        },
    )
    .await
    .expect("start execution");
    executions::complete(
        db.pool(),
        exec_id,
        executions::ExecutionStatus::Success,
        None,
    )
    .await
    .expect("complete execution");
    let runs = executions::list_recent(db.pool(), 10)
        .await
        .expect("list executions");
    assert_eq!(runs[0].status, executions::ExecutionStatus::Success);
}

#[tokio::test]
async fn cache_respects_ttl_and_purges_expired() {
    let (_dir, db) = open_temp().await;
    let cache = SqliteCache::new(db.pool().clone());
    let now = Utc::now();
    cache
        .put(CacheEntry::new(
            "osv",
            "fresh",
            "{\"v\":1}",
            now,
            Duration::hours(1),
        ))
        .await
        .expect("put fresh");
    cache
        .put(CacheEntry::new(
            "osv",
            "stale",
            "{\"v\":2}",
            now - Duration::hours(3),
            Duration::hours(1),
        ))
        .await
        .expect("put stale");

    let fresh = cache
        .get("osv", "fresh")
        .await
        .expect("get")
        .expect("present");
    assert!(fresh.is_fresh(now));
    assert_eq!(fresh.value_json, "{\"v\":1}");

    let stale = cache
        .get("osv", "stale")
        .await
        .expect("get")
        .expect("present");
    assert!(!stale.is_fresh(now));

    let removed = cache.purge_expired(now).await.expect("purge");
    assert_eq!(removed, 1);
    assert!(cache.get("osv", "stale").await.expect("get").is_none());
    assert!(cache.get("osv", "fresh").await.expect("get").is_some());
}
