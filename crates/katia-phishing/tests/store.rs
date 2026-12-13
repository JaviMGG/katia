//! Persistence against a real SQLite file (migrations applied by katia-database).

use katia_core::{KatiaError, Verdict};
use katia_database::Database;
use katia_database::history;
use katia_phishing::{InputKind, InputSource, analyze, store};

#[tokio::test]
async fn saves_lists_and_reloads_analyses_and_feeds_global_history() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("katia.sqlite3"))
        .await
        .expect("open and migrate");
    let pool = db.pool();

    let report = analyze(
        InputKind::Sms,
        InputSource::Pasted,
        "URGENTE: confirme sus datos en https://bit.ly/abc".as_bytes(),
    )
    .expect("analysis");
    let id = store::save(pool, &report).await.expect("save");

    let items = store::list(pool, 10).await.expect("list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, id);
    assert_eq!(items[0].input_kind, InputKind::Sms);
    assert_eq!(items[0].verdict, Verdict::SuspiciousHeuristic);
    assert_eq!(
        items[0].indicator_count as usize,
        report.result.indicators.len()
    );

    let reloaded = store::get(pool, &id).await.expect("get");
    assert_eq!(reloaded, report);

    let global = history::list_recent(pool, 10).await.expect("history");
    assert_eq!(global.len(), 1);
    assert_eq!(global[0].tool, "phishing_analyze_text");

    assert!(matches!(
        store::get(pool, "no-es-un-uuid").await,
        Err(KatiaError::NotFound(_))
    ));
    let other = uuid::Uuid::new_v4().to_string();
    assert!(matches!(
        store::get(pool, &other).await,
        Err(KatiaError::NotFound(_))
    ));
}

#[tokio::test]
async fn stored_content_is_only_a_hash_not_the_text() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("katia.sqlite3"))
        .await
        .expect("open");
    let secret = "frase-unica-no-debe-persistir-9f3";
    let report =
        analyze(InputKind::Text, InputSource::Pasted, secret.as_bytes()).expect("analysis");
    store::save(db.pool(), &report).await.expect("save");
    let stored: String = sqlx::query_scalar("SELECT report_json FROM phishing_analysis")
        .fetch_one(db.pool())
        .await
        .expect("row");
    assert!(!stored.contains(secret));
    assert_eq!(report.input_sha256.len(), 64);
}
