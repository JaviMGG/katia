//! Threat-intel tests against a real migrated SQLite database. The keyring is an in-memory
//! `SecretStore`; remote sources are never contacted (state is controlled so no request is made).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::{Duration, Utc};
use katia_core::cache::{CacheEntry, TtlCache};
use katia_core::result::{SourceState, Verdict};
use katia_core::secrets::{Secret, SecretKey, SecretStore};
use katia_core::{KatiaError, KatiaResult};
use katia_database::Database;
use katia_database::cache::SqliteCache;
use katia_integrations::SourceManager;
use katia_integrations::adapter::Lookup;
use katia_integrations::local_feed::FeedFormat;
use katia_integrations::manager::SourceConfigInput;
use katia_threat_intel::Indicator;
use katia_threat_intel::export;
use katia_threat_intel::lookup::{LookupOptions, lookup_indicator, recent_lookups};
use katia_threat_intel::store::{self, Classification, RelationKind};

#[derive(Default)]
struct MemorySecrets(Mutex<HashMap<String, String>>);

impl SecretStore for MemorySecrets {
    fn store(&self, key: &SecretKey, secret: &Secret) -> KatiaResult<()> {
        let mut map = self.0.lock().map_err(|_| KatiaError::Secret)?;
        map.insert(key.as_str().to_string(), secret.expose().to_string());
        Ok(())
    }
    fn load(&self, key: &SecretKey) -> KatiaResult<Option<Secret>> {
        let map = self.0.lock().map_err(|_| KatiaError::Secret)?;
        Ok(match map.get(key.as_str()) {
            Some(value) => Some(Secret::new(value.clone())?),
            None => None,
        })
    }
    fn delete(&self, key: &SecretKey) -> KatiaResult<()> {
        let mut map = self.0.lock().map_err(|_| KatiaError::Secret)?;
        map.remove(key.as_str());
        Ok(())
    }
}

struct Env {
    db: Database,
    manager: SourceManager,
    cache: SqliteCache,
}

async fn env(dir: &tempfile::TempDir) -> Env {
    let db = Database::open(&dir.path().join("ti.sqlite3"))
        .await
        .expect("db");
    let manager = SourceManager::new(db.pool().clone(), Arc::new(MemorySecrets::default()));
    let cache = SqliteCache::new(db.pool().clone());
    Env { db, manager, cache }
}

fn options(offline: bool, confirmed: bool) -> LookupOptions {
    LookupOptions {
        offline,
        confirmed,
        require_confirmation: true,
        now: Utc::now(),
    }
}

async fn import_local(env: &Env, rows: &str) {
    env.manager
        .import_local_feed("lista", rows.as_bytes(), FeedFormat::Csv)
        .await
        .expect("import");
}

#[tokio::test]
async fn no_sources_means_not_analyzed_not_safe() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = env(&dir).await;
    let result = lookup_indicator(
        "198.51.100.7",
        &env.manager,
        &env.cache,
        env.db.pool(),
        options(true, false),
    )
    .await
    .expect("lookup");
    assert_eq!(result.verdict, Verdict::NotAnalyzed);
    assert!(result.summary.contains("No se ha consultado"));
}

#[tokio::test]
async fn local_listing_is_heuristic_and_negative_is_not_safe() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = env(&dir).await;
    import_local(&env, "kind,value,label\nipv4,192.0.2.10,lista propia\n").await;

    let hit = lookup_indicator(
        "192.0.2.10",
        &env.manager,
        &env.cache,
        env.db.pool(),
        options(true, false),
    )
    .await
    .expect("lookup");
    assert_eq!(
        hit.verdict,
        Verdict::SuspiciousHeuristic,
        "user lists are never confirmed"
    );
    assert!(!hit.indicators.is_empty());

    let miss = lookup_indicator(
        "192.0.2.99",
        &env.manager,
        &env.cache,
        env.db.pool(),
        options(true, false),
    )
    .await
    .expect("lookup");
    assert_eq!(miss.verdict, Verdict::NoKnownDetections);
    assert!(
        miss.limitations
            .iter()
            .any(|l| l.contains("no equivale a seguro"))
    );
}

#[tokio::test]
async fn invalid_input_is_rejected_before_any_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = env(&dir).await;
    let result = lookup_indicator(
        "no es un indicador",
        &env.manager,
        &env.cache,
        env.db.pool(),
        options(true, false),
    )
    .await;
    assert!(matches!(result, Err(KatiaError::InvalidInput(_))));
}

#[tokio::test]
async fn remote_transmission_requires_confirmation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = env(&dir).await;
    env.manager
        .set_api_key("urlhaus", "clave-de-prueba".to_string())
        .await
        .expect("key");
    env.manager
        .configure(
            "urlhaus",
            SourceConfigInput {
                enabled: true,
                base_url: None,
                auth_header: None,
                listed_pointer: None,
            },
        )
        .await
        .expect("configure");
    // Online and configured: the indicator would leave the machine, so confirmation is required.
    let result = lookup_indicator(
        "example.com",
        &env.manager,
        &env.cache,
        env.db.pool(),
        options(false, false),
    )
    .await;
    assert!(matches!(result, Err(KatiaError::ConfirmationRequired(_))));
}

#[tokio::test]
async fn offline_serves_cached_remote_answer_with_its_age_and_offline_state() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = env(&dir).await;
    env.manager
        .set_api_key("urlhaus", "clave-de-prueba".to_string())
        .await
        .expect("key");
    env.manager
        .configure(
            "urlhaus",
            SourceConfigInput {
                enabled: true,
                base_url: None,
                auth_header: None,
                listed_pointer: None,
            },
        )
        .await
        .expect("configure");

    let fetched = Utc::now() - Duration::hours(30);
    let lookup = Lookup::Listed {
        confirmed: true,
        summary: "registro de prueba".to_string(),
        evidence: vec![],
    };
    let value = serde_json::to_string(&lookup).expect("json");
    env.cache
        .put(CacheEntry::new(
            "ti:urlhaus",
            "url:https://example.com/malware.bin",
            value,
            fetched,
            Duration::hours(6),
        ))
        .await
        .expect("cache put");

    let result = lookup_indicator(
        "https://example.com/malware.bin",
        &env.manager,
        &env.cache,
        env.db.pool(),
        options(true, false),
    )
    .await
    .expect("lookup");
    assert_eq!(result.verdict, Verdict::MaliciousConfirmed);
    let urlhaus = result
        .sources
        .iter()
        .find(|s| s.source == "urlhaus")
        .expect("source");
    assert_eq!(urlhaus.state, SourceState::Offline);
    assert_eq!(
        urlhaus.last_sync.map(|t| t.timestamp()),
        Some(fetched.timestamp())
    );
    assert!(result.limitations.iter().any(|l| l.contains("caché")));
    assert!(result.indicators[0].title.contains("caché"));
}

#[tokio::test]
async fn offline_without_cache_is_not_analyzed_for_that_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = env(&dir).await;
    env.manager
        .set_api_key("urlhaus", "clave-de-prueba".to_string())
        .await
        .expect("key");
    env.manager
        .configure(
            "urlhaus",
            SourceConfigInput {
                enabled: true,
                base_url: None,
                auth_header: None,
                listed_pointer: None,
            },
        )
        .await
        .expect("configure");
    let result = lookup_indicator(
        "example.com",
        &env.manager,
        &env.cache,
        env.db.pool(),
        options(true, false),
    )
    .await
    .expect("lookup");
    assert_eq!(result.verdict, Verdict::NotAnalyzed);
    assert!(
        result
            .sources
            .iter()
            .any(|s| s.source == "urlhaus" && s.state == SourceState::Offline)
    );
}

#[tokio::test]
async fn lookups_are_recorded_in_history() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = env(&dir).await;
    lookup_indicator(
        "example.com",
        &env.manager,
        &env.cache,
        env.db.pool(),
        options(true, false),
    )
    .await
    .expect("lookup");
    let recent = recent_lookups(env.db.pool(), 10).await.expect("history");
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].title, "example.com");
}

#[tokio::test]
async fn notes_classification_and_relations_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = env(&dir).await;
    let pool = env.db.pool();
    let ip = Indicator::parse("192.0.2.10").expect("ip");
    let domain = Indicator::parse("example.com").expect("domain");
    let now = Utc::now();

    store::set_classification(pool, &ip, Classification::Suspicious, now)
        .await
        .expect("classify");
    let note = store::add_note(pool, &ip, "  Vista en el registro DNS  ", now)
        .await
        .expect("note");
    assert_eq!(note.body, "Vista en el registro DNS");
    store::add_relation(
        pool,
        &domain,
        &ip,
        RelationKind::ResolvesTo,
        Some("A record"),
        now,
    )
    .await
    .expect("relation");

    let detail = store::detail(pool, &ip).await.expect("detail");
    let stored = detail.indicator.expect("stored");
    assert_eq!(stored.classification, Classification::Suspicious);
    assert_eq!(detail.notes.len(), 1);
    assert_eq!(
        detail.relations.len(),
        1,
        "relations are listed in both directions"
    );
    assert_eq!(detail.relations[0].source.value, "example.com");

    let duplicate =
        store::add_relation(pool, &domain, &ip, RelationKind::ResolvesTo, None, now).await;
    assert!(matches!(duplicate, Err(KatiaError::InvalidInput(_))));
    let loop_relation =
        store::add_relation(pool, &ip, &ip, RelationKind::RelatedTo, None, now).await;
    assert!(matches!(loop_relation, Err(KatiaError::InvalidInput(_))));

    assert!(
        store::delete_note(pool, &note.id)
            .await
            .expect("delete note")
    );
    let relation_id = detail.relations[0].id.clone();
    assert!(
        store::delete_relation(pool, &relation_id)
            .await
            .expect("delete relation")
    );
    assert!(store::add_note(pool, &ip, "   ", now).await.is_err());
}

#[tokio::test]
async fn exports_are_valid_json_and_neutralized_csv() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = env(&dir).await;
    let pool = env.db.pool();
    let ip = Indicator::parse("192.0.2.10").expect("ip");
    store::add_note(pool, &ip, "=HYPERLINK(\"http://x\")", Utc::now())
        .await
        .expect("note");
    let detail = store::detail(pool, &ip).await.expect("detail");
    let json = export::indicator_json(&detail).expect("json");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    assert!(parsed.get("notes").is_some());
    let csv = export::indicator_csv(&detail).expect("csv");
    assert!(
        csv.contains("'=HYPERLINK"),
        "formula must be neutralized: {csv}"
    );
}
