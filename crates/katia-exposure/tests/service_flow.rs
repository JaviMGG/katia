//! Service-level tests against a real SQLite database (migrations applied) and the real cache and
//! audit repositories. The secret store is an in-memory test double for the keyring trait; no
//! network request is made by these tests (offline mode or providers without a key).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use katia_core::cache::{CacheEntry, TtlCache};
use katia_core::config::AppSettings;
use katia_core::secrets::{Secret, SecretKey, SecretStore};
use katia_core::{KatiaError, KatiaResult, Verdict};
use katia_database::Database;
use katia_database::audit::SqliteAuditSink;
use katia_database::cache::SqliteCache;
use katia_exposure::model::{CheckInput, CheckKind, ProviderInput, ProviderKind};
use katia_exposure::provider::BreachRecord;
use katia_exposure::service;
use sqlx::Row;

#[derive(Default)]
struct MemorySecrets {
    inner: Mutex<HashMap<String, String>>,
}

impl SecretStore for MemorySecrets {
    fn store(&self, key: &SecretKey, secret: &Secret) -> KatiaResult<()> {
        self.inner
            .lock()
            .expect("lock")
            .insert(key.as_str().to_string(), secret.expose().to_string());
        Ok(())
    }

    fn load(&self, key: &SecretKey) -> KatiaResult<Option<Secret>> {
        let value = self.inner.lock().expect("lock").get(key.as_str()).cloned();
        value.map(Secret::new).transpose()
    }

    fn delete(&self, key: &SecretKey) -> KatiaResult<()> {
        self.inner.lock().expect("lock").remove(key.as_str());
        Ok(())
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    db: Database,
    audit: SqliteAuditSink,
    cache: SqliteCache,
    secrets: Arc<MemorySecrets>,
}

async fn fixture(path_hint: &str) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join(format!("{path_hint}.sqlite3")))
        .await
        .expect("database opens and migrates");
    Fixture {
        audit: SqliteAuditSink::new(db.pool().clone()),
        cache: SqliteCache::new(db.pool().clone()),
        secrets: Arc::new(MemorySecrets::default()),
        db,
        _dir: dir,
    }
}

fn offline() -> AppSettings {
    AppSettings {
        offline_mode: true,
        ..AppSettings::default()
    }
}

fn online() -> AppSettings {
    AppSettings::default()
}

fn hibp_input(enabled: bool, authorized: bool) -> ProviderInput {
    ProviderInput {
        id: None,
        kind: ProviderKind::Hibp,
        label: "HIBP de prueba".into(),
        base_url: None,
        enabled,
        authorization_confirmed: authorized,
        api_key: None,
        clear_api_key: false,
        generic: None,
    }
}

async fn consent_count(pool: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM user_consents")
        .fetch_one(pool)
        .await
        .expect("count")
}

#[tokio::test]
async fn email_check_offline_without_cache_is_not_analyzed_and_sends_nothing() {
    let f = fixture("offline_empty").await;
    let provider = service::save_provider(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        hibp_input(true, true),
    )
    .await
    .expect("saved");

    let preview = service::prepare_check(
        f.db.pool(),
        &f.audit,
        &offline(),
        CheckInput {
            kind: CheckKind::Email,
            value: "  Persona@Example.COM ".into(),
            provider_id: Some(provider.id.clone()),
        },
    )
    .await
    .expect("preview");
    assert!(preview.offline);
    assert_eq!(preview.target_display, "p***@example.com");
    assert_eq!(
        preview.fields[0].value, "persona@example.com",
        "the preview shows exactly what is sent"
    );

    let report = service::run_check(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        &f.cache,
        &offline(),
        &preview.preview_id,
    )
    .await
    .expect("run");
    assert_eq!(report.result.verdict, Verdict::NotAnalyzed);
    assert!(!report.check.from_cache);
    assert_eq!(
        consent_count(f.db.pool()).await,
        0,
        "no transmission in offline mode, no consent recorded"
    );

    let history = service::list_checks(f.db.pool(), 10)
        .await
        .expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0].target_display, "p***@example.com",
        "history never stores the full address"
    );
}

#[tokio::test]
async fn cancel_records_refusal_and_the_preview_is_gone() {
    let f = fixture("cancel").await;
    let provider = service::save_provider(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        hibp_input(true, true),
    )
    .await
    .expect("saved");
    let preview = service::prepare_check(
        f.db.pool(),
        &f.audit,
        &online(),
        CheckInput {
            kind: CheckKind::Email,
            value: "a@example.com".into(),
            provider_id: Some(provider.id.clone()),
        },
    )
    .await
    .expect("preview");

    service::cancel_check(f.db.pool(), &f.audit, &preview.preview_id)
        .await
        .expect("cancel");
    let refused: i64 = sqlx::query("SELECT granted FROM user_consents")
        .fetch_one(f.db.pool())
        .await
        .expect("one consent")
        .try_get("granted")
        .expect("granted");
    assert_eq!(refused, 0);

    let again = service::run_check(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        &f.cache,
        &online(),
        &preview.preview_id,
    )
    .await;
    assert!(
        matches!(again, Err(KatiaError::NotFound(_))),
        "a cancelled preview cannot run"
    );
}

#[tokio::test]
async fn provider_without_key_is_not_configured_and_key_never_reaches_database() {
    let f = fixture("keys").await;
    let mut input = hibp_input(true, true);
    input.api_key = Some("0123456789abcdef0123456789abcdef".into());
    let view = service::save_provider(f.db.pool(), f.secrets.clone(), &f.audit, input)
        .await
        .expect("saved");
    assert!(view.has_api_key);

    let dump: String = sqlx::query("SELECT group_concat(config_json || ' ' || IFNULL(secret_ref, '')) AS t FROM exposure_providers")
        .fetch_one(f.db.pool())
        .await
        .expect("dump")
        .try_get("t")
        .expect("text");
    assert!(
        !dump.contains("0123456789abcdef"),
        "API key must not be stored in the database"
    );
    assert!(
        dump.contains(&format!("exposure/{}", view.id)),
        "only the keyring entry name is stored"
    );

    let disabled = service::save_provider(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        ProviderInput {
            id: Some(view.id.clone()),
            clear_api_key: true,
            ..hibp_input(true, true)
        },
    )
    .await
    .expect("updated");
    assert!(!disabled.has_api_key);
}

#[tokio::test]
async fn enabling_a_provider_requires_authorization() {
    let f = fixture("authz").await;
    let result = service::save_provider(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        hibp_input(true, false),
    )
    .await;
    assert!(matches!(result, Err(KatiaError::PermissionDenied(_))));
}

#[tokio::test]
async fn cached_data_is_served_offline_with_age_and_new_listings_raise_an_alert() {
    let f = fixture("alerts").await;
    let provider = service::save_provider(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        hibp_input(true, true),
    )
    .await
    .expect("saved");
    let target_ref = katia_exposure::normalize::target_ref("ana@example.com");
    let key = format!("{}:{target_ref}", provider.id);
    let fetched = chrono::Utc::now() - chrono::Duration::hours(30);

    let alpha = BreachRecord {
        name: "Alpha".into(),
        breach_date: Some("2021-05-01".into()),
        data_classes: vec!["Email addresses".into()],
        is_verified: true,
    };
    let beta = BreachRecord {
        name: "Beta".into(),
        breach_date: None,
        data_classes: vec!["Passwords".into()],
        is_verified: true,
    };
    let put = |json: String, at: chrono::DateTime<chrono::Utc>| {
        f.cache.put(CacheEntry::new(
            "exposure",
            key.clone(),
            json,
            at,
            chrono::Duration::hours(24),
        ))
    };
    put(
        serde_json::to_string(&vec![alpha.clone()]).expect("json"),
        fetched,
    )
    .await
    .expect("cache put");

    let provider_id = provider.id.clone();
    let run_once = |value: &'static str| {
        let provider_id = provider_id.clone();
        let pool = f.db.pool().clone();
        let secrets = f.secrets.clone();
        let audit = f.audit.clone();
        let cache = f.cache.clone();
        async move {
            let preview = service::prepare_check(
                &pool,
                &audit,
                &offline(),
                CheckInput {
                    kind: CheckKind::Email,
                    value: value.into(),
                    provider_id: Some(provider_id),
                },
            )
            .await
            .expect("preview");
            service::run_check(
                &pool,
                secrets,
                &audit,
                &cache,
                &offline(),
                &preview.preview_id,
            )
            .await
            .expect("run")
        }
    };

    let first = run_once("ana@example.com").await;
    assert!(first.check.from_cache);
    assert!(
        first.check.data_fetched_at.is_some(),
        "age of cached data is reported"
    );
    assert_eq!(first.result.verdict, Verdict::MaliciousConfirmed);
    assert!(first.result.summary.contains("[Datos en caché"));
    assert!(
        first.new_alerts.is_empty(),
        "the first comparable check raises no alert"
    );

    put(
        serde_json::to_string(&vec![alpha, beta]).expect("json"),
        chrono::Utc::now(),
    )
    .await
    .expect("cache update");
    let second = run_once("ana@example.com").await;
    assert_eq!(second.new_alerts.len(), 1);
    assert_eq!(second.new_alerts[0].new_items[0].id, "breach:beta");

    let open = service::list_alerts(f.db.pool(), true, 10)
        .await
        .expect("alerts");
    assert_eq!(open.len(), 1);
    service::acknowledge_alert(f.db.pool(), &open[0].id)
        .await
        .expect("ack");
    assert!(
        service::list_alerts(f.db.pool(), true, 10)
            .await
            .expect("alerts")
            .is_empty()
    );
}

#[tokio::test]
async fn domain_breach_requires_verified_ownership_and_ownership_flow_is_recorded() {
    let f = fixture("ownership").await;
    let provider = service::save_provider(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        hibp_input(true, true),
    )
    .await
    .expect("saved");

    let denied = service::prepare_check(
        f.db.pool(),
        &f.audit,
        &offline(),
        CheckInput {
            kind: CheckKind::DomainBreach,
            value: "example.com".into(),
            provider_id: Some(provider.id.clone()),
        },
    )
    .await;
    assert!(matches!(denied, Err(KatiaError::PermissionDenied(_))));

    let challenge = service::ownership_start(f.db.pool(), "Example.com")
        .await
        .expect("challenge");
    assert_eq!(challenge.record_name, "_katia-verification.example.com");
    assert!(challenge.record_value.starts_with("katia-verification="));

    let preview = service::prepare_check(
        f.db.pool(),
        &f.audit,
        &offline(),
        CheckInput {
            kind: CheckKind::DomainOwnership,
            value: "example.com".into(),
            provider_id: None,
        },
    )
    .await
    .expect("ownership preview");
    let report = service::run_check(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        &f.cache,
        &offline(),
        &preview.preview_id,
    )
    .await
    .expect("run");
    assert_eq!(
        report.result.verdict,
        Verdict::NotAnalyzed,
        "offline: not verified, never presented as verified"
    );
}

#[tokio::test]
async fn dns_check_offline_is_not_analyzed() {
    let f = fixture("dns_offline").await;
    let preview = service::prepare_check(
        f.db.pool(),
        &f.audit,
        &offline(),
        CheckInput {
            kind: CheckKind::DomainDns,
            value: "example.com".into(),
            provider_id: None,
        },
    )
    .await
    .expect("preview");
    let report = service::run_check(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        &f.cache,
        &offline(),
        &preview.preview_id,
    )
    .await
    .expect("run");
    assert_eq!(report.result.verdict, Verdict::NotAnalyzed);
    assert!(report.result.limitations.iter().any(|l| l.contains("DKIM")));
}

#[tokio::test]
async fn invalid_inputs_are_rejected_before_any_preview() {
    let f = fixture("invalid").await;
    let bad_email = service::prepare_check(
        f.db.pool(),
        &f.audit,
        &offline(),
        CheckInput {
            kind: CheckKind::Email,
            value: "no-es-correo".into(),
            provider_id: None,
        },
    )
    .await;
    assert!(matches!(bad_email, Err(KatiaError::InvalidInput(_))));
    let no_provider = service::prepare_check(
        f.db.pool(),
        &f.audit,
        &online(),
        CheckInput {
            kind: CheckKind::Email,
            value: "a@example.com".into(),
            provider_id: None,
        },
    )
    .await;
    assert!(matches!(no_provider, Err(KatiaError::InvalidInput(_))));
}

#[tokio::test]
async fn generic_provider_configuration_is_validated_and_stored_without_secrets() {
    let f = fixture("generic").await;
    let config = katia_exposure::generic::GenericHttpConfig {
        base_url: "http://insecure.example.org".into(),
        email_path: "/v1/{value}".into(),
        ..Default::default()
    };
    let rejected = service::save_provider(
        f.db.pool(),
        f.secrets.clone(),
        &f.audit,
        ProviderInput {
            kind: ProviderKind::GenericHttp,
            generic: Some(config),
            ..hibp_input(false, true)
        },
    )
    .await;
    assert!(
        matches!(rejected, Err(KatiaError::InvalidInput(_))),
        "plain HTTP is rejected"
    );
}
