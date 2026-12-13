//! Manager tests against a real migrated SQLite database. The keyring is replaced by an
//! in-memory `SecretStore` (the trait contract), so no OS secret service is needed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use katia_core::KatiaError;
use katia_core::result::SourceState;
use katia_core::secrets::{Secret, SecretKey, SecretStore};
use katia_database::Database;
use katia_integrations::adapter::Lookup;
use katia_integrations::local_feed::FeedFormat;
use katia_integrations::manager::SourceConfigInput;
use katia_integrations::{Indicator, SourceManager};

#[derive(Default)]
struct MemorySecrets(Mutex<HashMap<String, String>>);

impl SecretStore for MemorySecrets {
    fn store(&self, key: &SecretKey, secret: &Secret) -> katia_core::KatiaResult<()> {
        let mut map = self.0.lock().map_err(|_| KatiaError::Secret)?;
        map.insert(key.as_str().to_string(), secret.expose().to_string());
        Ok(())
    }
    fn load(&self, key: &SecretKey) -> katia_core::KatiaResult<Option<Secret>> {
        let map = self.0.lock().map_err(|_| KatiaError::Secret)?;
        match map.get(key.as_str()) {
            Some(value) => Ok(Some(Secret::new(value.clone())?)),
            None => Ok(None),
        }
    }
    fn delete(&self, key: &SecretKey) -> katia_core::KatiaResult<()> {
        let mut map = self.0.lock().map_err(|_| KatiaError::Secret)?;
        map.remove(key.as_str());
        Ok(())
    }
}

async fn manager(dir: &tempfile::TempDir) -> (SourceManager, Arc<MemorySecrets>) {
    let db = Database::open(&dir.path().join("test.sqlite3"))
        .await
        .expect("db");
    let secrets = Arc::new(MemorySecrets::default());
    let manager = SourceManager::new(db.pool().clone(), secrets.clone());
    (manager, secrets)
}

fn csv_feed() -> Vec<u8> {
    b"kind,value,label\nipv4,192.0.2.10,campana de prueba\ndomain,example.com,\nipv4,example.net,tipo incorrecto\n"
        .to_vec()
}

#[tokio::test]
async fn local_feed_import_and_lookup_work_offline() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (manager, _) = manager(&dir).await;

    let before = manager.info("local_feed", true).await.expect("info");
    assert_eq!(before.state, SourceState::NotConfigured);

    let report = manager
        .import_local_feed("prueba.csv", &csv_feed(), FeedFormat::Csv)
        .await
        .expect("import");
    assert_eq!(report.stored, 2);
    assert_eq!(report.rejected, 1);

    let after = manager.info("local_feed", true).await.expect("info");
    assert_eq!(after.state, SourceState::Connected);
    assert_eq!(after.local_entries, Some(2));

    let hit = Indicator::parse("192.0.2.10").expect("indicator");
    match manager
        .lookup_one("local_feed", &hit, true)
        .await
        .expect("lookup")
    {
        Lookup::Listed { confirmed, .. } => assert!(!confirmed, "user lists are never confirmed"),
        other => panic!("expected listing, got {other:?}"),
    }
    let miss = Indicator::parse("192.0.2.99").expect("indicator");
    assert_eq!(
        manager
            .lookup_one("local_feed", &miss, true)
            .await
            .expect("lookup"),
        Lookup::NotListed
    );

    let removed = manager
        .delete_local_feed("prueba.csv")
        .await
        .expect("delete");
    assert_eq!(removed, 2);
}

#[tokio::test]
async fn oversized_and_empty_imports_are_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (manager, _) = manager(&dir).await;
    let empty = manager
        .import_local_feed("vacia", b"kind,value\n", FeedFormat::Csv)
        .await;
    assert!(matches!(empty, Err(KatiaError::InvalidInput(_))));
    let too_big = vec![b'a'; katia_integrations::manager::MAX_FEED_BYTES + 1];
    let result = manager
        .import_local_feed("grande", &too_big, FeedFormat::Csv)
        .await;
    assert!(matches!(result, Err(KatiaError::FileTooLarge { .. })));
}

#[tokio::test]
async fn api_key_is_stored_in_secret_store_and_never_returned() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (manager, secrets) = manager(&dir).await;
    let configured = manager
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
    assert_eq!(configured.state, SourceState::NotConfigured, "no key yet");

    let with_key = manager
        .set_api_key("urlhaus", "clave-de-prueba-123".to_string())
        .await
        .expect("set key");
    assert!(with_key.has_api_key);
    assert_eq!(with_key.state, SourceState::Disconnected);
    let rendered = format!("{with_key:?}");
    assert!(!rendered.contains("clave-de-prueba"));
    let stored = secrets
        .0
        .lock()
        .expect("lock")
        .get("integration/urlhaus")
        .cloned();
    assert_eq!(stored.as_deref(), Some("clave-de-prueba-123"));

    let removed = manager.delete_api_key("urlhaus").await.expect("delete key");
    assert!(!removed.has_api_key);
    assert_eq!(removed.state, SourceState::NotConfigured);
}

#[tokio::test]
async fn offline_mode_refuses_remote_sources() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (manager, _) = manager(&dir).await;
    manager
        .set_api_key("urlhaus", "clave-offline".to_string())
        .await
        .expect("key");
    manager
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
    let info = manager.info("urlhaus", true).await.expect("info");
    assert_eq!(info.state, SourceState::Offline);
    let indicator = Indicator::parse("example.com").expect("indicator");
    assert!(matches!(
        manager.lookup_one("urlhaus", &indicator, true).await,
        Err(KatiaError::Unavailable(_))
    ));
    assert!(matches!(
        manager.test("urlhaus", true).await,
        Err(KatiaError::Unavailable(_))
    ));
}

#[tokio::test]
async fn failing_source_is_isolated_and_reported_as_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (manager, _) = manager(&dir).await;
    // A private literal address is refused by the SSRF guard before any connection is made.
    manager
        .configure(
            "generic_http",
            SourceConfigInput {
                enabled: true,
                base_url: Some("https://127.0.0.1/check/{value}".to_string()),
                auth_header: None,
                listed_pointer: Some("/listed".to_string()),
            },
        )
        .await
        .expect("configure");
    manager
        .import_local_feed("lista", &csv_feed(), FeedFormat::Csv)
        .await
        .expect("import");

    let indicator = Indicator::parse("example.com").expect("indicator");
    let failed = manager.lookup_one("generic_http", &indicator, false).await;
    assert!(matches!(failed, Err(KatiaError::PermissionDenied(_))));
    let info = manager.info("generic_http", false).await.expect("info");
    assert_eq!(info.state, SourceState::Error);
    assert_eq!(info.last_error_code.as_deref(), Some("permission_denied"));

    // The local source keeps working.
    let local = manager
        .lookup_one("local_feed", &indicator, false)
        .await
        .expect("local");
    assert!(matches!(local, Lookup::Listed { .. }));
}

#[tokio::test]
async fn generic_source_rejects_invalid_configuration() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (manager, _) = manager(&dir).await;
    let result = manager
        .configure(
            "generic_http",
            SourceConfigInput {
                enabled: true,
                base_url: Some("http://example.com/{value}".to_string()),
                auth_header: None,
                listed_pointer: Some("/x".to_string()),
            },
        )
        .await;
    assert!(matches!(result, Err(KatiaError::InvalidInput(_))));
}

/// A secret store that is always unreachable, like a desktop without a Secret Service.
struct BrokenSecrets;

impl SecretStore for BrokenSecrets {
    fn store(&self, _key: &SecretKey, _secret: &Secret) -> katia_core::KatiaResult<()> {
        Err(KatiaError::Secret)
    }
    fn load(&self, _key: &SecretKey) -> katia_core::KatiaResult<Option<Secret>> {
        Err(KatiaError::Secret)
    }
    fn delete(&self, _key: &SecretKey) -> katia_core::KatiaResult<()> {
        Err(KatiaError::Secret)
    }
}

#[tokio::test]
async fn listing_sources_survives_an_unavailable_secret_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("test.sqlite3"))
        .await
        .expect("db");
    let manager = SourceManager::new(db.pool().clone(), Arc::new(BrokenSecrets));

    let infos = manager.list(true).await.expect("list must not fail");
    let urlhaus = infos
        .iter()
        .find(|info| info.id == "urlhaus")
        .expect("urlhaus listed");
    assert!(!urlhaus.has_api_key);
    assert_eq!(urlhaus.state, SourceState::NotConfigured);
}
