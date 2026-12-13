//! Live network tests. Ignored by default. Run with:
//! `KATIA_URLHAUS_KEY=... cargo test -p katia-integrations -- --ignored`

use std::sync::Arc;

use katia_core::KatiaResult;
use katia_core::result::SourceState;
use katia_core::secrets::{Secret, SecretKey, SecretStore};
use katia_database::Database;
use katia_integrations::SourceManager;
use katia_integrations::manager::SourceConfigInput;

#[tokio::test]
#[ignore = "requires network access and a URLhaus Auth-Key in KATIA_URLHAUS_KEY"]
async fn urlhaus_connection_test_with_real_key() {
    let key = std::env::var("KATIA_URLHAUS_KEY").expect("KATIA_URLHAUS_KEY must be set");
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("live.sqlite3"))
        .await
        .expect("db");
    // A real keyring would be used in the app; this test keeps the key in memory only.
    let secrets = Arc::new(MemoryKey(std::sync::Mutex::new(Some(key.clone()))));
    let manager = SourceManager::new(db.pool().clone(), secrets);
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
    let info = manager.test("urlhaus", false).await.expect("test");
    assert_eq!(
        info.state,
        SourceState::Connected,
        "last error: {:?}",
        info.last_error_code
    );
}

struct MemoryKey(std::sync::Mutex<Option<String>>);

impl SecretStore for MemoryKey {
    fn store(&self, _key: &SecretKey, secret: &Secret) -> KatiaResult<()> {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(secret.expose().to_string());
        }
        Ok(())
    }
    fn load(&self, _key: &SecretKey) -> KatiaResult<Option<Secret>> {
        let value = self.0.lock().ok().and_then(|slot| slot.clone());
        match value {
            Some(v) => Ok(Some(Secret::new(v)?)),
            None => Ok(None),
        }
    }
    fn delete(&self, _key: &SecretKey) -> KatiaResult<()> {
        Ok(())
    }
}
