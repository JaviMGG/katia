//! Secret storage through the operating system keyring. API keys never go to the
//! database, localStorage, logs or frontend files.
//!
//! Backends: `keyring-core` with the platform store installed by [`install_default_store`].
//! Linux: freedesktop Secret Service over D-Bus (`org.freedesktop.secrets`, provided by
//! GNOME Keyring or KWallet). Windows: Credential Manager. macOS: Keychain.
//! Unsupported platforms return `Unavailable`.
//! Blocking calls: run them with `spawn_blocking` from async code.

use std::fmt;
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
use std::sync::Arc;

use keyring_core::CredentialStore;

use crate::error::{KatiaError, KatiaResult};

/// Installs the platform credential store as the process default. Call once at startup,
/// before any secret is accessed.
#[cfg(target_os = "linux")]
pub fn install_default_store() -> KatiaResult<()> {
    let store: Arc<CredentialStore> =
        zbus_secret_service_keyring_store::Store::new().map_err(|_| KatiaError::Secret)?;
    keyring_core::set_default_store(store);
    Ok(())
}

/// Installs the Windows Credential Manager store as the process default.
#[cfg(target_os = "windows")]
pub fn install_default_store() -> KatiaResult<()> {
    let store: Arc<CredentialStore> =
        windows_native_keyring_store::Store::new().map_err(|_| KatiaError::Secret)?;
    keyring_core::set_default_store(store);
    Ok(())
}

/// Installs the macOS Keychain store as the process default.
#[cfg(target_os = "macos")]
pub fn install_default_store() -> KatiaResult<()> {
    let store: Arc<CredentialStore> =
        apple_native_keyring_store::keychain::Store::new().map_err(|_| KatiaError::Secret)?;
    keyring_core::set_default_store(store);
    Ok(())
}

/// Installs the platform credential store as the process default. Call once at startup.
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub fn install_default_store() -> KatiaResult<()> {
    Err(KatiaError::Unavailable(
        "almacén de secretos no implementado para esta plataforma".to_string(),
    ))
}

/// A secret value. `Debug` is redacted; there is no `Display` and no `Serialize`.
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> KatiaResult<Self> {
        let value = value.into();
        if value.is_empty() || value.len() > 4096 {
            return Err(KatiaError::InvalidInput(
                "el secreto está vacío o es demasiado largo".to_string(),
            ));
        }
        Ok(Self(value))
    }

    /// Exposes the raw value. Only use it to call the remote API; never log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Identifies a secret by logical name, e.g. `provider/openai`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretKey(String);

impl SecretKey {
    /// Accepts ASCII letters, digits, `/`, `-`, `_`, `.` (max 128 chars). No `..`, no leading `/` or `.`.
    pub fn new(name: &str) -> KatiaResult<Self> {
        let valid = !name.is_empty()
            && name.len() <= 128
            && !name.contains("..")
            && !name.starts_with(['/', '.'])
            && !name.ends_with('/')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'));
        if !valid {
            return Err(KatiaError::InvalidInput(
                "nombre de secreto no válido".to_string(),
            ));
        }
        Ok(Self(name.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Storage contract for secrets.
pub trait SecretStore: Send + Sync {
    fn store(&self, key: &SecretKey, secret: &Secret) -> KatiaResult<()>;
    /// Returns `Ok(None)` when no secret is stored under `key`.
    fn load(&self, key: &SecretKey) -> KatiaResult<Option<Secret>>;
    /// Deletes the secret. Deleting a missing secret is not an error.
    fn delete(&self, key: &SecretKey) -> KatiaResult<()>;
}

/// OS keyring implementation. `service` namespaces all KATIA entries.
#[derive(Debug, Clone)]
pub struct OsKeyringStore {
    service: String,
}

impl OsKeyringStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, key: &SecretKey) -> KatiaResult<keyring_core::Entry> {
        keyring_core::Entry::new(&self.service, key.as_str()).map_err(|_| KatiaError::Secret)
    }
}

impl SecretStore for OsKeyringStore {
    fn store(&self, key: &SecretKey, secret: &Secret) -> KatiaResult<()> {
        self.entry(key)?
            .set_password(secret.expose())
            .map_err(|_| KatiaError::Secret)
    }

    fn load(&self, key: &SecretKey) -> KatiaResult<Option<Secret>> {
        match self.entry(key)?.get_password() {
            Ok(value) => Ok(Some(Secret::new(value)?)),
            Err(keyring_core::error::Error::NoEntry) => Ok(None),
            Err(_) => Err(KatiaError::Secret),
        }
    }

    fn delete(&self, key: &SecretKey) -> KatiaResult<()> {
        match self.entry(key)?.delete_credential() {
            Ok(()) | Err(keyring_core::error::Error::NoEntry) => Ok(()),
            Err(_) => Err(KatiaError::Secret),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let secret = Secret::new("sk-very-secret-value").expect("valid");
        let rendered = format!("{secret:?}");
        assert!(!rendered.contains("sk-very"));
    }

    #[test]
    fn secret_key_rules() {
        assert!(SecretKey::new("provider/openai").is_ok());
        assert!(SecretKey::new("../etc").is_err());
        assert!(SecretKey::new("").is_err());
    }

    /// Live round trip against the OS keyring. Requires a Secret Service provider on the session bus.
    /// Run with: cargo test -p katia-core -- --ignored os_keyring_round_trip
    #[test]
    #[ignore = "requires a running Secret Service on the session D-Bus"]
    fn os_keyring_round_trip() {
        install_default_store().expect("default store");
        let store = OsKeyringStore::new("dev.katia.desktop.test");
        let key = SecretKey::new("test/roundtrip").expect("valid key");
        store.delete(&key).expect("clean start");
        assert!(store.load(&key).expect("load missing").is_none());
        store
            .store(&key, &Secret::new("value-for-test").expect("valid"))
            .expect("store");
        let loaded = store.load(&key).expect("load").expect("present");
        assert_eq!(loaded.expose(), "value-for-test");
        store.delete(&key).expect("delete");
        assert!(store.load(&key).expect("load after delete").is_none());
    }
}
