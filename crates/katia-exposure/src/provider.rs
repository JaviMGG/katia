//! Adapter contract for authorized breach-check providers.
//!
//! Adapters receive the target and an optional API key from the OS keyring. They never receive
//! passwords, never store anything, and never query stolen-credential dumps or illicit sources:
//! only the configured, authorized endpoints listed in `hibp.rs` and `generic.rs`.

use std::future::Future;

use katia_core::KatiaResult;
use katia_core::secrets::Secret;
use serde::{Deserialize, Serialize};

/// One breach listing returned by a provider for the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreachRecord {
    pub name: String,
    pub breach_date: Option<String>,
    pub data_classes: Vec<String>,
    /// Provider-reported verification of the listing. Unverified listings are heuristic.
    pub is_verified: bool,
}

/// Static description of a provider, shown in previews and results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderDescriptor {
    pub label: String,
    /// Host that receives the data (shown before transmission).
    pub host: String,
    /// Usage terms, human readable.
    pub terms: String,
    /// Known limits, human readable.
    pub limits: String,
    /// Short slug used as evidence source (`source:<slug>`).
    pub slug: &'static str,
}

/// Breach-check provider. Lookups return `Ok(vec![])` when the provider reports no listing.
pub trait ExposureProvider: Send + Sync {
    fn descriptor(&self) -> ProviderDescriptor;

    /// Breach listings for an email address.
    fn lookup_email(
        &self,
        email: &str,
        api_key: Option<&Secret>,
    ) -> impl Future<Output = KatiaResult<Vec<BreachRecord>>> + Send;

    /// Breach listings for a domain (only with verified ownership). Providers without domain
    /// support keep the default, which returns `Unavailable`.
    fn lookup_domain(
        &self,
        _domain: &str,
        _api_key: Option<&Secret>,
    ) -> impl Future<Output = KatiaResult<Vec<BreachRecord>>> + Send {
        async {
            Err(katia_core::KatiaError::Unavailable(
                "el proveedor no admite comprobaciones de dominio".into(),
            ))
        }
    }

    /// Whether the provider needs an API key to run.
    fn requires_api_key(&self) -> bool;
}
