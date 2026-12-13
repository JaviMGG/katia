//! KATIA digital exposure check (spec 5.5).
//!
//! - [`provider`]: adapter contract for authorized breach-check providers.
//! - [`hibp`]: Have I Been Pwned API v3 adapter (API key from the OS keyring).
//! - [`generic`]: user-configured HTTPS JSON adapter (the user asserts authorization).
//! - [`dns`]: SPF / DMARC / MX checks through the system resolvers.
//! - [`ownership`]: DNS TXT ownership procedure required for ownership-restricted checks.
//! - [`service`]: preview -> consent -> run flow, history, alerts. Tauri-free.
//! - [`http`]: SSRF-guarded HTTPS client (pinned addresses, no redirects).
//!
//! Hard limits: no passwords are requested or stored; no stolen-credential dumps or illicit
//! sources are queried; no scraping; no URL is opened automatically.

pub mod analysis;
pub mod dns;
pub mod generic;
pub mod hibp;
pub mod http;
pub mod model;
pub mod normalize;
pub mod ownership;
pub mod pending;
pub mod provider;
pub mod repo;
pub mod service;

pub use model::{
    CheckInput, CheckKind, CheckPreview, CheckSummary, ExposureAlert, ExposureReport,
    OwnershipChallenge, ProviderInput, ProviderKind, ProviderView,
};
pub use service::tool_descriptors;
