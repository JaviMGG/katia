//! KATIA shared kernel.
//!
//! Modules:
//! - [`error`]: `KatiaError` and `KatiaResult`.
//! - [`result`]: the result model every tool returns.
//! - [`config`]: `AppSettings` with defaults and validation.
//! - [`permissions`]: `Permission` and `PermissionSet`.
//! - [`tools`]: `ToolDescriptor`, `ToolRegistry`, and `authorize`.
//! - [`jobs`]: bounded, cancellable `JobManager` and `with_timeout`.
//! - [`cache`]: `TtlCache` contract (SQLite impl in `katia-database`).
//! - [`secrets`]: `SecretStore` contract and OS keyring implementation.
//! - [`safe_fs`]: validation helpers for user-granted files.
//! - [`events`]: frontend event payloads.
//! - [`logging`]: `tracing` initialization and logging rules.

pub mod cache;
pub mod config;
pub mod error;
pub mod events;
pub mod jobs;
pub mod logging;
pub mod permissions;
pub mod result;
pub mod safe_fs;
pub mod secrets;
pub mod tools;

pub use error::{KatiaError, KatiaResult};
pub use result::{
    AnalysisResult, Confidence, Evidence, Indicator, RiskLevel, SourceState, SourceStatus, Verdict,
};
