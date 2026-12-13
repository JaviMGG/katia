//! KATIA optional intelligence sources.
//!
//! - [`ioc`]: strict classification and validation of indicators (IP, domain, URL, MD5, SHA-1, SHA-256).
//! - [`adapter`]: the [`adapter::SourceAdapter`] contract. Negative results, missing coverage and
//!   provider failures are distinct values.
//! - [`urlhaus`], [`local_feed`], [`generic_http`]: the built-in adapters.
//! - [`manager::SourceManager`]: configuration (`intelligence_sources`), keys (keyring), local feed import.
//! - [`net`]: SSRF-safe HTTPS client used by every remote adapter.
//!
//! No source is mandatory. VirusTotal is intentionally not implemented, and no file is ever uploaded.

pub mod adapter;
pub mod config;
pub mod generic_http;
pub mod ioc;
pub mod local_feed;
pub mod manager;
pub mod net;
pub mod store;
pub mod urlhaus;

pub use adapter::{Lookup, SourceAdapter, SourceKind, SourceMeta};
pub use ioc::{Indicator, IndicatorKind};
pub use manager::{KEYRING_SERVICE, SourceConfigInput, SourceInfo, SourceManager};
