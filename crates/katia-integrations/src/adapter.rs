//! Source adapter contract. Every source is optional and independent: a failing adapter
//! reports its own error and never blocks the others.

use std::future::Future;
use std::pin::Pin;

use katia_core::KatiaResult;
use katia_core::result::Evidence;
use katia_core::secrets::Secret;
use serde::{Deserialize, Serialize};

use crate::config::SourceRow;
use crate::ioc::{Indicator, IndicatorKind};

/// Boxed future returned by adapter methods (keeps the trait object-safe).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where the data comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Queries an external service over HTTPS.
    Remote,
    /// Reads data already stored locally (imported feeds). Works offline.
    Local,
}

/// Static description of a source: what the UI shows about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceMeta {
    pub id: &'static str,
    pub label: &'static str,
    pub kind: SourceKind,
    /// Authentication procedure, in plain Spanish.
    pub auth: &'static str,
    /// Whether the source refuses to run without an API key.
    pub requires_key: bool,
    /// Known limits, or an explicit statement that they are not published.
    pub limits: &'static str,
    /// Usage terms that apply, or where they are published.
    pub terms: &'static str,
    /// Availability notes.
    pub availability: &'static str,
}

/// Result of a successful query. A provider failure is an `Err`, never `NotListed`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Lookup {
    /// The source has a record marking the indicator. `confirmed` is true only when the
    /// source itself states that the record is malicious (not just associated).
    Listed {
        confirmed: bool,
        summary: String,
        evidence: Vec<Evidence>,
    },
    /// The source answered and has no record for the indicator (negative result).
    NotListed,
}

/// Per-call context. The key is passed in memory only and is never stored by adapters.
pub struct LookupCtx<'a> {
    pub api_key: Option<&'a Secret>,
    pub row: &'a SourceRow,
}

/// Contract implemented by every source.
pub trait SourceAdapter: Send + Sync {
    /// Static metadata.
    fn meta(&self) -> SourceMeta;

    /// Whether this source can answer for the indicator kind. Unsupported kinds are
    /// "no information", not a negative result.
    fn supports(&self, kind: IndicatorKind) -> bool;

    /// Queries the source for one indicator.
    fn lookup<'a>(
        &'a self,
        indicator: &'a Indicator,
        ctx: LookupCtx<'a>,
    ) -> BoxFuture<'a, KatiaResult<Lookup>>;

    /// Checks the connection. Must not send user data.
    fn test<'a>(&'a self, ctx: LookupCtx<'a>) -> BoxFuture<'a, KatiaResult<()>>;
}
