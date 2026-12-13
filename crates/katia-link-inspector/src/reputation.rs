//! Reputation source contract. Threat-intelligence sources implement this trait; this crate
//! ships none. Without a source, reputation is reported as `not_configured` and the verdict can
//! never be `no_known_detections` on reputation grounds.
//!
//! A source that sends the URL to a third party transmits data externally. The caller must obtain
//! explicit confirmation first; [`crate::analysis::AnalyzeOptions::external_confirmed`] enforces it.

use std::future::Future;
use std::pin::Pin;

use katia_core::KatiaResult;
use serde::{Deserialize, Serialize};

/// Boxed future, so that sources can be stored as trait objects.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Answer of a reputation source for one URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReputationHit {
    /// The source lists the URL as malicious. This is a confirmed detection by that source.
    Listed { category: String, detail: String },
    /// The source has no record. This is NOT evidence that the URL is safe.
    NotListed,
}

pub trait ReputationSource: Send + Sync {
    /// Stable name shown in the sources list (e.g. `urlhaus`).
    fn name(&self) -> &str;

    /// Looks up a normalized URL. Errors are provider failures, never "clean" answers.
    fn lookup<'a>(&'a self, url: &'a str) -> BoxFuture<'a, KatiaResult<ReputationHit>>;
}
