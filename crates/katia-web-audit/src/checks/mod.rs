//! Check evaluators. Every function here is pure: it takes observations and returns results,
//! so each rule can be tested with fixtures. Network access happens only in `service`.

pub mod dns;
pub mod headers;
pub mod http;
pub mod security_txt;
pub mod tls;

use katia_core::result::{Confidence, Evidence, RiskLevel};

use crate::model::{CheckResult, CheckStatus};

impl CheckResult {
    pub(crate) fn new(
        id: &str,
        category: &str,
        title: &str,
        status: CheckStatus,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: id.to_string(),
            category: category.to_string(),
            title: title.to_string(),
            status,
            severity: None,
            confidence: Confidence::Heuristic,
            detail: detail.into(),
            evidence: Vec::new(),
            recommendation: None,
            references: Vec::new(),
        }
    }

    pub(crate) fn severity(mut self, level: RiskLevel) -> Self {
        self.severity = Some(level);
        self
    }

    /// Marks the result as a directly observed fact (handshake, redirect, DNS record).
    pub(crate) fn confirmed(mut self) -> Self {
        self.confidence = Confidence::Confirmed;
        self
    }

    pub(crate) fn evidence(mut self, items: Vec<Evidence>) -> Self {
        self.evidence = items;
        self
    }

    pub(crate) fn recommend(mut self, text: &str) -> Self {
        self.recommendation = Some(text.to_string());
        self
    }

    pub(crate) fn references(mut self, refs: &[&str]) -> Self {
        self.references = refs
            .iter()
            .map(|reference| (*reference).to_string())
            .collect();
        self
    }
}

pub(crate) fn ev(label: &str, value: impl Into<String>, source: &str) -> Evidence {
    Evidence {
        label: label.to_string(),
        value: value.into(),
        source: source.to_string(),
    }
}

/// A check whose input was not obtained. Reported as `Error`, never as a pass.
pub(crate) fn unavailable(id: &str, category: &str, title: &str, reason: &str) -> CheckResult {
    CheckResult::new(
        id,
        category,
        title,
        CheckStatus::Error,
        format!("No evaluable: {reason}."),
    )
}
