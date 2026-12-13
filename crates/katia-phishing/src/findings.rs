//! Indicator accumulator. Indicators are merged by kind: one indicator per kind, with the highest
//! severity and the evidence of every occurrence (up to a cap).

use katia_core::{Confidence, Evidence, Indicator, RiskLevel};

use crate::text::{MAX_EVIDENCE_CHARS, clip};

/// Maximum evidence items kept in one indicator.
pub const MAX_EVIDENCE_PER_INDICATOR: usize = 6;

/// Points contributed by one indicator severity. Used by the orientative risk scale.
pub fn points(severity: RiskLevel) -> u32 {
    match severity {
        RiskLevel::Unknown => 0,
        RiskLevel::Low => 1,
        RiskLevel::Medium => 3,
        RiskLevel::High => 6,
        RiskLevel::Critical => 10,
    }
}

fn rank(severity: RiskLevel) -> u8 {
    match severity {
        RiskLevel::Unknown => 0,
        RiskLevel::Low => 1,
        RiskLevel::Medium => 2,
        RiskLevel::High => 3,
        RiskLevel::Critical => 4,
    }
}

/// Builds one evidence item. The value is clipped to a safe length.
pub fn evidence(label: &str, value: &str, source: &str) -> Evidence {
    Evidence {
        label: label.to_string(),
        value: clip(value, MAX_EVIDENCE_CHARS),
        source: source.to_string(),
    }
}

/// Collects heuristic indicators. Every indicator produced here has `Confidence::Heuristic`.
#[derive(Debug, Default)]
pub struct Findings {
    items: Vec<Indicator>,
}

impl Findings {
    /// Adds an occurrence of `kind`. Repeated kinds merge into the first indicator.
    pub fn add(
        &mut self,
        kind: &str,
        title: &str,
        detail: &str,
        severity: RiskLevel,
        evidence: Vec<Evidence>,
    ) {
        if let Some(existing) = self.items.iter_mut().find(|item| item.kind == kind) {
            if rank(severity) > rank(existing.severity) {
                existing.severity = severity;
            }
            for item in evidence {
                if existing.evidence.len() < MAX_EVIDENCE_PER_INDICATOR {
                    existing.evidence.push(item);
                }
            }
            return;
        }
        let mut kept = evidence;
        kept.truncate(MAX_EVIDENCE_PER_INDICATOR);
        self.items.push(Indicator {
            id: kind.to_string(),
            kind: kind.to_string(),
            title: title.to_string(),
            detail: detail.to_string(),
            severity,
            confidence: Confidence::Heuristic,
            evidence: kept,
        });
    }

    /// Whether an indicator of this kind exists.
    #[cfg(test)]
    pub fn has(&self, kind: &str) -> bool {
        self.items.iter().any(|item| item.kind == kind)
    }

    /// Total points of all indicators.
    pub fn total_points(&self) -> u32 {
        self.items.iter().map(|item| points(item.severity)).sum()
    }

    /// Whether any indicator has high severity or above.
    pub fn has_high(&self) -> bool {
        self.items.iter().any(|item| rank(item.severity) >= 3)
    }

    /// Consumes the accumulator.
    pub fn into_indicators(self) -> Vec<Indicator> {
        self.items
    }
}
