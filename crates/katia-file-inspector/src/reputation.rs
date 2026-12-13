//! Hash reputation contract. This module performs NO network requests.
//!
//! The threat-intelligence module implements [`HashReputation`] for real sources (with the SSRF rules
//! and offline mode). Until then, [`NoReputationSource`] reports `NotConfigured`, so the result says
//! that no reputation source was consulted, not that the file is clean.

use std::future::Future;

use katia_core::result::{
    Confidence, Evidence, Indicator, RiskLevel, SourceState, SourceStatus, Verdict,
};
use katia_core::{KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};

/// Answer from a reputation source for one SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReputationOutcome {
    /// The source knows the hash. `malicious` is the source's own classification.
    Known { malicious: bool, detail: String },
    /// The source does not know the hash. This is not evidence of safety.
    NotFound,
}

/// Source of hash reputation. Implementations own their network policy (timeouts, SSRF checks).
pub trait HashReputation: Send + Sync {
    /// Stable source name, e.g. `urlhaus`.
    fn source_name(&self) -> &str;

    /// Looks up a lowercase hexadecimal SHA-256.
    /// Errors: `Config` when the source is not configured, `Unavailable` when it cannot be reached,
    /// other variants for internal failures. Messages must not contain secrets.
    fn lookup(&self, sha256: &str) -> impl Future<Output = KatiaResult<ReputationOutcome>> + Send;
}

/// Placeholder source used until a real source is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoReputationSource;

impl HashReputation for NoReputationSource {
    fn source_name(&self) -> &str {
        "hash_reputation"
    }

    async fn lookup(&self, _sha256: &str) -> KatiaResult<ReputationOutcome> {
        Err(KatiaError::Config(
            "no hay fuente de reputación de hashes configurada".to_string(),
        ))
    }
}

/// Outcome of a reputation check, ready to be shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationCheck {
    pub source: String,
    pub state: SourceState,
    pub verdict: Verdict,
    pub detail: String,
    pub outcome: Option<ReputationOutcome>,
}

/// Runs a reputation lookup. With `offline` set, no lookup is attempted.
pub async fn check_reputation<R: HashReputation>(
    source: &R,
    sha256: &str,
    offline: bool,
) -> ReputationCheck {
    let name = source.source_name().to_string();
    if offline {
        return ReputationCheck {
            source: name,
            state: SourceState::Offline,
            verdict: Verdict::NotAnalyzed,
            detail: "Modo sin conexión activo: no se ha consultado la reputación del hash.".into(),
            outcome: None,
        };
    }
    match source.lookup(sha256).await {
        Ok(ReputationOutcome::Known { malicious, detail }) => ReputationCheck {
            source: name,
            state: SourceState::Connected,
            verdict: if malicious {
                Verdict::MaliciousConfirmed
            } else {
                Verdict::NoKnownDetections
            },
            detail: detail.clone(),
            outcome: Some(ReputationOutcome::Known { malicious, detail }),
        },
        Ok(ReputationOutcome::NotFound) => ReputationCheck {
            source: name,
            state: SourceState::Connected,
            verdict: Verdict::NoKnownDetections,
            detail: "La fuente no conoce este hash. No implica que el archivo sea seguro.".into(),
            outcome: Some(ReputationOutcome::NotFound),
        },
        Err(KatiaError::Config(_)) => ReputationCheck {
            source: name,
            state: SourceState::NotConfigured,
            verdict: Verdict::NotAnalyzed,
            detail: "No hay fuente de reputación configurada: el hash no se ha consultado.".into(),
            outcome: None,
        },
        Err(KatiaError::Unavailable(_)) => ReputationCheck {
            source: name,
            state: SourceState::Disconnected,
            verdict: Verdict::Unknown,
            detail: "La fuente de reputación no está disponible. Resultado desconocido.".into(),
            outcome: None,
        },
        Err(_) => ReputationCheck {
            source: name,
            state: SourceState::Error,
            verdict: Verdict::Unknown,
            detail: "La fuente de reputación ha fallado. Resultado desconocido.".into(),
            outcome: None,
        },
    }
}

impl ReputationCheck {
    /// Source status line for the result.
    pub fn source_status(&self) -> SourceStatus {
        SourceStatus {
            source: self.source.clone(),
            state: self.state,
            last_sync: None,
            limits: None,
            terms: None,
        }
    }

    /// Confirmed indicator when the source classified the hash as malicious.
    pub fn indicator(&self, sha256: &str) -> Option<Indicator> {
        if self.verdict != Verdict::MaliciousConfirmed {
            return None;
        }
        Some(Indicator {
            id: "reputation_malicious".into(),
            kind: "hash_reputation".into(),
            title: "Hash clasificado como malicioso por una fuente".into(),
            detail: format!(
                "La fuente {} lo clasifica como malicioso. {}",
                self.source, self.detail
            ),
            severity: RiskLevel::Critical,
            confidence: Confidence::Confirmed,
            evidence: vec![Evidence {
                label: "SHA-256".into(),
                value: sha256.to_string(),
                source: format!("source:{}", self.source),
            }],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(KatiaResult<ReputationOutcome>);

    impl HashReputation for Fixed {
        fn source_name(&self) -> &str {
            "fixed"
        }

        async fn lookup(&self, _sha256: &str) -> KatiaResult<ReputationOutcome> {
            match &self.0 {
                Ok(outcome) => Ok(outcome.clone()),
                Err(_) => Err(KatiaError::Unavailable("test".into())),
            }
        }
    }

    #[tokio::test]
    async fn not_configured_source_is_not_analyzed() {
        let check = check_reputation(&NoReputationSource, "00", false).await;
        assert_eq!(check.state, SourceState::NotConfigured);
        assert_eq!(check.verdict, Verdict::NotAnalyzed);
        assert!(check.indicator("00").is_none());
    }

    #[tokio::test]
    async fn offline_mode_skips_lookup() {
        let source = Fixed(Ok(ReputationOutcome::NotFound));
        let check = check_reputation(&source, "00", true).await;
        assert_eq!(check.state, SourceState::Offline);
        assert_eq!(check.verdict, Verdict::NotAnalyzed);
    }

    #[tokio::test]
    async fn malicious_hit_is_confirmed_and_not_found_is_not_safe() {
        let hit = Fixed(Ok(ReputationOutcome::Known {
            malicious: true,
            detail: "firma conocida".into(),
        }));
        let check = check_reputation(&hit, "ab", false).await;
        assert_eq!(check.verdict, Verdict::MaliciousConfirmed);
        assert!(check.indicator("ab").is_some());

        let miss = Fixed(Ok(ReputationOutcome::NotFound));
        let check = check_reputation(&miss, "ab", false).await;
        assert_eq!(check.verdict, Verdict::NoKnownDetections);
        assert!(check.detail.contains("No implica"));

        let down = Fixed(Err(KatiaError::Unavailable("x".into())));
        let check = check_reputation(&down, "ab", false).await;
        assert_eq!(check.verdict, Verdict::Unknown);
    }
}
