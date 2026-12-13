//! Execution limits for AI calls. The agents module (katia-agents) reuses these types:
//! timeouts, iteration limits, per-session token budget and output caps.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::AiError;
use crate::redaction::RedactionOptions;

pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
pub const MIN_TIMEOUT_SECS: u64 = 5;
pub const MAX_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_SESSION_TOKEN_BUDGET: u64 = 200_000;
pub const MAX_SESSION_TOKEN_BUDGET: u64 = 5_000_000;
pub const DEFAULT_MAX_ITERATIONS: u32 = 8;
pub const MAX_ITERATIONS_LIMIT: u32 = 32;

/// Limits applied to one provider call (or one agent run, when used by katia-agents).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunLimits {
    pub timeout_secs: u64,
    pub max_iterations: u32,
    pub max_output_tokens: Option<u32>,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            max_output_tokens: None,
        }
    }
}

impl RunLimits {
    pub fn validated(self) -> Result<Self, AiError> {
        if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&self.timeout_secs) {
            return Err(AiError::Config(format!(
                "el tiempo de espera debe estar entre {MIN_TIMEOUT_SECS} y {MAX_TIMEOUT_SECS} s"
            )));
        }
        if self.max_iterations == 0 || self.max_iterations > MAX_ITERATIONS_LIMIT {
            return Err(AiError::Config(format!(
                "el límite de iteraciones debe estar entre 1 y {MAX_ITERATIONS_LIMIT}"
            )));
        }
        Ok(self)
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs)
    }
}

/// Token budget for one session (conversation). Usage is read from `ai_usage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenBudget {
    limit: u64,
}

impl TokenBudget {
    pub fn new(limit: u64) -> Self {
        Self { limit }
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn remaining(&self, used: u64) -> u64 {
        self.limit.saturating_sub(used)
    }

    /// Fails with `BudgetExceeded` when `used + planned` would pass the limit.
    pub fn check(&self, used: u64, planned: u64) -> Result<(), AiError> {
        if used.saturating_add(planned) > self.limit {
            Err(AiError::BudgetExceeded)
        } else {
            Ok(())
        }
    }
}

/// Counts iterations of an agent loop and stops it at the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IterationBudget {
    limit: u32,
    used: u32,
}

impl IterationBudget {
    pub fn new(limit: u32) -> Self {
        Self { limit, used: 0 }
    }

    /// Starts an iteration and returns its 1-based number, or `IterationLimit` when exhausted.
    pub fn start_iteration(&mut self) -> Result<u32, AiError> {
        if self.used >= self.limit {
            return Err(AiError::IterationLimit);
        }
        self.used += 1;
        Ok(self.used)
    }
}

/// Rough token estimate (about 4 characters per token). Used only for budget previews.
pub fn estimate_tokens(text: &str) -> u64 {
    let chars = text.chars().count() as u64;
    chars.div_ceil(4).max(1)
}

/// User-configurable AI policy, stored in `settings` under key `ai_policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AiPolicy {
    pub redaction: RedactionOptions,
    pub session_token_budget: u64,
    pub timeout_secs: u64,
}

impl Default for AiPolicy {
    fn default() -> Self {
        Self {
            redaction: RedactionOptions::default(),
            session_token_budget: DEFAULT_SESSION_TOKEN_BUDGET,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }
}

impl AiPolicy {
    pub fn validated(self) -> Result<Self, AiError> {
        if self.session_token_budget == 0 || self.session_token_budget > MAX_SESSION_TOKEN_BUDGET {
            return Err(AiError::Config(format!(
                "el presupuesto de tokens debe estar entre 1 y {MAX_SESSION_TOKEN_BUDGET}"
            )));
        }
        RunLimits {
            timeout_secs: self.timeout_secs,
            ..RunLimits::default()
        }
        .validated()?;
        Ok(self)
    }

    pub fn run_limits(&self) -> RunLimits {
        RunLimits {
            timeout_secs: self.timeout_secs,
            ..RunLimits::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_budget_blocks_overrun() {
        let budget = TokenBudget::new(100);
        assert!(budget.check(60, 40).is_ok());
        assert!(matches!(budget.check(60, 41), Err(AiError::BudgetExceeded)));
        assert_eq!(budget.remaining(70), 30);
    }

    #[test]
    fn iteration_budget_stops_at_limit() {
        let mut budget = IterationBudget::new(2);
        assert_eq!(budget.start_iteration().expect("first"), 1);
        assert_eq!(budget.start_iteration().expect("second"), 2);
        assert!(matches!(
            budget.start_iteration(),
            Err(AiError::IterationLimit)
        ));
    }

    #[test]
    fn run_limits_reject_out_of_range() {
        assert!(
            RunLimits {
                timeout_secs: 1,
                ..RunLimits::default()
            }
            .validated()
            .is_err()
        );
        assert!(
            RunLimits {
                max_iterations: 0,
                ..RunLimits::default()
            }
            .validated()
            .is_err()
        );
        assert!(RunLimits::default().validated().is_ok());
    }

    #[test]
    fn policy_validation() {
        assert!(
            AiPolicy {
                session_token_budget: 0,
                ..AiPolicy::default()
            }
            .validated()
            .is_err()
        );
        assert!(AiPolicy::default().validated().is_ok());
    }

    #[test]
    fn token_estimate_is_positive() {
        assert_eq!(estimate_tokens(""), 1);
        assert_eq!(estimate_tokens("abcdefgh"), 2);
    }
}
