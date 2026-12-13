//! Merges the outputs of a run into one `AnalysisResult`.
//!
//! Rules:
//! - Verdict and risk come ONLY from tool results (`AnalysisResult`s returned by tools).
//! - Agent findings are added as indicators with `Confidence::AiInterpretation`. They never
//!   change the verdict or the risk.
//! - Verdicts are combined without collapsing: any `malicious_confirmed` wins, then
//!   `suspicious_heuristic`; all `no_known_detections` stay so; any mix with unknown or
//!   not-analyzed parts is `unknown`. An incomplete run never reports `no_known_detections`.
//! - Outputs that do not parse as `AnalysisResult` are listed as limitations, not ignored silently.

use katia_core::result::{AnalysisResult, Confidence, Indicator, RiskLevel, Verdict};
use serde_json::Value;

use crate::model::{RunStatus, risk_rank};
use crate::protocol::Finish;
use crate::roles::AgentRole;

/// Output of one successful tool call.
#[derive(Debug, Clone)]
pub struct ToolOutcome {
    pub tool: String,
    pub role: AgentRole,
    pub value: Value,
}

/// Everything needed to build the final result.
pub struct MergeInput<'a> {
    pub status: RunStatus,
    pub requested_roles: &'a [AgentRole],
    pub finishes: &'a [(AgentRole, Finish)],
    pub tools: &'a [ToolOutcome],
    pub extra_limitations: &'a [String],
}

/// Combines verdicts without collapsing them. Empty input is `not_analyzed`.
pub fn combine_verdicts(verdicts: &[Verdict]) -> Verdict {
    if verdicts.is_empty() {
        return Verdict::NotAnalyzed;
    }
    if verdicts.contains(&Verdict::MaliciousConfirmed) {
        return Verdict::MaliciousConfirmed;
    }
    if verdicts.contains(&Verdict::SuspiciousHeuristic) {
        return Verdict::SuspiciousHeuristic;
    }
    if verdicts.iter().all(|v| *v == Verdict::NoKnownDetections) {
        return Verdict::NoKnownDetections;
    }
    Verdict::Unknown
}

fn status_label(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Running => "en curso",
        RunStatus::Completed => "completada",
        RunStatus::Cancelled => "cancelada",
        RunStatus::Failed => "fallida",
        RunStatus::IterationLimit => "detenida por el límite de iteraciones",
        RunStatus::Timeout => "detenida por el tiempo de espera",
        RunStatus::BudgetExceeded => "detenida por el presupuesto de tokens",
    }
}

/// Builds the final result of a run.
pub fn build_result(input: &MergeInput<'_>) -> AnalysisResult {
    let mut parsed: Vec<AnalysisResult> = Vec::new();
    let mut result = AnalysisResult::new("agents_run", String::new());
    for outcome in input.tools {
        match serde_json::from_value::<AnalysisResult>(outcome.value.clone()) {
            Ok(tool_result) => parsed.push(tool_result),
            Err(_) => result.limitations.push(format!(
                "La salida de `{}` no tiene el formato de resultado de KATIA y no entra en el veredicto.",
                outcome.tool
            )),
        }
    }

    let verdicts: Vec<Verdict> = parsed.iter().map(|r| r.verdict).collect();
    let mut verdict = combine_verdicts(&verdicts);
    if input.status != RunStatus::Completed && verdict == Verdict::NoKnownDetections {
        verdict = Verdict::Unknown;
    }
    result.verdict = verdict;
    result.risk = parsed
        .iter()
        .map(|r| r.risk)
        .max_by_key(|risk| risk_rank(*risk))
        .unwrap_or(RiskLevel::Unknown);

    for tool_result in parsed {
        result.indicators.extend(tool_result.indicators);
        result.evidence.extend(tool_result.evidence);
        result.sources.extend(tool_result.sources);
        result.limitations.extend(tool_result.limitations);
        result.recommendations.extend(tool_result.recommendations);
    }

    let mut summary_parts = Vec::new();
    for (role, finish) in input.finishes {
        summary_parts.push(format!("[{}] {}", role_label(*role), finish.summary));
        for (index, finding) in finish.findings.iter().enumerate() {
            result.indicators.push(Indicator {
                id: format!("ai-{}-{}", role.id(), index + 1),
                kind: "agent_interpretation".to_string(),
                title: finding.title.clone(),
                detail: finding.detail.clone(),
                severity: finding.severity,
                confidence: Confidence::AiInterpretation,
                evidence: Vec::new(),
            });
        }
        result.limitations.extend(
            finish
                .limitations
                .iter()
                .map(|l| format!("{}: {l}", role_label(*role))),
        );
    }
    result.summary = if summary_parts.is_empty() {
        format!(
            "Ejecución {}. Ningún agente completó su análisis.",
            status_label(input.status)
        )
    } else {
        format!(
            "Ejecución {}.\n{}",
            status_label(input.status),
            summary_parts.join("\n")
        )
    };

    for role in input.requested_roles {
        if !input.finishes.iter().any(|(finished, _)| finished == role) {
            result.limitations.push(format!(
                "El agente {} no completó su análisis.",
                role_label(*role)
            ));
        }
    }
    if input.status != RunStatus::Completed {
        result.limitations.push(format!(
            "La ejecución terminó como {}: los resultados son parciales.",
            status_label(input.status)
        ));
    }
    result
        .limitations
        .extend(input.extra_limitations.iter().cloned());
    result.limitations.push(
        "Las interpretaciones de los agentes son hipótesis (confianza: interpretación de IA) y no sustituyen los resultados de las herramientas.".to_string(),
    );
    result
        .limitations
        .push("Ausencia de detecciones no equivale a que el elemento sea seguro.".to_string());
    result
}

/// Spanish display name of a role.
pub fn role_label(role: AgentRole) -> &'static str {
    crate::roles::role_config(role).label
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Finding;

    #[test]
    fn verdicts_are_never_collapsed_into_safe() {
        assert_eq!(combine_verdicts(&[]), Verdict::NotAnalyzed);
        assert_eq!(
            combine_verdicts(&[Verdict::NoKnownDetections, Verdict::NoKnownDetections]),
            Verdict::NoKnownDetections
        );
        assert_eq!(
            combine_verdicts(&[Verdict::NoKnownDetections, Verdict::NotAnalyzed]),
            Verdict::Unknown
        );
        assert_eq!(
            combine_verdicts(&[Verdict::NoKnownDetections, Verdict::SuspiciousHeuristic]),
            Verdict::SuspiciousHeuristic
        );
        assert_eq!(
            combine_verdicts(&[Verdict::MaliciousConfirmed, Verdict::SuspiciousHeuristic]),
            Verdict::MaliciousConfirmed
        );
    }

    #[test]
    fn agent_findings_are_interpretations_and_do_not_change_verdict() {
        let finish = Finish {
            summary: "Parece sospechoso".into(),
            findings: vec![Finding {
                title: "Urgencia".into(),
                detail: "Lenguaje de urgencia".into(),
                severity: RiskLevel::Critical,
            }],
            limitations: vec![],
        };
        let finishes = vec![(AgentRole::PhishingAnalyst, finish)];
        let result = build_result(&MergeInput {
            status: RunStatus::Completed,
            requested_roles: &[AgentRole::PhishingAnalyst],
            finishes: &finishes,
            tools: &[],
            extra_limitations: &[],
        });
        assert_eq!(result.verdict, Verdict::NotAnalyzed);
        assert_eq!(result.risk, RiskLevel::Unknown);
        assert_eq!(result.indicators.len(), 1);
        assert_eq!(
            result.indicators[0].confidence,
            Confidence::AiInterpretation
        );
    }

    #[test]
    fn incomplete_run_downgrades_no_detections_to_unknown() {
        let tool = AnalysisResult::new("file_inspect", "ok");
        let mut tool = tool;
        tool.verdict = Verdict::NoKnownDetections;
        let value = serde_json::to_value(&tool).expect("serializes");
        let outcomes = vec![ToolOutcome {
            tool: "file_inspect".into(),
            role: AgentRole::FileSecurityAnalyst,
            value,
        }];
        let result = build_result(&MergeInput {
            status: RunStatus::IterationLimit,
            requested_roles: &[AgentRole::FileSecurityAnalyst],
            finishes: &[],
            tools: &outcomes,
            extra_limitations: &[],
        });
        assert_eq!(result.verdict, Verdict::Unknown);
        assert!(result.limitations.iter().any(|l| l.contains("parciales")));
    }

    #[test]
    fn unparseable_tool_output_is_reported_as_limitation() {
        let outcomes = vec![ToolOutcome {
            tool: "raro".into(),
            role: AgentRole::PrivacyAnalyst,
            value: serde_json::json!({"x": 1}),
        }];
        let result = build_result(&MergeInput {
            status: RunStatus::Completed,
            requested_roles: &[],
            finishes: &[],
            tools: &outcomes,
            extra_limitations: &[],
        });
        assert_eq!(result.verdict, Verdict::NotAnalyzed);
        assert!(result.limitations.iter().any(|l| l.contains("`raro`")));
    }
}
