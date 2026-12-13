//! Turns provider listings and DNS findings into `AnalysisResult` values.
//!
//! Verdict rules (deterministic):
//! - At least one VERIFIED listing from a provider: `MaliciousConfirmed` (confirmed for that
//!   provider only). The UI label is generic; the summary says what was confirmed.
//! - Only unverified listings: `SuspiciousHeuristic`.
//! - No listing: `NoKnownDetections` (the provider has no record of this target; NOT "safe").
//! - Provider unavailable or offline without cache: `NotAnalyzed` or `Unknown`, never clean.
//!
//! Risk rules: any listing = Medium; a listing with sensitive data classes = High; no listing = Low.

use katia_core::result::{Confidence, Evidence, Indicator, RiskLevel, SourceState, SourceStatus};
use katia_core::{AnalysisResult, Verdict};

use crate::provider::BreachRecord;

const SENSITIVE_MARKERS: [&str; 7] = [
    "password",
    "credit card",
    "bank",
    "social security",
    "government",
    "passport",
    "tax",
];

/// Whether a listing exposes data classes that make the exposure serious.
pub fn is_sensitive(record: &BreachRecord) -> bool {
    record.data_classes.iter().any(|class| {
        let lower = class.to_ascii_lowercase();
        SENSITIVE_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
    })
}

/// Indicators for breach listings. `subject` is the masked email or the domain, used in titles.
pub fn breach_indicators(
    provider_slug: &str,
    provider_label: &str,
    breaches: &[BreachRecord],
) -> Vec<Indicator> {
    breaches
        .iter()
        .map(|record| {
            let confidence = if record.is_verified {
                Confidence::Confirmed
            } else {
                Confidence::Heuristic
            };
            let severity = if is_sensitive(record) {
                RiskLevel::High
            } else {
                RiskLevel::Medium
            };
            let date = record
                .breach_date
                .as_deref()
                .map(|d| format!(" (fecha de la filtración: {d})"))
                .unwrap_or_default();
            let classes = if record.data_classes.is_empty() {
                "clases de datos no indicadas".to_string()
            } else {
                record.data_classes.join(", ")
            };
            let verification = if record.is_verified {
                "Listado verificado por el proveedor; esta confirmación solo vale para este proveedor."
            } else {
                "Listado no verificado por el proveedor: señal heurística."
            };
            Indicator {
                id: format!("breach:{}", record.name.to_ascii_lowercase()),
                kind: "breach_listing".into(),
                title: format!("Aparece en la filtración «{}»", record.name),
                detail: format!(
                    "{provider_label} lista el objetivo en esta filtración{date}. Datos expuestos: {classes}. {verification}"
                ),
                severity,
                confidence,
                evidence: vec![
                    Evidence {
                        label: "Filtración".into(),
                        value: record.name.clone(),
                        source: format!("source:{provider_slug}"),
                    },
                    Evidence {
                        label: "Clases de datos".into(),
                        value: classes,
                        source: format!("source:{provider_slug}"),
                    },
                ],
            }
        })
        .collect()
}

/// Verdict for breach-based checks, from the listings found.
pub fn breach_verdict(breaches: &[BreachRecord]) -> Verdict {
    if breaches.iter().any(|b| b.is_verified) {
        Verdict::MaliciousConfirmed
    } else if !breaches.is_empty() {
        Verdict::SuspiciousHeuristic
    } else {
        Verdict::NoKnownDetections
    }
}

/// Risk for breach-based checks.
pub fn breach_risk(breaches: &[BreachRecord]) -> RiskLevel {
    if breaches.is_empty() {
        RiskLevel::Low
    } else if breaches.iter().any(is_sensitive) {
        RiskLevel::High
    } else {
        RiskLevel::Medium
    }
}

/// Indicators present in `current` but absent from `previous_ids`.
pub fn new_items(previous_ids: &[String], current: &[Indicator]) -> Vec<Indicator> {
    current
        .iter()
        .filter(|indicator| !previous_ids.contains(&indicator.id))
        .cloned()
        .collect()
}

/// Deterministic privacy and security recommendations, derived only from the indicator kinds
/// present. No recommendation is added without a matching finding.
pub fn recommendations(indicators: &[Indicator]) -> Vec<String> {
    let mut out = Vec::new();
    let has = |kind: &str| indicators.iter().any(|i| i.kind == kind);
    if has("breach_listing") {
        out.push("Cambia la contraseña de las cuentas que usen la misma clave que en las filtraciones listadas, empezando por las más importantes.".into());
        out.push("Activa la verificación en dos pasos en las cuentas asociadas.".into());
        out.push(
            "Revisa si el correo aparece en filtraciones nuevas con esta comprobación periódica."
                .into(),
        );
    }
    if has("spf_missing") || has("spf_no_all") || has("spf_multiple") {
        out.push("Publica un único registro SPF que liste solo los servidores autorizados a enviar correo por el dominio, terminado en -all o ~all.".into());
    }
    if has("spf_permissive") || has("spf_neutral") {
        out.push("Sustituye +all o ?all en el registro SPF por -all o ~all.".into());
    }
    if has("dmarc_missing") {
        out.push("Publica un registro DMARC en _dmarc del dominio, empezando con p=none para revisar los informes antes de aplicar una política.".into());
    }
    if has("dmarc_none") {
        out.push("Cuando los informes DMARC confirmen que los envíos legítimos pasan SPF o DKIM, sube la política a p=quarantine o p=reject.".into());
    }
    if has("dmarc_policy_invalid") {
        out.push("Corrige el registro DMARC para que incluya una etiqueta p= válida.".into());
    }
    out
}

/// Builds a source status for a provider lookup.
pub fn provider_source(
    label: &str,
    state: SourceState,
    last_sync: Option<chrono::DateTime<chrono::Utc>>,
    terms: Option<String>,
    limits: Option<String>,
) -> SourceStatus {
    SourceStatus {
        source: label.to_string(),
        state,
        last_sync,
        limits,
        terms,
    }
}

/// Base limitations shared by every exposure check.
pub fn base_limitations() -> Vec<String> {
    vec![
        "Solo cubre las fuentes consultadas en esta comprobación. Otras filtraciones o exposiciones no listadas no se han comprobado.".into(),
        "Sin detecciones conocidas no equivale a que los datos estén seguros.".into(),
    ]
}

/// Assembles a result with the shared structure.
pub fn assemble(
    tool: &str,
    summary: String,
    verdict: Verdict,
    risk: RiskLevel,
    indicators: Vec<Indicator>,
    sources: Vec<SourceStatus>,
    limitations: Vec<String>,
) -> AnalysisResult {
    let mut result = AnalysisResult::new(tool, summary);
    result.verdict = verdict;
    result.risk = risk;
    result.recommendations = recommendations(&indicators);
    result.evidence = indicators
        .iter()
        .flat_map(|i| i.evidence.iter().cloned())
        .take(20)
        .collect();
    result.indicators = indicators;
    result.sources = sources;
    result.limitations = limitations;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &str, verified: bool, classes: &[&str]) -> BreachRecord {
        BreachRecord {
            name: name.into(),
            breach_date: Some("2020-01-01".into()),
            data_classes: classes.iter().map(|c| c.to_string()).collect(),
            is_verified: verified,
        }
    }

    #[test]
    fn verified_listing_is_confirmed_for_provider_only() {
        let breaches = vec![record("Alpha", true, &["Email addresses"])];
        assert_eq!(breach_verdict(&breaches), Verdict::MaliciousConfirmed);
        let indicators = breach_indicators("hibp", "HIBP", &breaches);
        assert_eq!(indicators[0].confidence, Confidence::Confirmed);
        assert!(
            indicators[0]
                .detail
                .contains("solo vale para este proveedor")
        );
    }

    #[test]
    fn unverified_listing_is_only_heuristic() {
        let breaches = vec![record("Beta", false, &["Email addresses"])];
        assert_eq!(breach_verdict(&breaches), Verdict::SuspiciousHeuristic);
        let indicators = breach_indicators("hibp", "HIBP", &breaches);
        assert_eq!(indicators[0].confidence, Confidence::Heuristic);
    }

    #[test]
    fn no_listing_is_no_known_detections_and_low_risk() {
        assert_eq!(breach_verdict(&[]), Verdict::NoKnownDetections);
        assert_eq!(breach_risk(&[]), RiskLevel::Low);
    }

    #[test]
    fn sensitive_classes_raise_risk() {
        let breaches = vec![record("Gamma", true, &["Passwords", "Usernames"])];
        assert_eq!(breach_risk(&breaches), RiskLevel::High);
        let plain = vec![record("Delta", true, &["Usernames"])];
        assert_eq!(breach_risk(&plain), RiskLevel::Medium);
    }

    #[test]
    fn diff_reports_only_new_items() {
        let before = vec![record("Alpha", true, &[])];
        let now = breach_indicators(
            "hibp",
            "HIBP",
            &[record("Alpha", true, &[]), record("Beta", true, &[])],
        );
        let previous_ids: Vec<String> = breach_indicators("hibp", "HIBP", &before)
            .into_iter()
            .map(|i| i.id)
            .collect();
        let added = new_items(&previous_ids, &now);
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].id, "breach:beta");
    }

    #[test]
    fn recommendations_follow_findings_only() {
        assert!(recommendations(&[]).is_empty());
        let spf = vec![Indicator {
            id: "dns:spf_missing".into(),
            kind: "spf_missing".into(),
            title: String::new(),
            detail: String::new(),
            severity: RiskLevel::Medium,
            confidence: Confidence::Heuristic,
            evidence: vec![],
        }];
        let texts = recommendations(&spf);
        assert_eq!(texts.len(), 1);
        assert!(texts[0].contains("SPF"));
    }
}
