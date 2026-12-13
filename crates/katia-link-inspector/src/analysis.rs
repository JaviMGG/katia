//! Orchestration: normalization, local rules, optional redirect probe, optional reputation
//! sources, and the verdict. The verdict rules are deliberately conservative: an absence of
//! indicators is never reported as "safe".

use chrono::Utc;
use katia_core::config::AppSettings;
use katia_core::result::{
    Confidence, Evidence, Indicator, RiskLevel, SourceState, SourceStatus, Verdict,
};
use katia_core::{AnalysisResult, KatiaError, KatiaResult};
use serde::{Deserialize, Serialize};

use crate::checks::{risk_rank, run_local_rules};
use crate::normalize::{NormalizedUrl, UrlView, normalize};
use crate::remote::{ProbeOutcome, RedirectChain, probe_redirects};
use crate::reputation::{ReputationHit, ReputationSource};

pub const TOOL_NAME: &str = "link_inspect";

/// Options for one analysis.
#[derive(Clone, Copy)]
pub struct AnalyzeOptions<'a> {
    /// Follow the redirect chain with the controlled probe (headers only). Requires the user's explicit choice.
    pub probe_redirects: bool,
    /// Offline mode from settings: no network request at all.
    pub offline: bool,
    /// Reputation sources. Empty means none is configured.
    pub sources: &'a [Box<dyn ReputationSource>],
    /// Set by the caller only after the user confirmed sending data to external sources.
    pub external_confirmed: bool,
}

impl AnalyzeOptions<'_> {
    /// Local-only analysis with no sources.
    pub fn local(offline: bool) -> AnalyzeOptions<'static> {
        AnalyzeOptions {
            probe_redirects: false,
            offline,
            sources: &[],
            external_confirmed: false,
        }
    }

    /// Builds options from application settings.
    pub fn from_settings(settings: &AppSettings, probe_redirects: bool) -> AnalyzeOptions<'static> {
        AnalyzeOptions {
            probe_redirects,
            offline: settings.offline_mode,
            sources: &[],
            external_confirmed: false,
        }
    }
}

/// Result of analyzing one URL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkAnalysis {
    pub result: AnalysisResult,
    pub view: UrlView,
    pub redirect: Option<RedirectChain>,
}

fn evidence(label: &str, value: impl Into<String>, source: &str) -> Evidence {
    Evidence {
        label: label.to_string(),
        value: value.into(),
        source: source.to_string(),
    }
}

fn status(source: &str, state: SourceState) -> SourceStatus {
    SourceStatus {
        source: source.to_string(),
        state,
        last_sync: Some(Utc::now()),
        limits: None,
        terms: None,
    }
}

/// Analyzes a URL typed or pasted by the user. Never opens it.
pub async fn analyze_url(input: &str, options: &AnalyzeOptions<'_>) -> KatiaResult<LinkAnalysis> {
    let normalized = normalize(input)?;
    let view = UrlView::from_normalized(&normalized);
    let mut indicators = run_local_rules(&normalized);
    let mut evidence_list = vec![evidence(
        "URL normalizada",
        normalized.url.clone(),
        "local:normalizer",
    )];
    if normalized.scheme_assumed {
        evidence_list.push(evidence(
            "Esquema",
            "no escrito; se asume http:// solo para el análisis",
            "local:normalizer",
        ));
    }
    let mut sources: Vec<SourceStatus> = Vec::new();
    let mut limitations: Vec<String> = vec![
        "Las comprobaciones locales son heurísticas: no analizan el contenido de la página.".into(),
        "Ninguna comprobación local demuestra que un enlace sea seguro.".into(),
    ];
    let mut recommendations: Vec<String> = Vec::new();

    // Redirect probe (optional, headers only).
    let mut redirect = None;
    let mut final_normalized: Option<NormalizedUrl> = None;
    if options.probe_redirects {
        if options.offline {
            sources.push(status("redirect_probe", SourceState::Offline));
            limitations.push("Modo sin conexión: no se han seguido redirecciones.".into());
        } else {
            let chain = probe_redirects(&normalized.parsed).await;
            let reached = matches!(chain.outcome, ProbeOutcome::Completed);
            sources.push(status(
                "redirect_probe",
                if reached {
                    SourceState::Connected
                } else {
                    SourceState::Error
                },
            ));
            for (index, hop) in chain.hops.iter().enumerate() {
                let target = hop
                    .location
                    .clone()
                    .unwrap_or_else(|| "sin Location".into());
                evidence_list.push(evidence(
                    &format!("Salto {}", index + 1),
                    format!("{} -> {} ({})", hop.url, hop.status, target),
                    "remote:redirect_probe",
                ));
            }
            if chain.hops.len() >= 3 {
                indicators.push(heuristic(
                    "redirect_chain_long",
                    RiskLevel::Medium,
                    "Cadena de redirecciones larga",
                    format!(
                        "El enlace pasa por {} redirecciones antes de llegar a su destino.",
                        chain.hops.len()
                    ),
                    vec![evidence(
                        "Saltos",
                        chain.hops.len().to_string(),
                        "remote:redirect_probe",
                    )],
                ));
            }
            match &chain.outcome {
                ProbeOutcome::Completed => {
                    if let Some(final_url) = &chain.final_url {
                        if let Some(final_view) = final_url_view(final_url)
                            && final_view.registrable_domain != view.registrable_domain {
                                indicators.push(heuristic(
                                    "redirect_cross_domain",
                                    RiskLevel::Low,
                                    "La redirección cambia de dominio",
                                    format!(
                                        "El destino final pertenece a un dominio distinto ({}).",
                                        final_view.registrable_domain.clone().unwrap_or_default()
                                    ),
                                    vec![evidence("Destino final", final_url.clone(), "remote:redirect_probe")],
                                ));
                            }
                        if final_url != &view.url
                            && let Ok(n) = normalize(final_url) {
                                for mut indicator in run_local_rules(&n) {
                                    indicator.id = format!("final_{}", indicator.id);
                                    indicator.kind = format!("final_{}", indicator.kind);
                                    indicator.title = format!("Destino final: {}", indicator.title);
                                    indicators.push(indicator);
                                }
                                final_normalized = Some(n);
                            }
                    }
                }
                ProbeOutcome::Blocked { url, reason } => indicators.push(heuristic(
                    "redirect_to_internal_target",
                    RiskLevel::High,
                    "Redirección hacia un destino interno o reservado",
                    format!("La cadena intenta llegar a un destino no público ({reason}). Nada se ha contactado en esa dirección."),
                    vec![evidence("Salto bloqueado", url.clone(), "remote:redirect_probe")],
                )),
                ProbeOutcome::TlsFailed { url, reason } => indicators.push(heuristic(
                    "tls_not_verified",
                    RiskLevel::Medium,
                    "Conexión TLS no verificada",
                    format!("{reason}. El certificado puede ser inválido, estar mal configurado o el servidor no responder por TLS."),
                    vec![evidence("URL", url.clone(), "remote:redirect_probe")],
                )),
                ProbeOutcome::TooManyRedirects => limitations.push(
                    "La cadena supera el límite de redirecciones; el destino final no se ha determinado.".into(),
                ),
                ProbeOutcome::TimedOut => limitations.push(
                    "La comprobación de redirecciones ha agotado el tiempo; el destino final no se ha determinado.".into(),
                ),
                ProbeOutcome::Failed { reason, .. } => limitations.push(format!(
                    "La comprobación de redirecciones ha fallado ({reason}); el destino final no se ha determinado."
                )),
            }
            redirect = Some(chain);
        }
    } else {
        limitations.push("No se ha consultado la red: las redirecciones no se han seguido.".into());
    }

    // Reputation sources.
    let mut malicious: Vec<Evidence> = Vec::new();
    let mut clean_answers = 0usize;
    let mut failed_answers = 0usize;
    if options.sources.is_empty() {
        sources.push(SourceStatus {
            source: "reputation".into(),
            state: SourceState::NotConfigured,
            last_sync: None,
            limits: None,
            terms: None,
        });
        limitations.push(
            "No hay fuentes de reputación configuradas. No es posible confirmar si el enlace es malicioso.".into(),
        );
    } else if !options.external_confirmed {
        return Err(KatiaError::ConfirmationRequired(TOOL_NAME.into()));
    } else if options.offline {
        for source in options.sources {
            sources.push(status(source.name(), SourceState::Offline));
        }
        limitations
            .push("Modo sin conexión: las fuentes de reputación no se han consultado.".into());
    } else {
        let mut targets = vec![view.url.clone()];
        if let Some(final_n) = &final_normalized {
            targets.push(final_n.url.clone());
        }
        for source in options.sources {
            let mut state = SourceState::Connected;
            for target in &targets {
                match source.lookup(target).await {
                    Ok(ReputationHit::Listed { category, detail }) => {
                        malicious.push(evidence(
                            &format!("{} ({category})", source.name()),
                            detail,
                            &format!("source:{}", source.name()),
                        ));
                    }
                    Ok(ReputationHit::NotListed) => clean_answers += 1,
                    Err(error) => {
                        failed_answers += 1;
                        tracing::warn!(
                            source = source.name(),
                            ?error,
                            "consulta de reputación fallida"
                        );
                        state = SourceState::Error;
                    }
                }
            }
            sources.push(status(source.name(), state));
        }
    }

    for hit in &malicious {
        indicators.push(Indicator {
            id: format!("reputation_listed-{}", indicators.len() + 1),
            kind: "reputation_listed".into(),
            title: "Listado como malicioso por una fuente de reputación".into(),
            detail: "Una fuente configurada tiene este enlace registrado como malicioso.".into(),
            severity: RiskLevel::Critical,
            confidence: Confidence::Confirmed,
            evidence: vec![hit.clone()],
        });
    }

    let verdict = decide_verdict(
        &indicators,
        !malicious.is_empty(),
        clean_answers,
        failed_answers,
    );
    let risk = decide_risk(&indicators, verdict);
    let summary = summarize(verdict, &indicators);

    if matches!(
        verdict,
        Verdict::SuspiciousHeuristic | Verdict::MaliciousConfirmed
    ) {
        recommendations
            .push("No introduzcas contraseñas, datos bancarios ni códigos en este enlace.".into());
    }
    recommendations.push(
        "Para acceder a un servicio, escribe su dirección oficial en el navegador en lugar de seguir el enlace.".into(),
    );

    evidence_list.insert(
        0,
        evidence(
            "Host",
            view.host_ascii.clone().unwrap_or_else(|| "sin host".into()),
            "local:normalizer",
        ),
    );

    let mut result = AnalysisResult::new(TOOL_NAME, summary);
    result.risk = risk;
    result.verdict = verdict;
    result.indicators = indicators;
    result.evidence = evidence_list;
    result.sources = sources;
    result.limitations = limitations;
    result.recommendations = recommendations;

    Ok(LinkAnalysis {
        result,
        view,
        redirect,
    })
}

fn final_url_view(url: &str) -> Option<UrlView> {
    normalize(url).ok().map(|n| UrlView::from_normalized(&n))
}

fn heuristic(
    kind: &str,
    severity: RiskLevel,
    title: &str,
    detail: String,
    evidence: Vec<Evidence>,
) -> Indicator {
    Indicator {
        id: kind.to_string(),
        kind: kind.to_string(),
        title: title.to_string(),
        detail,
        severity,
        confidence: Confidence::Heuristic,
        evidence,
    }
}

/// Verdict rules, in priority order:
/// 1. A source confirmed the URL as malicious.
/// 2. At least one heuristic indicator of medium severity or more.
/// 3. At least one source answered and none listed the URL (`no_known_detections`).
/// 4. Sources were configured but none answered (`unknown`).
/// 5. No source was consulted (`not_analyzed`). Weak indicators alone never imply safety.
pub fn decide_verdict(
    indicators: &[Indicator],
    confirmed: bool,
    clean: usize,
    failed: usize,
) -> Verdict {
    if confirmed {
        Verdict::MaliciousConfirmed
    } else if indicators.iter().any(|i| {
        i.confidence == Confidence::Heuristic
            && risk_rank(i.severity) >= risk_rank(RiskLevel::Medium)
    }) {
        Verdict::SuspiciousHeuristic
    } else if clean > 0 {
        Verdict::NoKnownDetections
    } else if failed > 0 {
        Verdict::Unknown
    } else {
        Verdict::NotAnalyzed
    }
}

fn decide_risk(indicators: &[Indicator], verdict: Verdict) -> RiskLevel {
    let max = indicators
        .iter()
        .map(|i| i.severity)
        .max_by_key(|level| risk_rank(*level));
    match (max, verdict) {
        (Some(level), _) => level,
        (None, Verdict::NoKnownDetections) => RiskLevel::Low,
        (None, _) => RiskLevel::Unknown,
    }
}

fn summarize(verdict: Verdict, indicators: &[Indicator]) -> String {
    let heuristic_count = indicators
        .iter()
        .filter(|i| {
            i.confidence == Confidence::Heuristic
                && risk_rank(i.severity) >= risk_rank(RiskLevel::Medium)
        })
        .count();
    match verdict {
        Verdict::MaliciousConfirmed => {
            "Una fuente de reputación configurada tiene este enlace registrado como malicioso.".into()
        }
        Verdict::SuspiciousHeuristic => format!(
            "Sospechoso por heurística: {heuristic_count} señal(es) relevante(s). No está confirmado como malicioso."
        ),
        Verdict::NoKnownDetections => "Ninguna fuente consultada lo tiene registrado y las comprobaciones locales no encontraron señales relevantes. Esto no equivale a que sea seguro.".into(),
        Verdict::Unknown => "No se ha podido consultar las fuentes configuradas: el resultado es desconocido.".into(),
        Verdict::NotAnalyzed => {
            if indicators.is_empty() {
                "Las comprobaciones locales no encontraron señales relevantes, pero no se ha consultado ninguna fuente de reputación. No se puede afirmar que el enlace sea seguro.".into()
            } else {
                "Solo hay señales débiles y no se ha consultado ninguna fuente de reputación. No se puede afirmar que el enlace sea seguro.".into()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn clean_looking_link_is_not_analyzed_rather_than_safe() {
        let analysis = analyze_url(
            "https://www.example.com/docs",
            &AnalyzeOptions::local(false),
        )
        .await
        .expect("analyzes");
        assert_eq!(analysis.result.verdict, Verdict::NotAnalyzed);
        assert_ne!(analysis.result.verdict, Verdict::NoKnownDetections);
        assert!(analysis.result.summary.contains("No se puede afirmar"));
        assert!(
            analysis
                .result
                .sources
                .iter()
                .any(|s| s.source == "reputation" && s.state == SourceState::NotConfigured)
        );
    }

    #[tokio::test]
    async fn lookalike_link_is_suspicious_heuristic() {
        let analysis = analyze_url(
            "https://paypa1-secure.example/login",
            &AnalyzeOptions::local(false),
        )
        .await
        .expect("analyzes");
        assert_eq!(analysis.result.verdict, Verdict::SuspiciousHeuristic);
        assert_eq!(analysis.result.risk, RiskLevel::High);
        assert!(
            analysis
                .result
                .indicators
                .iter()
                .all(|i| i.confidence == Confidence::Heuristic)
        );
    }

    #[tokio::test]
    async fn offline_mode_marks_probe_as_offline() {
        let options = AnalyzeOptions {
            probe_redirects: true,
            ..AnalyzeOptions::local(true)
        };
        let analysis = analyze_url("https://example.com/", &options)
            .await
            .expect("analyzes");
        assert!(analysis.redirect.is_none());
        assert!(
            analysis
                .result
                .sources
                .iter()
                .any(|s| s.source == "redirect_probe" && s.state == SourceState::Offline)
        );
    }

    #[tokio::test]
    async fn private_address_is_flagged_without_contacting_it() {
        let options = AnalyzeOptions {
            probe_redirects: true,
            ..AnalyzeOptions::local(false)
        };
        let analysis = analyze_url("http://127.0.0.1:8080/admin", &options)
            .await
            .expect("analyzes");
        let chain = analysis.redirect.expect("probe ran");
        assert!(chain.hops.is_empty());
        assert!(matches!(chain.outcome, ProbeOutcome::Blocked { .. }));
        assert!(
            analysis
                .result
                .indicators
                .iter()
                .any(|i| i.kind == "ip_as_hostname")
        );
    }

    #[test]
    fn verdict_priority_rules() {
        let heuristic_high = heuristic("x", RiskLevel::High, "x", String::new(), vec![]);
        let weak = heuristic("y", RiskLevel::Low, "y", String::new(), vec![]);
        assert_eq!(decide_verdict(&[], true, 0, 0), Verdict::MaliciousConfirmed);
        assert_eq!(
            decide_verdict(std::slice::from_ref(&heuristic_high), false, 3, 0),
            Verdict::SuspiciousHeuristic
        );
        assert_eq!(
            decide_verdict(std::slice::from_ref(&weak), false, 0, 0),
            Verdict::NotAnalyzed
        );
        assert_eq!(decide_verdict(&[], false, 1, 1), Verdict::NoKnownDetections);
        assert_eq!(decide_verdict(&[], false, 0, 2), Verdict::Unknown);
    }

    #[tokio::test]
    async fn sources_without_external_confirmation_are_refused() {
        struct Dummy;
        impl ReputationSource for Dummy {
            fn name(&self) -> &str {
                "dummy"
            }
            fn lookup<'a>(
                &'a self,
                _url: &'a str,
            ) -> crate::reputation::BoxFuture<'a, KatiaResult<ReputationHit>> {
                Box::pin(async { Ok(ReputationHit::NotListed) })
            }
        }
        let sources: Vec<Box<dyn ReputationSource>> = vec![Box::new(Dummy)];
        let options = AnalyzeOptions {
            probe_redirects: false,
            offline: false,
            sources: &sources,
            external_confirmed: false,
        };
        let result = analyze_url("https://example.com/", &options).await;
        assert!(matches!(result, Err(KatiaError::ConfirmationRequired(_))));
    }
}
