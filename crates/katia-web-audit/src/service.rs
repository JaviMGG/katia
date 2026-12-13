//! Orchestration of one passive audit: authorization, network probes, evaluation and persistence.

use std::time::Duration;

use chrono::Utc;
use katia_audit::{AuditActor, AuditEvent, AuditOutcome, AuditSink};
use katia_core::permissions::PermissionSet;
use katia_core::result::{
    AnalysisResult, Indicator, RiskLevel, SourceState, SourceStatus, Verdict,
};
use katia_core::tools::authorize;
use katia_core::{KatiaError, KatiaResult};
use katia_database::history::HistoryEntry;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::checks;
use crate::dns::{self, DnsReport};
use crate::domain::normalize_domain;
use crate::egress::{Egress, MAX_BODY_BYTES, MAX_REDIRECTS, NetError};
use crate::model::{AuthorizedDomain, CheckResult, CheckStatus, WebAuditReport, risk_rank};
use crate::store;
use crate::transport::{self, Exchange};
use crate::{AUTHORIZATION_VERSION, TOOL, descriptor};
use checks::tls::TlsProbe;

/// Total time budget for one audit.
const AUDIT_BUDGET: Duration = Duration::from_secs(120);

/// Input of an audit request, as received from the backend command.
#[derive(Debug, Clone)]
pub struct AuditRequest {
    pub domain: String,
    /// The user confirmed, for this run, control or authorization of the domain.
    pub confirmed: bool,
    pub offline_mode: bool,
}

/// Raw observations gathered from the target. Owned so they can be evaluated afterwards.
struct WebProbe {
    http: Result<Exchange, String>,
    root: Result<Exchange, String>,
    tls: TlsProbe,
    security_txt: Result<Exchange, String>,
}

/// Records the user's authorization for `domain` after an explicit confirmation.
///
/// The domain is normalized and stored with the confirmation timestamp and the statement version.
pub async fn authorize_domain<A: AuditSink>(
    pool: &SqlitePool,
    audit: &A,
    domain: &str,
    confirmed: bool,
) -> KatiaResult<AuthorizedDomain> {
    let domain = normalize_domain(domain)?;
    if !confirmed {
        return Err(KatiaError::ConfirmationRequired(
            "confirma que controlas el dominio o tienes autorización para auditarlo".into(),
        ));
    }
    let stored = store::authorize_domain(pool, &domain, AUTHORIZATION_VERSION, Utc::now()).await?;
    record_outcome(
        audit,
        "web_audit.authorized",
        AuditOutcome::Success,
        &domain,
    )
    .await?;
    Ok(stored)
}

/// Revokes the authorization for `domain`. Returns whether an active authorization existed.
pub async fn revoke_domain<A: AuditSink>(
    pool: &SqlitePool,
    audit: &A,
    domain: &str,
) -> KatiaResult<bool> {
    let domain = normalize_domain(domain)?;
    let revoked = store::revoke(pool, &domain, Utc::now()).await?;
    if revoked {
        record_outcome(audit, "web_audit.revoked", AuditOutcome::Success, &domain).await?;
    }
    Ok(revoked)
}

/// Runs an audit of an authorized domain, stores it and records audit events.
pub async fn run_audit<A: AuditSink>(
    pool: &SqlitePool,
    audit: &A,
    request: AuditRequest,
) -> KatiaResult<WebAuditReport> {
    let domain = normalize_domain(&request.domain)?;
    let descriptor = descriptor();
    if let Err(error) = authorize(
        &descriptor,
        &PermissionSet::interactive_user(),
        request.confirmed,
    ) {
        record_outcome(audit, "web_audit.denied", AuditOutcome::Denied, &domain).await?;
        return Err(error);
    }
    if request.offline_mode {
        return Err(KatiaError::PermissionDenied(
            "el modo sin conexión está activo: no se realizan peticiones de red".into(),
        ));
    }
    if store::find_active(pool, &domain).await?.is_none() {
        record_outcome(audit, "web_audit.denied", AuditOutcome::Denied, &domain).await?;
        return Err(KatiaError::PermissionDenied(
            "el dominio no está en la lista de dominios autorizados".into(),
        ));
    }

    let report = match tokio::time::timeout(AUDIT_BUDGET, collect_and_evaluate(&domain)).await {
        Ok(result) => result?,
        Err(_) => {
            let millis = u64::try_from(AUDIT_BUDGET.as_millis()).unwrap_or(u64::MAX);
            return Err(KatiaError::Timeout { millis });
        }
    };

    store::insert_audit(pool, &report).await?;
    let entry =
        HistoryEntry::from_analysis(format!("Auditoría web: {domain}"), &report.result, None)?;
    katia_database::history::insert(pool, &entry).await?;
    record_outcome(audit, "web_audit.executed", AuditOutcome::Success, &domain).await?;
    Ok(report)
}

async fn record_outcome<A: AuditSink>(
    audit: &A,
    action: &str,
    outcome: AuditOutcome,
    domain: &str,
) -> KatiaResult<()> {
    audit
        .record(
            AuditEvent::new(AuditActor::User, action, outcome)
                .with_tool(TOOL)
                .with_target("domain", domain),
        )
        .await
}

async fn collect_and_evaluate(domain: &str) -> KatiaResult<WebAuditReport> {
    let now = Utc::now();
    let egress = Egress::production()?;
    let addresses = egress
        .resolve(domain, crate::egress::HTTPS_PORT)
        .await
        .map_err(to_katia_error)?;
    let mut ips: Vec<std::net::IpAddr> = addresses.iter().map(|address| address.ip()).collect();
    ips.sort();
    ips.dedup();

    let resolver = dns::resolver();
    let (dns_report, web) = tokio::join!(
        dns::collect(resolver.as_ref(), domain, ips),
        probe_web(&egress, domain),
    );
    Ok(evaluate(domain, now, &dns_report, &web))
}

async fn probe_web(egress: &Egress, domain: &str) -> WebProbe {
    let http = match egress.url("http", domain, "/") {
        Some(url) => transport::get(egress, &url, MAX_BODY_BYTES)
            .await
            .map_err(|error| error.describe()),
        None => Err("URL no válida".to_string()),
    };

    let root_hops = match egress.url("https", domain, "/") {
        Some(url) => transport::follow(egress, &url, MAX_REDIRECTS, MAX_BODY_BYTES).await,
        None => Err(NetError::Protocol("URL no válida".into())),
    };
    let (tls, root) = match root_hops {
        Ok(hops) => {
            let tls = match hops.first().and_then(|hop| hop.tls.clone()) {
                Some(observation) => TlsProbe::Verified(observation),
                None => TlsProbe::Unreachable("sin handshake TLS".into()),
            };
            let root = hops
                .into_iter()
                .last()
                .ok_or_else(|| "sin respuesta".to_string());
            (tls, root)
        }
        Err(NetError::Tls(observation)) => {
            let reason = NetError::Tls(observation.clone()).describe();
            (TlsProbe::Rejected(observation), Err(reason))
        }
        Err(error) => {
            let reason = error.describe();
            (TlsProbe::Unreachable(reason.clone()), Err(reason))
        }
    };

    // security.txt is requested only over a verified TLS connection (fail closed).
    let security_txt = if matches!(tls, TlsProbe::Verified(_)) {
        match egress.url("https", domain, "/.well-known/security.txt") {
            Some(url) => transport::get(egress, &url, MAX_BODY_BYTES)
                .await
                .map_err(|error| error.describe()),
            None => Err("URL no válida".to_string()),
        }
    } else {
        Err("no se ha establecido una conexión TLS verificada".to_string())
    };

    WebProbe {
        http,
        root,
        tls,
        security_txt,
    }
}

fn evaluate(
    domain: &str,
    now: chrono::DateTime<Utc>,
    dns_report: &DnsReport,
    web: &WebProbe,
) -> WebAuditReport {
    let mut checks_list: Vec<CheckResult> = Vec::new();
    checks_list.extend(checks::tls::evaluate(&web.tls, now));
    checks_list.push(checks::http::evaluate(
        web.http.as_ref().map_err(String::as_str),
        domain,
    ));
    checks_list.extend(checks::headers::evaluate(
        web.root.as_ref().map_err(String::as_str),
    ));
    checks_list.extend(checks::dns::evaluate(dns_report));
    checks_list.push(checks::security_txt::evaluate(
        web.security_txt.as_ref().map_err(String::as_str),
        now,
    ));

    let findings = checks_list
        .iter()
        .filter(|check| matches!(check.status, CheckStatus::Fail | CheckStatus::Warning));
    let has_findings = findings.clone().next().is_some();
    let core_unknown = matches!(web.tls, TlsProbe::Unreachable(_)) || web.root.is_err();
    let verdict = if has_findings {
        Verdict::SuspiciousHeuristic
    } else if core_unknown {
        Verdict::Unknown
    } else {
        Verdict::NoKnownDetections
    };
    let risk = findings
        .clone()
        .filter_map(|check| check.severity)
        .max_by_key(|level| risk_rank(*level))
        .unwrap_or(if core_unknown {
            RiskLevel::Unknown
        } else {
            RiskLevel::Low
        });

    let count = |status: CheckStatus| {
        checks_list
            .iter()
            .filter(|check| check.status == status)
            .count()
    };
    let fails = count(CheckStatus::Fail);
    let warnings = count(CheckStatus::Warning);
    let errors = count(CheckStatus::Error);
    let summary = format!(
        "Auditoría pasiva de {domain}: {} comprobaciones; {fails} fallo(s), {warnings} aviso(s), {errors} no evaluable(s). Es una revisión de configuración pública: no certifica que el sitio sea seguro.",
        checks_list.len()
    );

    let mut result = AnalysisResult::new(TOOL, summary);
    result.risk = risk;
    result.verdict = verdict;
    result.indicators = findings
        .clone()
        .map(|check| Indicator {
            id: format!("web-{}", check.id),
            kind: format!("web_{}", check.id),
            title: check.title.clone(),
            detail: check.detail.clone(),
            severity: check.severity.unwrap_or(RiskLevel::Low),
            confidence: check.confidence,
            evidence: check.evidence.clone(),
        })
        .collect();
    result.recommendations = {
        let mut recommendations: Vec<String> = Vec::new();
        for text in findings.filter_map(|check| check.recommendation.clone()) {
            if !recommendations.contains(&text) {
                recommendations.push(text);
            }
        }
        recommendations
    };
    result.evidence = summary_evidence(dns_report, web);
    result.sources = vec![
        SourceStatus {
            source: "dns".into(),
            state: if dns_report.caa.is_none() && dns_report.txt.is_none() && dns_report.mx.is_none() {
                SourceState::Error
            } else {
                SourceState::Connected
            },
            last_sync: Some(now),
            limits: None,
            terms: Some("Registros públicos leídos con el resolvedor DNS del sistema.".into()),
        },
        SourceStatus {
            source: "sitio_web".into(),
            state: if web.root.is_ok() { SourceState::Connected } else { SourceState::Error },
            last_sync: Some(now),
            limits: Some("Una petición por recurso, sin rastreo; 15 s por petición; máximo 3 redirecciones al mismo host.".into()),
            terms: Some("Auditoría pasiva realizada con autorización confirmada por el usuario.".into()),
        },
    ];
    result.limitations = vec![
        "Auditoría pasiva: una petición por recurso (raíz, origen HTTP y security.txt). No se rastrea el sitio ni se prueban formularios, rutas, autenticación ni vulnerabilidades.".into(),
        "Solo se examina la respuesta de la raíz y sus redirecciones al mismo host; otras páginas pueden tener cabeceras o cookies distintas.".into(),
        "Certificados verificados con las raíces de Mozilla (webpki-roots). No se comprueba revocación (OCSP/CRL) ni DNSSEC.".into(),
        "Los hallazgos de cabeceras y cookies son juicios según reglas deterministas (heurística). Un resultado sin hallazgos no equivale a un sitio seguro.".into(),
    ];
    result.analyzed_at = now;

    WebAuditReport {
        audit_id: Uuid::new_v4().to_string(),
        domain: domain.to_string(),
        checked_at: now,
        checks: checks_list,
        result,
    }
}

fn summary_evidence(dns_report: &DnsReport, web: &WebProbe) -> Vec<katia_core::result::Evidence> {
    let mut evidence = vec![
        checks::ev(
            "Dominio",
            web.root
                .as_ref()
                .map(|hop| hop.url.host_str().unwrap_or_default().to_string())
                .unwrap_or_else(|_| "—".into()),
            "local:web_audit",
        ),
        checks::ev(
            "Direcciones",
            dns_report
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            "local:dns",
        ),
    ];
    if let TlsProbe::Verified(observation) | TlsProbe::Rejected(observation) = &web.tls {
        if let Some(protocol) = &observation.protocol {
            evidence.push(checks::ev("Protocolo TLS", protocol.clone(), "local:tls"));
        }
        if let Some(leaf) = observation.chain.first() {
            evidence.push(checks::ev(
                "Certificado caduca",
                leaf.not_after.format("%Y-%m-%d").to_string(),
                "local:tls",
            ));
        }
    }
    evidence
}

fn to_katia_error(error: NetError) -> KatiaError {
    match error {
        NetError::Blocked(reason) => KatiaError::PermissionDenied(reason),
        NetError::Timeout => KatiaError::Timeout { millis: 10_000 },
        NetError::Resolve => KatiaError::Unavailable("no se pudo resolver el dominio".into()),
        NetError::Connect => KatiaError::Unavailable("no se pudo establecer la conexión".into()),
        NetError::Tls(_) | NetError::Protocol(_) => {
            KatiaError::Unavailable("no se pudo completar la conexión segura".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Duration, TimeZone, Utc};
    use url::Url;

    use super::*;
    use crate::cert::CertInfo;
    use crate::egress::TlsObservation;

    fn exchange(
        url: &str,
        status: u16,
        headers: &[(&str, &str)],
        tls: Option<TlsObservation>,
    ) -> Exchange {
        Exchange {
            url: Url::parse(url).expect("url"),
            status,
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            body: Vec::new(),
            body_truncated: false,
            tls,
        }
    }

    fn healthy_tls(now: DateTime<Utc>) -> TlsObservation {
        let cert = CertInfo {
            subject: "example.com".into(),
            issuer: "Test CA".into(),
            not_before: now - Duration::days(30),
            not_after: now + Duration::days(200),
            self_signed: false,
            dns_names: vec!["example.com".into()],
            signature_algorithm: "ecdsa-with-SHA256".into(),
            weak_signature: false,
            public_key: "EC 256 bits".into(),
            weak_key: false,
        };
        TlsObservation {
            verified: true,
            protocol: Some("TLS 1.3".into()),
            cipher_suite: None,
            chain: vec![cert],
            error: None,
        }
    }

    fn dns_ok() -> DnsReport {
        DnsReport {
            addresses: vec!["93.184.216.34".parse().expect("ip")],
            caa: Some(vec!["example.com issue letsencrypt.org".into()]),
            txt: Some(vec!["v=spf1 -all".into()]),
            dmarc: Some(vec!["v=DMARC1; p=reject".into()]),
            mx: Some(Vec::new()),
        }
    }

    const FULL_HEADERS: &[(&str, &str)] = &[
        (
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        ),
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("permissions-policy", "camera=(), microphone=()"),
    ];

    fn probe(headers: &[(&str, &str)], redirect_status: u16) -> (WebProbe, DateTime<Utc>) {
        let now = Utc
            .with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
            .single()
            .expect("fecha");
        let tls = healthy_tls(now);
        let web = WebProbe {
            http: Ok(exchange(
                "http://example.com/",
                redirect_status,
                &[("location", "https://example.com/")],
                None,
            )),
            root: Ok(exchange(
                "https://example.com/",
                200,
                headers,
                Some(tls.clone()),
            )),
            tls: TlsProbe::Verified(tls),
            security_txt: Ok(exchange(
                "https://example.com/.well-known/security.txt",
                404,
                &[],
                None,
            )),
        };
        (web, now)
    }

    #[test]
    fn well_configured_site_has_no_findings_and_low_risk() {
        let (web, now) = probe(FULL_HEADERS, 301);
        let report = evaluate("example.com", now, &dns_ok(), &web);
        assert_eq!(report.result.verdict, Verdict::NoKnownDetections);
        assert_eq!(report.result.risk, RiskLevel::Low);
        assert!(report.result.indicators.is_empty());
        assert!(report.checks.iter().all(|c| c.status != CheckStatus::Fail));
        assert!(report.result.summary.contains("no certifica"));
    }

    #[test]
    fn missing_headers_are_heuristic_warnings_with_medium_risk() {
        let (web, now) = probe(&[("x-content-type-options", "nosniff")], 301);
        let report = evaluate("example.com", now, &dns_ok(), &web);
        assert_eq!(report.result.verdict, Verdict::SuspiciousHeuristic);
        assert_eq!(report.result.risk, RiskLevel::Medium);
        let hsts = report
            .result
            .indicators
            .iter()
            .find(|i| i.kind == "web_hsts")
            .expect("hsts");
        assert_eq!(hsts.confidence, katia_core::result::Confidence::Heuristic);
        assert!(!report.result.recommendations.is_empty());
    }

    #[test]
    fn plain_http_serving_is_high_and_confirmed() {
        let (mut web, now) = probe(FULL_HEADERS, 200);
        web.http = Ok(exchange("http://example.com/", 200, &[], None));
        let report = evaluate("example.com", now, &dns_ok(), &web);
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "http_redirect")
            .expect("redirección");
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(check.severity, Some(RiskLevel::High));
        assert_eq!(report.result.risk, RiskLevel::High);
    }

    #[test]
    fn unreachable_site_is_unknown_not_safe() {
        let now = Utc
            .with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
            .single()
            .expect("fecha");
        let web = WebProbe {
            http: Err("tiempo de espera agotado".into()),
            root: Err("no se pudo establecer la conexión".into()),
            tls: TlsProbe::Unreachable("no se pudo establecer la conexión".into()),
            security_txt: Err("no se ha establecido una conexión TLS verificada".into()),
        };
        let report = evaluate("example.com", now, &dns_ok(), &web);
        assert_eq!(report.result.verdict, Verdict::Unknown);
        assert_eq!(report.result.risk, RiskLevel::Unknown);
        assert_ne!(report.result.verdict, Verdict::NoKnownDetections);
    }
}

/// Live audit against a domain the operator names in `KATIA_WEB_AUDIT_TEST_DOMAIN`.
/// Ignored by default: it makes real network requests to that domain. Run with
/// `cargo test -p katia-web-audit -- --ignored` only for a domain you are authorized to audit.
#[tokio::test]
#[ignore = "requiere red y KATIA_WEB_AUDIT_TEST_DOMAIN de un dominio autorizado"]
async fn live_audit_of_authorized_domain() {
    let Ok(domain) = std::env::var("KATIA_WEB_AUDIT_TEST_DOMAIN") else {
        return;
    };
    let dir = tempfile::tempdir().expect("directorio temporal");
    let db = katia_database::Database::open(&dir.path().join("katia.sqlite3"))
        .await
        .expect("base de datos");
    let sink = katia_database::audit::SqliteAuditSink::new(db.pool().clone());
    authorize_domain(db.pool(), &sink, &domain, true)
        .await
        .expect("autoriza");
    let report = run_audit(
        db.pool(),
        &sink,
        AuditRequest {
            domain: domain.clone(),
            confirmed: true,
            offline_mode: false,
        },
    )
    .await
    .expect("auditoría");
    assert_eq!(
        report.checks.len(),
        16,
        "número de comprobaciones: {:?}",
        report.checks.len()
    );
}
