//! TLS checks: handshake verification, protocol, validity, expiry, chain, key and signature.

use chrono::{DateTime, Utc};
use katia_core::result::RiskLevel;

use super::{ev, unavailable};
use crate::cert::CertInfo;
use crate::egress::TlsObservation;
use crate::model::{CheckResult, CheckStatus};

const CATEGORY: &str = "tls";
const REF_RFC5280: &str = "https://www.rfc-editor.org/rfc/rfc5280";
const REF_RFC8446: &str = "https://www.rfc-editor.org/rfc/rfc8446";
const REF_MOZILLA_TLS: &str = "https://wiki.mozilla.org/Security/Server_Side_TLS";
/// Days before expiry at which the warning becomes high and medium severity.
const EXPIRY_HIGH_DAYS: i64 = 14;
const EXPIRY_MEDIUM_DAYS: i64 = 30;

/// Outcome of the TLS connection attempt to the audited host.
#[derive(Debug, Clone)]
pub enum TlsProbe {
    /// Handshake completed and the chain verified.
    Verified(TlsObservation),
    /// Handshake was rejected by verification; the observation keeps what the server presented.
    Rejected(TlsObservation),
    /// No handshake could be completed for reasons unrelated to verification (timeout, reset).
    Unreachable(String),
}

/// Evaluates all TLS checks. `now` is injected to keep the rules deterministic.
pub fn evaluate(probe: &TlsProbe, now: DateTime<Utc>) -> Vec<CheckResult> {
    let observation = match probe {
        TlsProbe::Verified(obs) | TlsProbe::Rejected(obs) => Some(obs),
        TlsProbe::Unreachable(_) => None,
    };
    let leaf = observation.and_then(|obs| obs.chain.first());
    vec![
        handshake(probe),
        protocol(observation),
        validity(leaf, now),
        expiry(leaf, now),
        chain(probe, leaf),
        key_and_signature(leaf),
    ]
}

fn handshake(probe: &TlsProbe) -> CheckResult {
    let id = "tls_handshake";
    let title = "Conexión TLS verificada";
    match probe {
        TlsProbe::Verified(obs) => {
            CheckResult::new(
                id,
                CATEGORY,
                title,
                CheckStatus::Pass,
                "Handshake TLS completado con cadena verificada frente a las raíces de confianza de Mozilla (webpki-roots) y nombre de host coincidente.",
            )
            .confirmed()
            .evidence(vec![ev(
                "Versión",
                obs.protocol.clone().unwrap_or_else(|| "desconocida".into()),
                "local:tls",
            )])
        }
        TlsProbe::Rejected(obs) => {
            let error = obs.error.clone().unwrap_or_else(|| "motivo no especificado".into());
            CheckResult::new(
                id,
                CATEGORY,
                title,
                CheckStatus::Fail,
                format!("La verificación TLS ha fallado: {error}. Un navegador rechazaría esta conexión."),
            )
            .severity(RiskLevel::Critical)
            .confirmed()
            .evidence(vec![ev("Error", error, "local:tls")])
            .recommend("Corrige el certificado o su cadena (caducidad, nombre de host, emisor) y vuelve a auditar.")
            .references(&[REF_RFC5280])
        }
        TlsProbe::Unreachable(reason) => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Error,
            format!("No se pudo completar el handshake TLS: {reason}. No es posible evaluar el certificado."),
        ),
    }
}

fn protocol(observation: Option<&TlsObservation>) -> CheckResult {
    let id = "tls_protocol";
    let title = "Versión de protocolo TLS";
    let negotiated = observation.and_then(|obs| obs.protocol.clone());
    match negotiated.as_deref() {
        Some("TLS 1.3") => CheckResult::new(id, CATEGORY, title, CheckStatus::Pass, "Negociado TLS 1.3.")
            .confirmed()
            .evidence(vec![ev("Versión", "TLS 1.3", "local:tls")]),
        Some(other) => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Info,
            format!("Negociado {other}. Es aceptable, pero TLS 1.3 es preferible si todos los clientes lo soportan."),
        )
        .confirmed()
        .evidence(vec![ev("Versión", other, "local:tls")])
        .references(&[REF_RFC8446, REF_MOZILLA_TLS]),
        None => CheckResult::new(id, CATEGORY, title, CheckStatus::Error, "No se negoció ninguna versión de TLS."),
    }
}

fn validity(leaf: Option<&CertInfo>, now: DateTime<Utc>) -> CheckResult {
    let id = "tls_certificate_validity";
    let title = "Validez del certificado";
    let Some(cert) = leaf else {
        return unavailable(id, CATEGORY, title, "el servidor no presentó certificado");
    };
    let evidence = vec![
        ev("Sujeto", cert.subject.clone(), "local:tls"),
        ev(
            "Válido desde",
            cert.not_before.format("%Y-%m-%d %H:%M UTC").to_string(),
            "local:tls",
        ),
        ev(
            "Válido hasta",
            cert.not_after.format("%Y-%m-%d %H:%M UTC").to_string(),
            "local:tls",
        ),
    ];
    if now < cert.not_before {
        CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Fail,
            "El certificado todavía no es válido.",
        )
        .severity(RiskLevel::High)
        .confirmed()
        .evidence(evidence)
        .recommend("Revisa la fecha del servidor y la del certificado emitido.")
        .references(&[REF_RFC5280])
    } else if now > cert.not_after {
        CheckResult::new(id, CATEGORY, title, CheckStatus::Fail, "El certificado está caducado.")
            .severity(RiskLevel::Critical)
            .confirmed()
            .evidence(evidence)
            .recommend("Renueva el certificado de inmediato. Los navegadores bloquean los sitios con certificados caducados.")
            .references(&[REF_RFC5280])
    } else {
        CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Pass,
            "El certificado está dentro de su periodo de validez.",
        )
        .confirmed()
        .evidence(evidence)
    }
}

fn expiry(leaf: Option<&CertInfo>, now: DateTime<Utc>) -> CheckResult {
    let id = "tls_expiry";
    let title = "Caducidad del certificado";
    let Some(cert) = leaf else {
        return unavailable(id, CATEGORY, title, "el servidor no presentó certificado");
    };
    let days = (cert.not_after - now).num_days();
    let evidence = vec![ev(
        "Caduca",
        cert.not_after.format("%Y-%m-%d").to_string(),
        "local:tls",
    )];
    if days < 0 {
        CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Fail,
            format!("Caducado hace {} días.", -days),
        )
        .severity(RiskLevel::Critical)
        .confirmed()
        .evidence(evidence)
        .recommend("Renueva el certificado de inmediato.")
    } else if days <= EXPIRY_HIGH_DAYS {
        CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Warning,
            format!("Caduca en {days} días."),
        )
        .severity(RiskLevel::High)
        .confirmed()
        .evidence(evidence)
        .recommend(
            "Renueva el certificado antes de su caducidad; revisa la automatización de renovación.",
        )
    } else if days <= EXPIRY_MEDIUM_DAYS {
        CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Warning,
            format!("Caduca en {days} días."),
        )
        .severity(RiskLevel::Medium)
        .confirmed()
        .evidence(evidence)
        .recommend("Planifica la renovación del certificado.")
    } else {
        CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Pass,
            format!("Caduca en {days} días."),
        )
        .confirmed()
        .evidence(evidence)
    }
}

fn chain(probe: &TlsProbe, leaf: Option<&CertInfo>) -> CheckResult {
    let id = "tls_chain";
    let title = "Cadena de certificados";
    match probe {
        TlsProbe::Unreachable(reason) => unavailable(
            id,
            CATEGORY,
            title,
            &format!("no hubo handshake TLS ({reason})"),
        ),
        TlsProbe::Verified(obs) => {
            let count = obs.chain.len();
            CheckResult::new(
                id,
                CATEGORY,
                title,
                CheckStatus::Pass,
                format!("El servidor presentó {count} certificado(s) y la cadena llega a una raíz de confianza."),
            )
            .confirmed()
            .evidence(chain_evidence(&obs.chain))
        }
        TlsProbe::Rejected(obs) => {
            let error = obs.error.clone().unwrap_or_default();
            let (severity, detail) = match leaf {
                Some(cert) if cert.self_signed => (
                    RiskLevel::Critical,
                    "El certificado es autofirmado: no lo emite una autoridad de confianza."
                        .to_string(),
                ),
                _ => (
                    RiskLevel::High,
                    format!(
                        "La cadena no se puede verificar hasta una raíz de confianza. Motivo: {error}."
                    ),
                ),
            };
            CheckResult::new(id, CATEGORY, title, CheckStatus::Fail, detail)
                .severity(severity)
                .confirmed()
                .evidence(chain_evidence(&obs.chain))
                .recommend("Instala el certificado intermedio completo que emite tu autoridad y usa una CA reconocida.")
                .references(&[REF_RFC5280])
        }
    }
}

fn chain_evidence(chain: &[CertInfo]) -> Vec<katia_core::result::Evidence> {
    chain
        .iter()
        .enumerate()
        .flat_map(|(index, cert)| {
            [
                ev(
                    &format!("Certificado {}", index + 1),
                    format!("sujeto: {}", cert.subject),
                    "local:tls",
                ),
                ev(
                    &format!("Certificado {}", index + 1),
                    format!("emisor: {}", cert.issuer),
                    "local:tls",
                ),
            ]
        })
        .collect()
}

fn key_and_signature(leaf: Option<&CertInfo>) -> CheckResult {
    let id = "tls_key_signature";
    let title = "Algoritmos de firma y clave";
    let Some(cert) = leaf else {
        return unavailable(id, CATEGORY, title, "el servidor no presentó certificado");
    };
    let evidence = vec![
        ev("Firma", cert.signature_algorithm.clone(), "local:tls"),
        ev("Clave pública", cert.public_key.clone(), "local:tls"),
    ];
    if cert.weak_signature || cert.weak_key {
        let mut weak = Vec::new();
        if cert.weak_signature {
            weak.push(format!(
                "firma {} (algoritmo obsoleto)",
                cert.signature_algorithm
            ));
        }
        if cert.weak_key {
            weak.push(format!("clave {} (demasiado corta)", cert.public_key));
        }
        CheckResult::new(id, CATEGORY, title, CheckStatus::Fail, format!("Algoritmos débiles: {}.", weak.join("; ")))
            .severity(RiskLevel::High)
            .confirmed()
            .evidence(evidence)
            .recommend("Emite un certificado con SHA-256 o superior y una clave RSA de al menos 2048 bits o EC de al menos 256 bits.")
            .references(&[REF_MOZILLA_TLS])
    } else {
        CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Pass,
            format!(
                "Firma {} y clave {}.",
                cert.signature_algorithm, cert.public_key
            ),
        )
        .confirmed()
        .evidence(evidence)
    }
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone};

    use super::*;

    fn cert(not_after_days: i64, weak_key: bool) -> CertInfo {
        let now = Utc
            .with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
            .single()
            .expect("fecha");
        CertInfo {
            subject: "example.com".into(),
            issuer: "Test CA".into(),
            not_before: now - Duration::days(30),
            not_after: now + Duration::days(not_after_days),
            self_signed: false,
            dns_names: vec!["example.com".into()],
            signature_algorithm: "sha256WithRSA".into(),
            weak_signature: false,
            public_key: if weak_key {
                "RSA 1024 bits".into()
            } else {
                "EC 256 bits".into()
            },
            weak_key,
        }
    }

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
            .single()
            .expect("fecha")
    }

    fn verified(cert: CertInfo) -> TlsProbe {
        TlsProbe::Verified(TlsObservation {
            verified: true,
            protocol: Some("TLS 1.3".into()),
            cipher_suite: None,
            chain: vec![cert],
            error: None,
        })
    }

    fn status_of(checks: &[CheckResult], id: &str) -> (CheckStatus, Option<RiskLevel>) {
        let check = checks
            .iter()
            .find(|c| c.id == id)
            .expect("comprobación presente");
        (check.status, check.severity)
    }

    #[test]
    fn healthy_certificate_passes() {
        let checks = evaluate(&verified(cert(200, false)), now());
        assert_eq!(status_of(&checks, "tls_handshake").0, CheckStatus::Pass);
        assert_eq!(status_of(&checks, "tls_expiry").0, CheckStatus::Pass);
        assert_eq!(status_of(&checks, "tls_key_signature").0, CheckStatus::Pass);
    }

    #[test]
    fn expiry_thresholds_grade_severity() {
        assert_eq!(
            status_of(&evaluate(&verified(cert(10, false)), now()), "tls_expiry"),
            (CheckStatus::Warning, Some(RiskLevel::High))
        );
        assert_eq!(
            status_of(&evaluate(&verified(cert(25, false)), now()), "tls_expiry"),
            (CheckStatus::Warning, Some(RiskLevel::Medium))
        );
        assert_eq!(
            status_of(&evaluate(&verified(cert(-3, false)), now()), "tls_expiry"),
            (CheckStatus::Fail, Some(RiskLevel::Critical))
        );
        assert_eq!(
            status_of(
                &evaluate(&verified(cert(-3, false)), now()),
                "tls_certificate_validity"
            ),
            (CheckStatus::Fail, Some(RiskLevel::Critical))
        );
    }

    #[test]
    fn weak_key_fails_with_high_severity() {
        assert_eq!(
            status_of(
                &evaluate(&verified(cert(200, true)), now()),
                "tls_key_signature"
            ),
            (CheckStatus::Fail, Some(RiskLevel::High))
        );
    }

    #[test]
    fn rejected_handshake_is_critical_and_unreachable_is_error() {
        let rejected = TlsProbe::Rejected(TlsObservation {
            verified: false,
            protocol: None,
            cipher_suite: None,
            chain: vec![cert(-1, false)],
            error: Some("invalid peer certificate: Expired".into()),
        });
        let checks = evaluate(&rejected, now());
        assert_eq!(
            status_of(&checks, "tls_handshake"),
            (CheckStatus::Fail, Some(RiskLevel::Critical))
        );
        assert_eq!(status_of(&checks, "tls_expiry").0, CheckStatus::Fail);

        let unreachable = evaluate(
            &TlsProbe::Unreachable("tiempo de espera agotado".into()),
            now(),
        );
        assert!(unreachable.iter().all(|c| c.status == CheckStatus::Error));
    }
}
