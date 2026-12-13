//! Public DNS checks for a domain: SPF and DMARC policy presence and strength, and MX presence.
//!
//! Queries go to the system resolvers (hickory `system-config`). Each query is a transmission of
//! the domain name to those resolvers, so it is always previewed first. Records are public data;
//! these checks say nothing about mail that was never published.

use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{RData, RecordType};
use katia_core::result::{Confidence, Evidence, Indicator, RiskLevel};
use katia_core::{KatiaError, KatiaResult};

use crate::ownership;

const QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Raw TXT strings and MX exchanges of a domain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsSnapshot {
    pub spf: Vec<String>,
    pub dmarc: Vec<String>,
    pub mx: Vec<String>,
}

/// Queries TXT (SPF on the apex, DMARC on `_dmarc`) and MX. Missing records are empty lists;
/// resolver failures are errors (never silently treated as "no records").
pub async fn query(domain: &str) -> KatiaResult<DnsSnapshot> {
    let resolver = build_resolver()?;
    let apex_txt = txt_strings(&resolver, domain).await?;
    let dmarc_txt = txt_strings(&resolver, &format!("_dmarc.{domain}")).await?;
    let mx = mx_exchanges(&resolver, domain).await?;
    Ok(DnsSnapshot {
        spf: apex_txt
            .into_iter()
            .filter(|t| t.trim().to_ascii_lowercase().starts_with("v=spf1"))
            .collect(),
        dmarc: dmarc_txt
            .into_iter()
            .filter(|t| t.trim().to_ascii_lowercase().starts_with("v=dmarc1"))
            .collect(),
        mx,
    })
}

/// Queries the TXT records of `name` and returns whether `expected` is one of them.
pub async fn txt_contains(name: &str, expected: &str) -> KatiaResult<bool> {
    let resolver = build_resolver()?;
    let strings = txt_strings(&resolver, name).await?;
    Ok(ownership::txt_matches(&strings, expected))
}

fn build_resolver() -> KatiaResult<TokioResolver> {
    TokioResolver::builder_tokio()
        .and_then(|builder| builder.build())
        .map_err(|_| {
            KatiaError::Unavailable("no se pudo crear el resolutor DNS del sistema".into())
        })
}

fn is_empty_answer(error: &NetError) -> bool {
    error.is_no_records_found() || error.is_nx_domain()
}

async fn txt_strings(resolver: &TokioResolver, name: &str) -> KatiaResult<Vec<String>> {
    let fqdn = format!("{name}.");
    let lookup =
        match tokio::time::timeout(QUERY_TIMEOUT, resolver.lookup(fqdn, RecordType::TXT)).await {
            Err(_) => {
                return Err(KatiaError::Timeout {
                    millis: QUERY_TIMEOUT.as_millis() as u64,
                });
            }
            Ok(Err(error)) if is_empty_answer(&error) => return Ok(Vec::new()),
            Ok(Err(_)) => return Err(KatiaError::Unavailable("consulta DNS fallida".into())),
            Ok(Ok(lookup)) => lookup,
        };
    let mut out = Vec::new();
    for record in lookup.answers() {
        if let RData::TXT(txt) = &record.data {
            let joined: Vec<u8> = txt
                .txt_data
                .iter()
                .flat_map(|part| part.iter().copied())
                .collect();
            out.push(String::from_utf8_lossy(&joined).into_owned());
        }
    }
    Ok(out)
}

async fn mx_exchanges(resolver: &TokioResolver, domain: &str) -> KatiaResult<Vec<String>> {
    let fqdn = format!("{domain}.");
    let lookup =
        match tokio::time::timeout(QUERY_TIMEOUT, resolver.lookup(fqdn, RecordType::MX)).await {
            Err(_) => {
                return Err(KatiaError::Timeout {
                    millis: QUERY_TIMEOUT.as_millis() as u64,
                });
            }
            Ok(Err(error)) if is_empty_answer(&error) => return Ok(Vec::new()),
            Ok(Err(_)) => return Err(KatiaError::Unavailable("consulta DNS fallida".into())),
            Ok(Ok(lookup)) => lookup,
        };
    let mut out = Vec::new();
    for record in lookup.answers() {
        if let RData::MX(mx) = &record.data {
            out.push(mx.exchange.to_utf8());
        }
    }
    Ok(out)
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let cut: String = text.chars().take(max).collect();
        format!("{cut}…")
    }
}

/// Deterministic rules over a DNS snapshot. Every indicator is a heuristic about configuration,
/// not a detection of malicious activity.
pub fn analyze(snapshot: &DnsSnapshot) -> Vec<Indicator> {
    let mut out = Vec::new();
    let spf_evidence = |value: &str| Evidence {
        label: "Registro SPF".into(),
        value: truncate(value, 200),
        source: "dns:txt".into(),
    };

    match snapshot.spf.len() {
        0 => out.push(indicator(
            "dns:spf_missing",
            "spf_missing",
            "Sin registro SPF",
            "No se publica ningún registro SPF. Cualquiera puede declarar correo en nombre del dominio sin que se pueda rechazar por SPF.",
            RiskLevel::Medium,
            Vec::new(),
        )),
        1 => {
            let record = snapshot.spf[0].trim();
            let lower = record.to_ascii_lowercase();
            let tokens: Vec<&str> = lower.split_whitespace().collect();
            let all = tokens.iter().find(|t| t.trim_start_matches(['+', '-', '~', '?']) == "all");
            match all.copied() {
                Some(t) if t.starts_with('+') || t == "all" => out.push(indicator(
                    "dns:spf_permissive",
                    "spf_permissive",
                    "SPF permisivo (+all)",
                    "El registro SPF permite el envío desde cualquier servidor.",
                    RiskLevel::High,
                    vec![spf_evidence(record)],
                )),
                Some(t) if t.starts_with('?') => out.push(indicator(
                    "dns:spf_neutral",
                    "spf_neutral",
                    "SPF neutral (?all)",
                    "El registro SPF no se pronuncia sobre el resto de servidores (?all).",
                    RiskLevel::Medium,
                    vec![spf_evidence(record)],
                )),
                Some(_) => {}
                None if !tokens.iter().any(|t| t.starts_with("redirect=")) => out.push(indicator(
                    "dns:spf_no_all",
                    "spf_no_all",
                    "SPF sin mecanismo final",
                    "El registro SPF no termina en un mecanismo all ni redirige a otro registro.",
                    RiskLevel::Low,
                    vec![spf_evidence(record)],
                )),
                None => {}
            }
        }
        _ => out.push(indicator(
            "dns:spf_multiple",
            "spf_multiple",
            "Varios registros SPF",
            "Hay más de un registro SPF. RFC 7208 exige exactamente uno; los receptores pueden tratarlo como error.",
            RiskLevel::Medium,
            snapshot.spf.iter().map(|r| spf_evidence(r)).collect(),
        )),
    }

    match snapshot.dmarc.len() {
        0 => out.push(indicator(
            "dns:dmarc_missing",
            "dmarc_missing",
            "Sin registro DMARC",
            "No hay política DMARC en _dmarc. Los receptores no reciben instrucciones sobre correos que fallen la autenticación.",
            RiskLevel::Medium,
            Vec::new(),
        )),
        _ => {
            let record = snapshot.dmarc[0].trim();
            let policy = record
                .split(';')
                .map(str::trim)
                .find_map(|tag| tag.strip_prefix("p=").or_else(|| tag.strip_prefix("P=")))
                .map(|p| p.trim().to_ascii_lowercase());
            match policy.as_deref() {
                Some("quarantine") | Some("reject") => {}
                Some("none") => out.push(indicator(
                    "dns:dmarc_none",
                    "dmarc_none",
                    "DMARC en modo solo observación (p=none)",
                    "La política DMARC no aplica acciones sobre el correo que falla la autenticación.",
                    RiskLevel::Low,
                    vec![Evidence {
                        label: "Registro DMARC".into(),
                        value: truncate(record, 200),
                        source: "dns:txt".into(),
                    }],
                )),
                _ => out.push(indicator(
                    "dns:dmarc_policy_invalid",
                    "dmarc_policy_invalid",
                    "DMARC sin política válida",
                    "El registro DMARC no contiene una etiqueta p= reconocible.",
                    RiskLevel::Medium,
                    vec![Evidence {
                        label: "Registro DMARC".into(),
                        value: truncate(record, 200),
                        source: "dns:txt".into(),
                    }],
                )),
            }
        }
    }
    out
}

fn indicator(
    id: &str,
    kind: &str,
    title: &str,
    detail: &str,
    severity: RiskLevel,
    evidence: Vec<Evidence>,
) -> Indicator {
    Indicator {
        id: id.into(),
        kind: kind.into(),
        title: title.into(),
        detail: detail.into(),
        severity,
        confidence: Confidence::Heuristic,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(snapshot: &DnsSnapshot) -> Vec<String> {
        analyze(snapshot).into_iter().map(|i| i.kind).collect()
    }

    #[test]
    fn missing_records_are_flagged_as_heuristics() {
        let snapshot = DnsSnapshot::default();
        assert_eq!(kinds(&snapshot), ["spf_missing", "dmarc_missing"]);
        assert!(
            analyze(&snapshot)
                .iter()
                .all(|i| i.confidence == Confidence::Heuristic)
        );
    }

    #[test]
    fn strong_configuration_produces_no_indicators() {
        let snapshot = DnsSnapshot {
            spf: vec!["v=spf1 include:_spf.example.net -all".into()],
            dmarc: vec!["v=DMARC1; p=reject; rua=mailto:r@example.com".into()],
            mx: vec!["mx.example.net.".into()],
        };
        assert!(analyze(&snapshot).is_empty());
    }

    #[test]
    fn permissive_and_neutral_spf_are_distinguished() {
        let permissive = DnsSnapshot {
            spf: vec!["v=spf1 +all".into()],
            dmarc: vec!["v=DMARC1; p=quarantine".into()],
            mx: vec![],
        };
        assert_eq!(kinds(&permissive), ["spf_permissive"]);
        let neutral = DnsSnapshot {
            spf: vec!["v=spf1 ip4:192.0.2.1 ?all".into()],
            dmarc: vec!["v=DMARC1; p=quarantine".into()],
            mx: vec![],
        };
        assert_eq!(kinds(&neutral), ["spf_neutral"]);
    }

    #[test]
    fn multiple_spf_records_and_monitor_only_dmarc_are_flagged() {
        let snapshot = DnsSnapshot {
            spf: vec!["v=spf1 -all".into(), "v=spf1 ~all".into()],
            dmarc: vec!["v=DMARC1; p=none".into()],
            mx: vec![],
        };
        assert_eq!(kinds(&snapshot), ["spf_multiple", "dmarc_none"]);
    }

    #[test]
    fn dmarc_without_policy_tag_is_invalid() {
        let snapshot = DnsSnapshot {
            spf: vec!["v=spf1 -all".into()],
            dmarc: vec!["v=DMARC1; rua=mailto:x@example.com".into()],
            mx: vec![],
        };
        assert_eq!(kinds(&snapshot), ["dmarc_policy_invalid"]);
    }

    #[test]
    fn evidence_values_are_truncated() {
        let long = format!("v=spf1 {} -all", "ip4:192.0.2.1 ".repeat(40));
        let snapshot = DnsSnapshot {
            spf: vec![long],
            dmarc: vec!["v=DMARC1; p=reject".into()],
            mx: vec![],
        };
        assert!(analyze(&snapshot).is_empty());
        let weak = DnsSnapshot {
            spf: vec![format!("v=spf1 {} +all", "ip4:192.0.2.1 ".repeat(40))],
            dmarc: vec!["v=DMARC1; p=reject".into()],
            mx: vec![],
        };
        let found = analyze(&weak);
        assert_eq!(found[0].evidence[0].value.chars().count(), 201);
    }
}
